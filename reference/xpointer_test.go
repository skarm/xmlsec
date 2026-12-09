package reference_test

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/skarm/xmlsec/c14n"
	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/reference"
)

func TestXPointerSchemeTargets(t *testing.T) {
	t.Parallel()
	d := parse(t, `<!--outside--><?pi before?><r xmlns:a="urn:a" xmlns:b="urn:b">
		<group ID="anchor">text<!--between--><a:item><leaf/></a:item><?p ignored?><other/><a:item><!--inside--><leaf/></a:item><b:item/><b:item><a:item ID="deep"/></b:item></group>
		<target ID="résumé"/>
	</r>`)
	root := d.Root()
	group, accented := root.Children()[0], root.Children()[1]
	children := group.Children()

	resolver, err := reference.NewSameDocumentResolverWithOptions(t.Context(), d, reference.SameDocumentOptions{
		IDRules: []reference.IDAttributeRule{{Attribute: document.Name{Local: "ID"}}}, AllowXPointerSchemes: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	for _, test := range []struct {
		uri    string
		target document.Element
	}{
		{"#element(/1)", root},
		{"#element(/1/1/3/1)", children[2].Children()[0]},
		{"#element(anchor)", group},
		{"#element(anchor/3)", children[2]},
		{"#element(anchor/5/1)", children[4].Children()[0]},
		{"#element(r%C3%A9sum%C3%A9)", accented},
		{"#element(anchor/5/2)element(/1/2)", accented},
		{"#unsupported:scheme(unbalanced^)(ok)^^)%20element(anchor/3)", children[2]},
		{"#element(anchor/0)element(anchor/01)element(anchor/3)", children[2]},
		{"#xmlns(p=urn:a) xpointer(/r/group/p:item[2])", children[2]},
		{"#xmlns(p=urn:a)%09xmlns(p%20=%20urn:b)xpointer(/r/group/p:item[2])", children[4]},
		{"#xmlns(xml=urn:a)xpointer(/r/group/xml:item[2])element(anchor/5)", children[4]},
		{`#xmlns(p=urn:a)xpointer(id("anchor")/p:item/leaf[2])element(anchor/3)`, children[2]},
		{`#xmlns(p=urn:b)xmlns(q=urn:a)xpointer(id('anchor')/p:item/q:item)`, children[4].Children()[0]},
		{"#xpointer(/r/group/missing)element(anchor)", group},
		{"#xpointer(//p:item)element(anchor/3)", children[2]},
	} {
		t.Run(test.uri, func(t *testing.T) {
			t.Parallel()
			resolved, err := resolver.Resolve(t.Context(), test.uri)
			if err != nil {
				t.Fatal(err)
			}

			if resolved.URI() != test.uri || resolved.WholeDocument() || !resolved.RetainsComments() || !resolved.Target().Same(test.target) {
				t.Fatalf("unexpected same-document selection for %q", test.uri)
			}

			target, whole, err := resolver.Target(t.Context(), test.uri)
			if err != nil || whole || !target.Same(test.target) {
				t.Fatalf("Target disagrees with Resolve: %v", err)
			}
		})
	}

	resolved, err := resolver.Resolve(t.Context(), "#element(anchor/3)")
	if err != nil {
		t.Fatal(err)
	}

	out := process(t, resolved.Data(), []reference.Transform{{Algorithm: c14n.ExclusiveWithComments}}, reference.Options{}).Bytes()
	want := `<a:item xmlns:a="urn:a"><!--inside--><leaf></leaf></a:item>`
	if !bytes.Equal(out, []byte(want)) {
		t.Fatalf("canonical subtree = %q, want %q", out, want)
	}
}

func TestXPointerSchemeFallbackAndLimits(t *testing.T) {
	t.Parallel()

	const first = "#element(/1)"
	d := parse(t, `<!--before--><r><a/><a/></r>`)
	resolver, err := reference.NewSameDocumentResolverWithOptions(t.Context(), d, reference.SameDocumentOptions{AllowXPointerSchemes: true})
	if err != nil {
		t.Fatal(err)
	}

	// Previously supported forms keep their distinct comment rules.
	for _, test := range []struct {
		uri      string
		comments bool
	}{
		{"", false},
		{"#element(/2)xpointer(/)", true},
	} {
		got, err := resolver.Resolve(t.Context(), test.uri)
		if err != nil || !got.WholeDocument() || got.RetainsComments() != test.comments {
			t.Fatalf("whole-document resolution %q = %v", test.uri, err)
		}
	}

	strict, err := reference.NewSameDocumentResolverWithRules(t.Context(), d, nil)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := strict.Resolve(t.Context(), first); !errors.Is(err, reference.ErrUnsupported) {
		t.Fatalf("scheme without opt-in: %v", err)
	}

	for _, test := range []struct {
		uri  string
		want error
	}{
		{first + " broken(", reference.ErrInput},
		{first + " ", reference.ErrInput},
		{"#not^a(name)element(/1)", reference.ErrInput},
		{"#unrecognized(^x)element(/1)", reference.ErrInput},
		{"#unrecognized(^)element(/1)", reference.ErrInput},
		{"#element(/1/3)", reference.ErrUnsupported},
		{"#element(/1/999999999999999999999999)", reference.ErrUnsupported},
		{"#xpointer(/r/a)element(/1/2)", reference.ErrUnsupported},
		{"#element(/1)external.xml", reference.ErrInput},
		{"#xmlns(p=urn:test)", reference.ErrUnsupported},
		{"#element(untyped/1)", reference.ErrUnsupported},
		{"#xpointer(/r/p:a)xmlns(p=urn:test)", reference.ErrUnsupported},
		{"https://example.test/a#element(/1)", reference.ErrUnsupported},
		{"#unknown(" + strings.Repeat("x", 4096) + ")element(/1)", reference.ErrLimit},
		{"#" + strings.Repeat("unknown()", 32) + "element(/1)", reference.ErrLimit},
		{"#element(" + strings.Repeat("/1", 65) + ")", reference.ErrLimit},
		{"#unknown(" + strings.Repeat("(", 64) + strings.Repeat(")", 65) + "element(/1)", reference.ErrLimit},
	} {
		resolved, err := resolver.Resolve(t.Context(), test.uri)
		if !errors.Is(err, test.want) || resolved.Target().Valid() {
			t.Fatalf("%q: got %v, want %v", test.uri, err, test.want)
		}
	}

	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := resolver.Resolve(canceled, first); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled resolution: %v", err)
	}
}

func TestXPointerSharedVisitBudget(t *testing.T) {
	t.Parallel()
	d := parse(t, "<r>"+strings.Repeat("<a/>", 6300)+"</r>")
	resolver, err := reference.NewSameDocumentResolverWithOptions(t.Context(), d, reference.SameDocumentOptions{AllowXPointerSchemes: true})
	if err != nil {
		t.Fatal(err)
	}

	// Every failed part exhaustively searches the same sibling list.
	uri := "#" + strings.Repeat("element(/1/7000)", 31) + "element(/1/6300)"
	if _, _, err := resolver.Target(t.Context(), uri); !errors.Is(err, reference.ErrLimit) {
		t.Fatalf("expected aggregate work limit, got %v", err)
	}
}

func TestXPointerPinnedSelectionBudget(t *testing.T) {
	t.Parallel()
	d := parse(t, `<r><a/><!--between--><b><!--inside--></b></r>`)
	resolver, err := reference.NewSameDocumentResolverWithOptions(t.Context(), d, reference.SameDocumentOptions{AllowXPointerSchemes: true})
	if err != nil {
		t.Fatal(err)
	}

	const uri = "#element(/1/3)element(/1/2)"

	rejected, err := resolver.Select(t.Context(), uri, 5)
	if !errors.Is(err, reference.ErrLimit) || rejected.NodeVisits() != 5 || rejected.Target().Valid() {
		t.Fatalf("exhausted selection = %v, %d visits", err, rejected.NodeVisits())
	}

	selection, err := resolver.Select(t.Context(), uri, 6)
	if err != nil || selection.NodeVisits() != 6 || selection.WholeDocument() || !selection.Target().Same(d.Root().Children()[1]) {
		t.Fatalf("exact budget selection = %v, %d visits", err, selection.NodeVisits())
	}

	for range 2 {
		resolved, err := selection.Resolve(t.Context())
		if err != nil || resolved.URI() != uri || !resolved.RetainsComments() || !resolved.Target().Same(selection.Target()) {
			t.Fatalf("pinned resolution = %v, %v", resolved, err)
		}
	}

	for _, expression := range []string{"#xpointer(/r/b[01])", "#xpointer(/r/b[%201%20])"} {
		target, _, err := resolver.Target(t.Context(), expression)
		if err != nil || !target.Same(selection.Target()) {
			t.Fatalf("numeric XPath predicate %q = %v, %v", expression, target, err)
		}
	}

	if _, err := resolver.Select(t.Context(), "#element(/1/02)", 8); !errors.Is(err, reference.ErrUnsupported) {
		t.Fatalf("element() accepted a leading zero: %v", err)
	}

	whole, err := resolver.Select(t.Context(), "#xpointer(/)", 0)
	if err != nil || whole.NodeVisits() != 0 || !whole.WholeDocument() {
		t.Fatalf("constant-time selection with zero budget = %v, %v", whole, err)
	}
}
