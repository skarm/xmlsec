package reference_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/skarm/xmlsec/c14n"
	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/reference"
)

const pointerTransformInput = `<!--pre--><r xmlns:f="http://foobar.example"><f:Zab Id="foo" code="%41">a<!--C--></f:Zab><f:Zab Id="bar" code="A">b</f:Zab></r>`

// Expected octets were computed with libxml2 xmlXPtrEval and xmlC14NExecute
// in exclusive mode with comments. The visibility callback includes a node
// when it or an ancestor (including the owner of an axis node) was selected.
// No ID registration is used, exercising the RFC example's second alternative.
func TestXPointerTransformLibXML2(t *testing.T) {
	const first = `<f:Zab xmlns:f="http://foobar.example" Id="foo" code="%41">a<!--C--></f:Zab>`
	const second = `<f:Zab xmlns:f="http://foobar.example" Id="bar" code="A">b</f:Zab>`
	const ns = `xmlns(b=http://foobar.example)`
	const example = `xpointer(id("foo")) xmlns(bar=http://foobar.example) xpointer(//bar:Zab[@Id="foo"])`
	doc := parse(t, pointerTransformInput)
	for _, tc := range []struct{ pointer, want string }{
		{"xpointer(/)", "<!--pre-->\n<r>" + first + second + "</r>"},
		{"element(/1/2)", second},
		{"\n  " + example + "\n", first},
		{ns + "xpointer(/r/b:Zab)", first + second},
		{ns + `xpointer(//b:Zab[@code="%41"])`, first},
		{ns + `xpointer(//b:Zab[@code="A"])`, second},
	} {
		t.Run(tc.pointer, func(t *testing.T) {
			set, err := reference.SelectXPointer(t.Context(), doc, tc.pointer, nil)
			if err != nil {
				t.Fatal(err)
			}
			input, err := reference.Nodes(set)
			if err != nil {
				t.Fatal(err)
			}
			canon := reference.Transform{Algorithm: c14n.ExclusiveWithComments}
			if got := string(process(t, input, []reference.Transform{canon}, reference.Options{}).Bytes()); got != tc.want {
				t.Fatalf("explicit selection %q, want %q", got, tc.want)
			}
			chain := []reference.Transform{{Algorithm: reference.XPointerTransform, XPointer: tc.pointer}, canon}
			opt := reference.Options{AllowedTransforms: []string{reference.XPointerTransform, canon.Algorithm}}
			if got := string(process(t, reference.Octets([]byte(pointerTransformInput)), chain, opt).Bytes()); got != tc.want {
				t.Fatalf("octet pipeline %q, want %q", got, tc.want)
			}
		})
	}
}

func TestXPointerTransformShorthand(t *testing.T) {
	doc := parse(t, pointerTransformInput)
	rules := []reference.IDAttributeRule{{Attribute: document.Name{Local: "Id"}}}
	for _, tc := range []struct {
		pointer  string
		comments bool
	}{
		{"foo", false},
		{"unknown(a^(^^^)) xpointer(id('foo')) element(/1/2)", true},
	} {
		set, err := reference.SelectXPointer(t.Context(), doc, tc.pointer, rules)
		if err != nil {
			t.Fatal(err)
		}
		if !set.Contains(doc.Root().Children()[0].Node()) || set.Contains(doc.Root().Children()[1].Node()) {
			t.Fatal("wrong selection")
		}
		found := false
		for _, node := range set.Nodes() {
			if node.Kind() == document.CommentNode {
				found = true
			}
		}
		if found != tc.comments {
			t.Fatal("comment semantics changed")
		}
	}
}

func TestXPointerTransformRejections(t *testing.T) {
	doc := parse(t, pointerTransformInput)
	rules := []reference.IDAttributeRule{{Attribute: document.Name{Local: "Id"}}}
	for _, pointer := range []string{"", "  ", "#foo", "%66oo", "element(%66oo)", "foo%20", "\xff", "xpointer(id('foo'))bad(", "unknown(^x)element(/1)", "element(/1/0)", "xpointer(//foo[@id='x' or @id='y'])", strings.Repeat("x", 4097), strings.Repeat("none()", 33)} {
		if set, err := reference.SelectXPointer(t.Context(), doc, pointer, rules); err == nil || set.Valid() {
			t.Errorf("accepted %q", pointer)
		}
	}
	duplicate := parse(t, `<r><a Id="foo"/><b Id="foo"/></r>`)
	if _, err := reference.SelectXPointer(t.Context(), duplicate, "foo", rules); !errors.Is(err, reference.ErrInput) {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := reference.SelectXPointer(ctx, doc, "xpointer(/)", rules); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	chain := []reference.Transform{{Algorithm: reference.XPointerTransform, XPointer: strings.Repeat("xpointer(//r[@q='x'])", 30) + "element(/1)"}}
	opt := reference.Options{AllowedTransforms: []string{reference.XPointerTransform}, MaxNodeVisits: 100}
	if out, err := reference.Process(t.Context(), reference.Octets([]byte(pointerTransformInput)), chain, opt); !errors.Is(err, reference.ErrLimit) || out != nil {
		t.Fatal("fallback visits were not accumulated", err)
	}
}
