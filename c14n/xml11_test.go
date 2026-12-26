package c14n_test

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/skarm/xmlsec/c14n"
	"github.com/skarm/xmlsec/document"
)

const xml11 = `<?xml version="1.1"?>`

type xml11Case struct{ source, canonical string }

func xml11Inputs() []xml11Case {
	return []xml11Case{
		{
			xml11 + "<?p a\u0085b?><r a='A\u2028B&#x85;'>X\r\u0085Y\u2028Z&#x85;&#x2028;&#x7F;&#xD;<!--c--></r>",
			"<?p a\nb?>\n<r a=\"A B\u0085\">X\nY\nZ\u0085\u2028\x7f&#xD;<!--c--></r>",
		},
		{xml11 + `<!DOCTYPE r [<!ATTLIST r t NMTOKENS '  a   b  '><!ENTITY e 'A&amp;B'>]><r>&e;</r>`, `<r t="a b">A&amp;B</r>`},
		{xml11 + `<r xmlns="urn:x"><s xmlns="" b="2" a="1">😄</s></r>`, `<r xmlns="urn:x"><s xmlns="" a="1" b="2">😄</s></r>`},
	}
}

func xml11Algorithms() []string {
	return []string{c14n.Canonical10, c14n.Canonical10WithComments, c14n.Canonical11, c14n.Canonical11WithComments, c14n.Exclusive, c14n.ExclusiveWithComments}
}

func TestXML11Canonicalization(t *testing.T) {
	for _, tc := range xml11Inputs() {
		d, err := (document.ParseOptions{Profile: document.XML11DTDProfile}).ParseText(t.Context(), tc.source)
		if err != nil {
			t.Fatal(err)
		}
		all, err := d.AllNodes(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		for _, alg := range xml11Algorithms() {
			opt := c14n.Options{AllowXML11: true, Algorithm: alg}
			want := tc.canonical
			if !strings.HasSuffix(alg, "WithComments") {
				want = strings.ReplaceAll(want, "<!--c-->", "")
			}
			var out bytes.Buffer
			for name, write := range map[string]func() error{
				"document": func() error { return c14n.WriteDocument(t.Context(), &out, d, opt) },
				"nodes":    func() error { return c14n.WriteNodeSet(t.Context(), &out, all, opt) },
				"octets": func() error {
					return c14n.WriteOctets(t.Context(), &out, strings.NewReader(tc.source), c14n.OctetOptions{Options: opt})
				},
				"reparse as XML 1.0": func() error {
					return c14n.WriteOctets(t.Context(), &out, strings.NewReader(want), c14n.OctetOptions{Options: c14n.Options{Algorithm: alg}})
				},
			} {
				out.Reset()
				if err := write(); err != nil || out.String() != want {
					t.Fatalf("%s %s got %q (%v), want %q", name, alg, out.String(), err, want)
				}
			}
		}
	}
}

func TestXML11CanonicalizationBoundary(t *testing.T) {
	parser := document.ParseOptions{Profile: document.XML11Profile}
	var out bytes.Buffer
	opt := c14n.Options{AllowXML11: true, Algorithm: c14n.Canonical11}
	for _, bad := range []string{`<t>&#1;</t>`, `<t a="&#x1F;"/>`, `<t xmlns:p=""/>`} {
		source := xml11 + `<r xmlns:p="urn:p"><s/>` + bad + "</r>"
		d, err := parser.ParseText(t.Context(), source)
		if err != nil {
			t.Fatal(err)
		}
		s := d.Root().Children()[0]
		set, err := s.Subtree(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		for _, err := range []error{
			c14n.WriteElement(t.Context(), &out, s, opt),
			c14n.WriteNodeSet(t.Context(), &out, set, opt),
			c14n.WriteDocument(t.Context(), &out, d, opt),
			c14n.WriteOctets(t.Context(), &out, strings.NewReader(source), c14n.OctetOptions{Options: opt}),
		} {
			if !errors.Is(err, document.ErrUnsupported) || out.Len() != 0 {
				t.Fatalf("%s got %q, %v", bad, out.String(), err)
			}
		}
	}
	source := xml11 + `<r xml:id="R" xml:lang="en"><s/></r>`
	d, err := parser.ParseText(t.Context(), source)
	if err != nil {
		t.Fatal(err)
	}
	if err := c14n.WriteOctets(t.Context(), &out, strings.NewReader(source), c14n.OctetOptions{}); !errors.Is(err, document.ErrUnsupported) || out.Len() != 0 {
		t.Fatal(out.String(), err)
	}
	if err := c14n.WriteElement(t.Context(), &out, d.Root().Children()[0], opt); err != nil || out.String() != `<s xml:lang="en"></s>` {
		t.Fatal(out.String(), err)
	}
	opt.MaxOutputBytes = 1
	if err := c14n.WriteDocument(t.Context(), &out, d, opt); !errors.Is(err, document.ErrLimit) {
		t.Fatal(err)
	}
}

func TestXML11CanonicalizationOctetProfile(t *testing.T) {
	opt := c14n.OctetOptions{Options: c14n.Options{AllowXML11: true}}
	for _, tc := range []struct {
		source, want string
		err          error
	}{
		{"<r>a\u0085b\u2028c</r>", "<r>a\u0085b\u2028c</r>", nil},
		{xml11 + "<r>a\u0085b\u2028c</r>", "<r>a\nb\nc</r>", nil},
		{xml11 + "<r>\x01</r>", "", document.ErrMalformed},
		{xml11 + `<!DOCTYPE r SYSTEM "urn:external"><r/>`, "", document.ErrUnsupported},
		{xml11 + `<!DOCTYPE r [<!ATTLIST r a CDATA "&#1;">]><r/>`, "", document.ErrUnsupported},
	} {
		var out bytes.Buffer
		err := c14n.WriteOctets(t.Context(), &out, strings.NewReader(tc.source), opt)
		if !errors.Is(err, tc.err) || out.String() != tc.want {
			t.Fatalf("%q: got %q (%v), want %q (%v)", tc.source, out.String(), err, tc.want, tc.err)
		}
	}
}

func TestXML11Fragment(t *testing.T) {
	const source = xml11 + `<!DOCTYPE r [
<!ATTLIST r t CDATA "&#1;&#x85;&#x2028;">
<!ENTITY e "&#x1F;&#127;&#x84;&#x86;&#x9F;">
]><r xmlns:p="urn:p" a="&#xB;&#xD;">` + "A\r\u0085B\u2028C\u0085" +
		`&e;&#x85;&#x2028;<!--&#1;--><?p &#1;?><s xmlns:p=""><t/><p:u xmlns:p="urn:u"/></s><p:v/></r>`
	const want = `<r xmlns:p="urn:p" a="&#xB;&#xD;" t="&#x1;&#x85;&#x2028;">` + "A\nB\nC\n" +
		`&#x1F;&#x7F;&#x84;&#x86;&#x9F;&#x85;&#x2028;<!--&#1;--><?p &#1;?><s xmlns:p=""><t></t><p:u xmlns:p="urn:u"></p:u></s><p:v></p:v></r>`
	opt := c14n.XML11Fragment{WithComments: true, MaxOutputBytes: len(want)}
	d, err := (document.ParseOptions{Profile: document.XML11DTDProfile}).ParseText(t.Context(), source)
	if err != nil {
		t.Fatal(err)
	}
	all, err := d.AllNodes(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	octets := func(s string) error {
		return opt.WriteOctets(t.Context(), &out, strings.NewReader(s))
	}
	for name, write := range map[string]func() error{
		"document":   func() error { return opt.WriteDocument(t.Context(), &out, d) },
		"element":    func() error { return opt.WriteElement(t.Context(), &out, d.Root()) },
		"all nodes":  func() error { return opt.WriteNodeSet(t.Context(), &out, all) },
		"octets":     func() error { return octets(source) },
		"round trip": func() error { return octets(xml11 + want) },
	} {
		out.Reset()
		if err := write(); err != nil || out.String() != want {
			t.Fatalf("%s: %q, %v", name, out.String(), err)
		}
	}
	out.Reset()
	opt.MaxOutputBytes--
	if err := octets(source); !errors.Is(err, document.ErrLimit) {
		t.Fatal(err)
	}
}

func TestXML11FragmentScope(t *testing.T) {
	const source = xml11 + `<r xmlns:p="urn:p"><s xmlns:p=""><t><u/></t></s><p:v/></r>`
	d, err := (document.ParseOptions{Profile: document.XML11Profile}).ParseText(t.Context(), source)
	if err != nil {
		t.Fatal(err)
	}
	all, err := d.AllNodes(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	s := d.Root().Children()[0]
	set, err := all.Without(s.Node())
	if err != nil {
		t.Fatal(err)
	}
	opt := c14n.XML11Fragment{}
	var out bytes.Buffer
	if err := opt.WriteNodeSet(t.Context(), &out, set); err != nil || out.String() != `<r xmlns:p="urn:p"><t xmlns:p=""><u></u></t><p:v></p:v></r>` {
		t.Fatal(out.String(), err)
	}
	out.Reset()
	if err := opt.WriteElement(t.Context(), &out, s); err != nil || out.String() != `<s><t><u></u></t></s>` {
		t.Fatal(out.String(), err)
	}
}

func TestXML11FragmentBoundary(t *testing.T) {
	opt := c14n.XML11Fragment{WithComments: true}
	for source, want := range map[string]error{
		`<r/>`:                            document.ErrUnsupported,
		`<r>&#1;</r>`:                     document.ErrMalformed,
		`<r xmlns:p=""/>`:                 document.ErrMalformed,
		xml11 + "<r>\x01</r>":             document.ErrMalformed,
		xml11 + `<r>&#0;</r>`:             document.ErrMalformed,
		xml11 + `<r xmlns:p="relative"/>`: document.ErrUnsupported,
		xml11 + `<r xmlns:p="urn:p"><p:s xmlns:p=""/></r>`:                 document.ErrMalformed,
		xml11 + `<!DOCTYPE r [<!ENTITY e "<?p a&#x85;b?>">]><r>&e;</r>`:    document.ErrUnsupported,
		xml11 + `<!DOCTYPE r [<!ENTITY e "<!--a&#x2028;b-->">]><r>&e;</r>`: document.ErrUnsupported,
		xml11 + `<!DOCTYPE r [<!ENTITY e "<!--a&#xD;b-->">]><r>&e;</r>`:    document.ErrUnsupported,
	} {
		var out bytes.Buffer
		if err := opt.WriteOctets(t.Context(), &out, strings.NewReader(source)); !errors.Is(err, want) || out.Len() != 0 {
			t.Errorf("%q: got %q, %v, want %v", source, out.String(), err, want)
		}
	}
}
