package document_test

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/skarm/xmlsec/c14n"
	"github.com/skarm/xmlsec/document"
)

const xml11Declaration = `<?xml version="1.1"?>`

func TestXML11ParsingAndRoundTrip(t *testing.T) {
	t.Parallel()

	const element = "🙂"
	input := xml11Declaration + "\u0085" +
		`<p:r xmlns:p="urn:one"` + "\r\u0085" +
		`a="a` + "\r\n\r\u0085\u0085\u2028\r\t" + `b&#x85;&#x2028;&#x1;&#x9;&#x7F;">` +
		`<` + element + ` xmlns:p=""><child xmlns:p="urn:two"><p:z/></child></` + element + `>` +
		"one\r\ntwo\r\u0085three\u0085four\u2028five\r<![CDATA[six\u0085]]>" +
		"<!--line\u2028comment--><?p data\u2028line?>" +
		`&#x85;&#x2028;&#x1;&#127;</p:r>` + "\u2028"
	o := document.ParseOptions{Profile: document.XML11Profile}
	doc, err := o.ParseReader(t.Context(), iotest.OneByteReader(strings.NewReader(input)))
	if err != nil {
		t.Fatal(err)
	}

	assertXML11Snapshot(t, doc, element)
	wire, err := doc.XML(t.Context())
	if err != nil || !bytes.HasPrefix(wire, []byte(`<?xml version="1.1" encoding="UTF-8"?>`)) ||
		!bytes.Contains(wire, []byte(`xmlns:p=""`)) || bytes.ContainsRune(wire, '\u0085') || bytes.ContainsRune(wire, '\u2028') {
		t.Fatalf("XML 1.1 serialization = %q, %v", wire, err)
	}

	var out bytes.Buffer
	size, err := doc.WriteXML(t.Context(), &out, len(wire))
	if err != nil || size != int64(len(wire)) || !bytes.Equal(out.Bytes(), wire) {
		t.Fatalf("bounded writer = %d, %v", size, err)
	}

	if _, err := doc.WriteXML(t.Context(), &out, len(wire)-1); !errors.Is(err, document.ErrLimit) {
		t.Fatalf("write without capacity for the XML declaration and content = %v", err)
	}

	roundTrip, err := o.Parse(t.Context(), wire)
	if err != nil {
		t.Fatal(err)
	}

	assertXML11Snapshot(t, roundTrip, element)
}

func assertXML11Snapshot(t *testing.T, doc *document.Document, local string) {
	t.Helper()

	root := doc.Root()
	if doc.Version() != "1.1" || root.Name() != (document.Name{Space: "urn:one", Local: "r"}) {
		t.Fatalf("version/root = %q, %v", doc.Version(), root.Name())
	}

	if got, exist := root.Attribute(document.Name{Local: "a"}); !exist || got != "a      b\u0085\u2028\x01\t\x7f" {
		t.Fatalf("attribute value = %q, %v", got, exist)
	}

	if got := root.Text(); got != "one\ntwo\nthree\nfour\nfive\nsix\n\u0085\u2028\x01\x7f" {
		t.Fatalf("text value = %q", got)
	}

	empty := root.Children()[0]
	rebound := empty.Children()[0].Children()[0]
	if empty.Name() != (document.Name{Local: local}) || rebound.Name().Space != "urn:two" {
		t.Fatalf("namespace scopes = %v, %v", empty.Name(), rebound.Name())
	}

	if binding, exist := empty.Namespace("p"); binding != "" || exist || len(empty.NamespaceNodes()) != 1 {
		t.Fatalf("undeclared namespace remains in axis = %q, %v / %v", binding, exist, empty.NamespaceNodes())
	}

	content := root.Node().Children()
	if content[2].Value() != "line\ncomment" || content[3].Value() != "data\nline" {
		t.Fatalf("comment and PI did not normalize XML 1.1 line ends = %q, %q", content[2].Value(), content[3].Value())
	}
}

func TestXML11ParsingBoundsAndProfiles(t *testing.T) {
	t.Parallel()

	o := document.ParseOptions{Profile: document.XML11Profile}
	for _, tc := range []struct {
		name, input string
		want        error
	}{
		{"literal restricted character", xml11Declaration + "<r>\x01</r>", document.ErrMalformed},
		{"C1 restricted literal", xml11Declaration + "<r>\u0084</r>", document.ErrMalformed},
		{"restricted character in comment", xml11Declaration + "<r><!--\x7f--></r>", document.ErrMalformed},
		{"restricted character in CDATA", xml11Declaration + "<r><![CDATA[\u0086]]></r>", document.ErrMalformed},
		{"restricted character in PI", xml11Declaration + "<r><?p \u009f?></r>", document.ErrMalformed},
		{"null reference", xml11Declaration + "<r>&#0;</r>", document.ErrMalformed},
		{"surrogate attribute reference", xml11Declaration + `<r x="&#xD800;"/>`, document.ErrMalformed},
		{"invalid character reference digits", xml11Declaration + "<r>&#X1;</r>", document.ErrMalformed},
		{"outside root reference", xml11Declaration + "&#x85;<r/>", document.ErrMalformed},
		{"NEL in declaration", "<?xml\u0085version='1.1'?><r/>", document.ErrMalformed},
		{"LS in declaration", "<?xml \u2028version='1.1'?><r/>", document.ErrMalformed},
		{"undeclared element", xml11Declaration + `<r xmlns:p="urn:p"><p:s xmlns:p=""/></r>`, document.ErrMalformed},
		{"undeclared attribute", xml11Declaration + `<r xmlns:p="urn:p"><s xmlns:p="" p:a="1"/></r>`, document.ErrMalformed},
		{"reserved prefix undeclaration", xml11Declaration + `<r xmlns:xml=""/>`, document.ErrMalformed},
		{"duplicate expanded attributes", xml11Declaration + `<r xmlns:p="urn:x" xmlns:q="urn:x" p:a="1" q:a="2"/>`, document.ErrMalformed},
		{"undeclaration in XML 1.0", `<r xmlns:p=""/>`, document.ErrMalformed},
		{"restricted XML 1.0 reference", "<r>&#x1;</r>", document.ErrMalformed},
		{"higher version", `<?xml version="1.2"?><r/>`, document.ErrUnsupported},
		{"DTD unavailable", xml11Declaration + "<!DOCTYPE r><r/>", document.ErrUnsupported},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got, err := o.ParseText(t.Context(), tc.input)
			if got != nil || !errors.Is(err, tc.want) {
				t.Fatalf("ParseText = %v, %v; want %v", got, err, tc.want)
			}
		})
	}

	if d, err := document.Parse(t.Context(), []byte(xml11Declaration+"<r/>"), document.Limits{}); d != nil || !errors.Is(err, document.ErrUnsupported) {
		t.Fatalf("default parser accepted XML 1.1: %v, %v", d, err)
	}

	if d, err := o.ParseText(t.Context(), "<r>\u0085\u2028\x7f</r>"); err != nil || d.Version() != "1.0" || d.Root().Text() != "\u0085\u2028\x7f" {
		t.Fatalf("implicit XML 1.0 was interpreted as XML 1.1: %v, %v", d, err)
	}

	// A CR/NEL pair near the tokenizer's chunk boundary must produce one LF.
	payload := strings.Repeat("x", 4095) + "\r\u0085&#1;"
	for _, little := range []bool{false, true} {
		input := encoded16(`<?xml version="1.1" encoding="UTF-16"?><r>`+payload+"</r>", little, true)
		doc, err := o.ParseReader(t.Context(), iotest.OneByteReader(bytes.NewReader(input)))
		if err != nil || doc.Root().Text() != strings.Repeat("x", 4095)+"\n\x01" {
			t.Fatalf("UTF-16/%v = %v, %v", little, doc, err)
		}

		limited := o
		limited.Limits = document.DefaultLimits()
		limited.Limits.MaxBytes = len(input) - 1
		if d, err := limited.Parse(t.Context(), input); d != nil || !errors.Is(err, document.ErrLimit) {
			t.Fatalf("input without room for all source bytes = %v, %v", d, err)
		}
	}
}

func TestXML11RecordSerializationAndCanonicalizationBoundary(t *testing.T) {
	t.Parallel()

	o := document.ParseOptions{Profile: document.XML11Profile}
	input := xml11Declaration + `<r xmlns:p="urn:x"><s xmlns:p="">&#1;</s><s><p:t/></s></r>`
	var result []*document.Document

	err := o.ReadRecords(t.Context(), strings.NewReader(input), document.RecordOptions{
		Path: []document.Name{{Local: "r"}, {Local: "s"}},
	}, func(d *document.Document) error {
		result = append(result, d)
		return nil
	})
	if err != nil || len(result) != 2 || result[0].Root().Text() != "\x01" || result[1].Root().Children()[0].Name().Space != "urn:x" {
		t.Fatalf("record outputs = %v, %v", result, err)
	}

	for _, d := range result {
		wire, err := d.XML(t.Context())
		if err != nil {
			t.Fatal(err)
		}

		if parsed, err := o.Parse(t.Context(), wire); err != nil || parsed.Version() != "1.1" {
			t.Fatalf("record serialization lost XML 1.1 = %v, %v", parsed, err)
		}

		if err := c14n.WriteDocument(t.Context(), io.Discard, d, c14n.Options{}); !errors.Is(err, document.ErrUnsupported) {
			t.Fatalf("canonicalization accepted an XML 1.1 record: %v", err)
		}
	}
}
