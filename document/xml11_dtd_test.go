package document_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/skarm/xmlsec/document"
)

func TestXML11DTDProfileEntitiesAndAttributeDefaults(t *testing.T) {
	t.Parallel()

	const declaration = `<?xml version="1.1" encoding="UTF-16"?>`
	source := declaration + "\u0085" + `<!DOCTYPE p:r [
<!ENTITY % attributes '<!ATTLIST p:r a CDATA "A&#x1;&#x85;&#x2028;">'>
%attributes;
<!ENTITY text "entity&#x1;&#x85;&#x2028;">
<!ENTITY element "<s xmlns:p=''><child xmlns:p='urn:again' p:attr='v'/></s>">
]><p:r xmlns:p="urn:root">before` + "\r\u0085\u2028" + `&text;&element;</p:r>`
	o := document.ParseOptions{Profile: document.XML11DTDProfile}

	text, err := o.ParseText(t.Context(), source)
	if err != nil {
		t.Fatal(err)
	}

	assertXML11DTD(t, text)

	wire := encoded16(source, true, true)
	withEncoding, err := o.ParseReader(t.Context(), iotest.OneByteReader(bytes.NewReader(wire)))
	if err != nil {
		t.Fatal(err)
	}

	assertXML11DTD(t, withEncoding)
}

func TestXML11SerializationRejectsLossyMarkup(t *testing.T) {
	t.Parallel()

	const src = xml11Declaration + `<!DOCTYPE r [
<!ENTITY line "<?label a&#x85;b?><!--a&#x2028;b-->">
]><r>&line;</r>`
	d, err := (document.ParseOptions{Profile: document.XML11DTDProfile}).ParseText(t.Context(), src)
	if err != nil {
		t.Fatal(err)
	}

	children := d.Root().Node().Children()
	if len(children) != 2 || children[0].Value() != "a\u0085b" || children[1].Value() != "a\u2028b" {
		t.Fatalf("entity produced unexpected comment or processing instruction: %v", children)
	}

	if wire, err := d.XML(t.Context()); wire != nil || err == nil {
		t.Fatalf("lossy XML 1.1 markup was accepted: %q, %v", wire, err)
	}
}

func assertXML11DTD(t *testing.T, d *document.Document) {
	t.Helper()

	r := d.Root()
	if d.Version() != "1.1" || r.Name() != (document.Name{Space: "urn:root", Local: "r"}) || r.Text() != "before\n\nentity\x01\u0085\u2028" {
		t.Fatalf("XML 1.1 DTD result = %q, %v, %q", d.Version(), r.Name(), r.Text())
	}

	if a, ok := r.Attribute(document.Name{Local: "a"}); !ok || a != "A\x01\u0085\u2028" {
		t.Fatalf("XML 1.1 DTD default = %q, %v", a, ok)
	}

	child := r.Children()[0]
	if prefix, ok := child.Namespace("p"); prefix != "" || ok {
		t.Fatalf("DTD entity failed to remove a named binding: %q, %v", prefix, ok)
	}

	if a, ok := child.Children()[0].Attribute(document.Name{Space: "urn:again", Local: "attr"}); !ok || a != "v" {
		t.Fatalf("DTD entity failed to restore a named binding: %q, %v", a, ok)
	}
}

func TestXML11DTDExternalEntityVersionAndNormalization(t *testing.T) {
	t.Parallel()

	const base = "https://example.test/records.xml"
	const source = `<!DOCTYPE r SYSTEM "records.dtd"><r>&value;</r>`
	for _, tc := range []struct {
		name, xmlVersion, textDeclaration, payload string
		want                                       error
	}{
		{"unlabeled entity inherits the XML 1.1 document rules", xml11Declaration, "", "a\r\u0085b\u2028c&#1;", nil},
		{"XML 1.0 entity inherits the XML 1.1 document rules", xml11Declaration, `<?xml version="1.0" encoding="UTF-8"?>`, "a\r\u0085b\u2028c&#1;", nil},
		{"XML 1.1 entity", xml11Declaration, `<?xml version="1.1" encoding="UTF-8"?>`, "a\r\u0085b\u2028c&#1;", nil},
		{"XML 1.0 cannot include a declared XML 1.1 entity", "", `<?xml version="1.1" encoding="UTF-8"?>`, "plain", document.ErrMalformed},
		{"invalid literal in XML 1.1", xml11Declaration, `<?xml encoding="UTF-8"?>`, "a\x7f", document.ErrMalformed},
		{"forbidden separator in text declaration", xml11Declaration, "<?xml version='1.1'\u0085encoding='UTF-8'?>", "plain", document.ErrMalformed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var closed int
			o := document.ParseOptions{
				Profile: document.XML11DTDProfile, BaseURI: base,
				EntityResolver: func(_ context.Context, system, parent string) (io.ReadCloser, string, error) {
					switch {
					case system == "records.dtd" && parent == base:
						return &entityReader{Reader: strings.NewReader(`<!ENTITY value SYSTEM "value.xml">`), closed: &closed}, "https://example.test/records.dtd", nil
					case system == "value.xml" && parent == "https://example.test/records.dtd":
						return &entityReader{Reader: strings.NewReader(tc.textDeclaration + tc.payload), closed: &closed}, "https://example.test/value.xml", nil
					default:
						t.Errorf("unexpected resource %q from %q", system, parent)
						return nil, "", document.ErrUnsupported
					}
				},
			}

			got, err := o.ParseText(t.Context(), tc.xmlVersion+source)
			if !errors.Is(err, tc.want) || (got != nil) != (tc.want == nil) || closed != 2 {
				t.Fatalf("external XML = %v, %v; want %v with both sources closed, closed %d", got, err, tc.want, closed)
			}

			if got != nil && got.Root().Text() != "a\nb\nc\x01" {
				t.Fatalf("wrong normalization of external entity: %q", got.Root().Text())
			}
		})
	}
}
