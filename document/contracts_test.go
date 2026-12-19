package document_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/skarm/xmlsec/document"
)

type xmlContract struct{ ID, Good, Bad, External, BadExternal string }

func contracts(t *testing.T) []xmlContract {
	t.Helper()
	raw, err := os.ReadFile("testdata/xml-contracts.json")
	if err != nil {
		t.Fatal(err)
	}
	var rows []xmlContract
	if err = json.Unmarshal(raw, &rows); err != nil || len(rows) != 190 {
		t.Fatal(len(rows), err)
	}
	return rows
}

func (c xmlContract) input(good bool) ([]byte, string) {
	value, external := c.Good, c.External
	if !good {
		value, external = c.Bad, c.BadExternal
	}
	if strings.Contains(value, "8859-1") || strings.HasSuffix(c.ID, "TRANSPORT-ENCODING") {
		value = strings.ReplaceAll(value, "é", "\xe9")
	}
	return []byte(value), external
}

func (c xmlContract) parse(ctx context.Context, good bool) (*document.Document, error) {
	src, external := c.input(good)
	o := document.ParseOptions{Profile: document.DTDProfile, BaseURI: "https://example.test/a/doc", Report: func(document.Diagnostic) {}, AllowUndeclared: true}
	if strings.HasSuffix(c.ID, "TRANSPORT-ENCODING") {
		o.TransportEncoding = "ISO-8859-1"
	}
	o.EntityResolver = func(_ context.Context, id, base string) (io.ReadCloser, string, error) {
		if id != "ext" || base != o.BaseURI {
			return nil, "", document.ErrUnsupported
		}
		return io.NopCloser(strings.NewReader(external)), "https://example.test/b/ext", nil
	}
	return o.Parse(ctx, src)
}

func TestXMLContracts(t *testing.T) {
	for _, c := range contracts(t) {
		t.Run(c.ID, func(t *testing.T) {
			d, err := c.parse(t.Context(), true)
			if err != nil {
				t.Fatal(err)
			}
			var b bytes.Buffer
			if _, err = d.WriteXML(t.Context(), &b, 1<<16); err != nil {
				t.Fatal(err)
			}
			o := document.ParseOptions{Profile: document.DTDProfile}
			again, err := o.Parse(t.Context(), b.Bytes())
			if err != nil || again.Root().Name() != d.Root().Name() || again.Root().Text() != d.Root().Text() {
				t.Fatal(b.String(), err)
			}
			if bad, e := c.parse(t.Context(), false); bad != nil || e == nil {
				t.Fatalf("accepted %q", c.Bad)
			}
		})
	}
}

func TestXMLProcessingOptions(t *testing.T) {
	for _, tc := range []struct {
		value         string
		names, tokens bool
	}{{"a b", true, true}, {"a :b", true, true}, {"a  b", false, false}, {"1 b", false, true}, {"a\tb", false, false}, {"", false, false}, {"a /", false, false}, {"a ", false, false}, {" a", false, false}} {
		if document.ValidNames(tc.value) != tc.names || document.ValidNmtokens(tc.value) != tc.tokens {
			t.Fatal(tc.value)
		}
	}
	var got []string
	o := document.ParseOptions{Profile: document.DTDProfile, Report: func(d document.Diagnostic) { got = append(got, d.Code+"="+d.Name) }}
	parse := func(s string, want string) *document.Document {
		t.Helper()
		got = nil
		d, e := o.ParseText(t.Context(), s)
		if e != nil || strings.Join(got, ",") != want {
			t.Fatal(s, e, got)
		}
		return d
	}
	parse(`<!DOCTYPE r [<!ELEMENT r (a)><!ENTITY e "a"><!ENTITY e "b"><!ATTLIST r b CDATA "1" b CDATA "2">]><r/>`, "duplicate-entity=e,duplicate-attribute=b,undeclared-element=a")
	parse("<é/>", "non-nfc=")
	got = nil
	if d, e := o.ParseText(t.Context(), "<r></s>\x00\x01"); d != nil || e == nil || len(got) != 2 {
		t.Fatal(e, got)
	}
	o.SkipExternal = true
	parse(`<!DOCTYPE r SYSTEM "x"><r/>`, "skipped-subset=x")
	d := parse(`<!DOCTYPE r [<!ENTITY x SYSTEM "x">]><r>a&x;b</r>`, "skipped-entity=x")
	if d.Root().Text() != "ab" {
		t.Fatal(d.Root().Text())
	}
	const subset = `<!DOCTYPE r [<!ELEMENT r ANY><!ATTLIST r a CDATA "early"><!ENTITY % x SYSTEM "p">%x;<!ATTLIST r b CDATA "late"><!ENTITY y "y">]><r/>`
	for _, standalone := range []bool{false, true} {
		raw := subset
		if standalone {
			raw = `<?xml version="1.0" standalone="yes"?>` + raw
		}
		r := parse(raw, "skipped-parameter=x").Root()
		if a, _ := r.Attribute(document.Name{Local: "a"}); a != "early" {
			t.Fatal(a)
		}
		if _, ok := r.Attribute(document.Name{Local: "b"}); ok != standalone {
			t.Fatal("unread declaration", standalone)
		}
	}
	o.Report = nil
	if _, e := o.ParseText(t.Context(), subset); e == nil {
		t.Fatal("silent omission")
	}
	if id, e := document.EscapeSystemID("a%20é x?y"); e != nil || id != "a%20%C3%A9%20x?y" {
		t.Fatal(id, e)
	}
	if _, e := document.EscapeSystemID("a#b"); e == nil {
		t.Fatal("fragment")
	}
}

func TestXMLTransportAndResolution(t *testing.T) {
	ctx := t.Context()
	o := document.ParseOptions{Profile: document.DTDProfile, TransportEncoding: "iso-8859-1"}
	for _, s := range []string{"<r>\xe9</r>", `<!DOCTYPE r [<!ENTITY x "` + "\xe9" + `">]><r>&x;</r>`} {
		d, e := o.Parse(ctx, []byte(s))
		if e != nil || d.Root().Text() != "é" {
			t.Fatal(s, e)
		}
	}
	for _, s := range []string{"\xef\xbb\xbf<r/>", `<?xml version="1.0" encoding="UTF-8"?><r/>`} {
		if d, e := o.Parse(ctx, []byte(s)); d != nil || e == nil {
			t.Fatal(s)
		}
	}
	if _, e := o.ParseText(ctx, "<r/>"); e == nil {
		t.Fatal("transport applied to characters")
	}
	o.TransportEncoding = "ASCII"
	if _, err := o.Parse(ctx, []byte(`<?xml version="1.0" encoding="US-ASCII"?><r/>`)); err != nil {
		t.Fatal(err)
	}
	o.TransportEncoding = ""
	o.BaseURI = "https://example.test/a/document"
	o.EntityResolver = func(_ context.Context, id, base string) (io.ReadCloser, string, error) {
		switch id {
		case "external":
			return io.NopCloser(strings.NewReader(`<!ENTITY x SYSTEM "é x"><!NOTATION n PUBLIC " a   b " "app data">`)), "https://example.test/b/dtd", nil
		case "é x":
			if encoded, e := document.EscapeSystemID(id); e != nil || encoded != "%C3%A9%20x" || base != "https://example.test/b/dtd" {
				t.Fatal(base, encoded, e)
			}
			return io.NopCloser(strings.NewReader("loaded")), "https://example.test/b/data", nil
		default:
			return nil, "", document.ErrUnsupported
		}
	}
	d, e := o.ParseText(ctx, `<!DOCTYPE r SYSTEM "external"><r>&x;</r>`)
	if e != nil || d.Root().Text() != "loaded" {
		t.Fatal(e)
	}
	info, ok := d.DTD()
	n := info.Notations["n"]
	registry := func(item document.Notation) (string, error) {
		if item.PublicID == "a b" && item.SystemID == "app data" {
			return "application/example", nil
		}
		return "", document.ErrUnsupported
	}
	if kind, err := document.ResolveNotation(d, "n", registry); err != nil || kind != "application/example" {
		t.Fatal(kind, err)
	}
	if _, err := document.ResolveNotation(d, "missing", registry); err == nil {
		t.Fatal("undeclared notation")
	}
	if !ok || n.PublicID != "a b" || n.SystemID != "app data" || n.BaseURI != "https://example.test/b/dtd" {
		t.Fatal(n)
	}
	o.EntityResolver = func(context.Context, string, string) (io.ReadCloser, string, error) {
		return io.NopCloser(strings.NewReader(`<?xml version="1.1" encoding="UTF-8"?><a/>`)), "urn:entity", nil
	}
	if _, err := o.ParseText(ctx, `<!DOCTYPE r [<!ENTITY a SYSTEM "ext">]><r>&a;</r>`); err == nil {
		t.Fatal("1.1 external entity inside 1.0")
	}
}
