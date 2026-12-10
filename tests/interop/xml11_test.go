//go:build interop

package interop_test

import (
	"bytes"
	"encoding/base64"
	"path/filepath"
	"strings"
	"testing"

	"github.com/skarm/xmlsec/document"
)

func TestXML11JAXP(t *testing.T) {
	selected(t, "portable")

	f := newInteropFixture(t)
	source := filepath.Join(f.root, "tests", "interop", "testdata", "XML11Oracle.java")
	compileJava(t, f)
	command(t, f, true, nil, "javac", "-cp", f.work, "-d", f.work, source)

	opts := document.ParseOptions{Profile: document.XML11Profile}
	prefix := `<?xml version="1.1"?>`
	input := prefix + `<root xmlns:p="urn:p" a="A` + "\r\u0085\u2028" +
		`B&#x85;&#x1;"><child xmlns:p="">α` + "\r\u0085\u2028" + `β&#x85;&#x1;</child></root>`
	original := write(t, filepath.Join(f.work, "xml11-input.xml"), []byte(input))
	native := java(t, f, "XML11Oracle", original)
	doc, err := opts.ParseText(t.Context(), input)
	if err != nil {
		t.Fatal(err)
	}

	root := doc.Root()
	child := root.Children()[0]
	value, _ := root.Attribute(document.Name{Local: "a"})
	base, _ := root.Namespace("p")
	undeclared, _ := child.Namespace("p")
	encode := base64.StdEncoding.EncodeToString
	want := strings.Join([]string{
		doc.Version(), encode([]byte(value)), encode([]byte(child.Text())),
		encode([]byte(base)), encode([]byte(undeclared)), "",
	}, "\n")
	if !bytes.Equal(native, []byte(want)) {
		t.Fatalf("JAXP snapshot = %q; Go snapshot = %q", native, want)
	}

	wire, err := doc.XML(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	roundTrip := write(t, filepath.Join(f.work, "xml11-output.xml"), wire)
	if reparsed := java(t, f, "XML11Oracle", roundTrip); !bytes.Equal(reparsed, native) {
		t.Fatalf("JAXP round trip = %q; original = %q", reparsed, native)
	}

	invalid := []string{
		prefix + "<r>\x01</r>",
		prefix + `<r xmlns:p="urn:p"><p:child xmlns:p=""/></r>`,
		prefix + "<r>&#0;</r>",
	}
	for i, xml := range invalid {
		if got, err := opts.ParseText(t.Context(), xml); got != nil || err == nil {
			t.Fatalf("Go accepted invalid case %d: %v, %v", i, got, err)
		}

		path := write(t, filepath.Join(f.work, "xml11-invalid.xml"), []byte(xml))
		command(t, f, false, nil, "java", "-cp", f.work, "XML11Oracle", path, "parse-only")
	}
}
