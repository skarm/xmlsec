//go:build interop

package interop_test

import (
	"bytes"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/reference"
)

func TestXPointerLibXML2(t *testing.T) {
	selected(t, "portable")
	fixture := newInteropFixture(t)
	const body = `<r xmlns:a="urn:a" xmlns:b="urn:b">
  <group ID="anchor">text<!--before--><a:item marker="1a"/><?p ignored?><other/><a:item marker="2a"><!--chosen--></a:item><b:item marker="1b"/><b:item marker="2b"/></group>
</r>`
	dir := t.TempDir()
	// libxml2 receives the explicit ID type through a DTD. The Go resolver
	// uses the corresponding application rule on the DTD-free snapshot.
	write(t, filepath.Join(dir, "source.xml"), []byte(`<!DOCTYPE r [<!ATTLIST group ID ID #IMPLIED>]>`+body))
	doc := xmlDoc(t, []byte(body))
	resolver, err := reference.NewSameDocumentResolverWithOptions(t.Context(), doc, reference.SameDocumentOptions{
		IDRules: []reference.IDAttributeRule{{Attribute: document.Name{Local: "ID"}}}, AllowXPointerSchemes: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	for _, test := range []struct {
		name    string
		pointer string
		marker  string
	}{
		{"id-relative", "element(anchor/3)", "2a"},
		{"absolute", "element(/1/1/5)", "2b"},
		{"fallback", "element(anchor/99)element(/1/1/1)", "1a"},
		{"namespace", "xmlns(k=urn:a) xpointer(/r/group/k:item[2])", "2a"},
		{"numeric-predicate", "xmlns(k=urn:a) xpointer(/r/group/k:item[ 02 ])", "2a"},
		{"unknown-scheme", "unsupported(fallback^)(nested)^^)element(anchor/3)", "2a"},
		{"namespace-rebinding", "xmlns(k=urn:a) xmlns(k=urn:b) xpointer(/r/group/k:item[2])", "2b"},
	} {
		t.Run(test.name, func(t *testing.T) {
			include := `<included xmlns:xi="http://www.w3.org/2001/XInclude"><xi:include href="source.xml" xpointer="` + test.pointer + `"/></included>`
			path := write(t, filepath.Join(dir, test.name+".xml"), []byte(include))
			args := []string{"--nonet", "--xinclude", "--xpath", "string(/included/*/@marker)", path}
			cmd := exec.CommandContext(t.Context(), "xmllint", args...)
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			out, err := cmd.Output()
			if err != nil {
				// libxml2 2.15.4 rejects unknown schemes instead of moving on.
				// Check the precise error, then compare the fallback target
				// independently. Go must still resolve the complete pointer.
				if test.name != "unknown-scheme" || !strings.Contains(stderr.String(), "XPointer evaluation failed: #"+test.pointer) {
					t.Fatalf("xmllint: %v: %s", err, stderr.String())
				}
				t.Log("libxml2 rejected the unknown scheme, checking the element part separately")
				write(t, path, []byte(strings.Replace(include, test.pointer, "element(anchor/3)", 1)))
				out, _ = command(t, fixture, true, nil, "xmllint", args...)
			}
			resolved, err := resolver.Resolve(t.Context(), "#"+test.pointer)
			if err != nil {
				t.Fatal(err)
			}

			marker, ok := resolved.Target().Attribute(document.Name{Local: "marker"})
			if !ok || marker != test.marker || strings.TrimSpace(string(out)) != marker {
				t.Fatalf("pointer %q: Go marker %q, libxml2 marker %q, want %q", test.pointer, marker, out, test.marker)
			}
		})
	}
}
