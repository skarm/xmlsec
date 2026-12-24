//go:build interop

package xades_test

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/xades"
)

func TestExplicitIncludesJDK(t *testing.T) {
	dir := t.TempDir()
	signed, cert, opts := includePair(t)
	source := includeSource(t, `<x:Include URI="#local"/><x:Include URI="sig.xml#data" referencedData="1"/><x:Include URI="other.xml#part"/><x:Include URI="sig.xml#data" referencedData="false"/><x:Include URI="#local"/>`)
	doc, _ := tree.Unwrap(source)
	other, _ := tree.Unwrap(opts.Properties["other.xml#qp"])
	write := func(name string, raw []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("cert.der", cert)
	for path, d := range map[string]*tree.Document{"sig.xml": signed, "source.xml": doc, "other.xml": other} {
		raw, err := d.XML(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		write(path, raw)
	}
	var buf bytes.Buffer
	if _, err := xades.WriteIncludeInput(t.Context(), &buf, source, opts); err != nil {
		t.Fatal(err)
	}
	write("input.bin", buf.Bytes())
	if out, err := exec.CommandContext(t.Context(), "java", "testdata/IncludeInput.java", dir).CombinedOutput(); err != nil {
		t.Fatalf("JDK Include: %v\n%s", err, out)
	}
}
