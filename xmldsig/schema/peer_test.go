//go:build interop

package schema_test

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/xmldsig/schema"
)

func TestGrammarPeer(t *testing.T) {
	c, e := load(t, os.Getenv("XMLDSIG_SCHEMA")), load(t, os.Getenv("XMLDSIG11_SCHEMA"))
	if _, err := schema.Compile(t.Context(), c, e); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	write := func(name string, b []byte) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	write("core.xsd", c)
	write("extra.xsd", bytes.Replace(e, []byte("<import namespace"), []byte(`<import schemaLocation="core.xsd" namespace`), 1))
	grammar(t, func(t *testing.T, n document.Name, xml string, want bool) {
		file := "core.xsd"
		if strings.Contains(n.Space, "xmldsig11") {
			file = "extra.xsd"
		}
		probe := write("probe.xsd", []byte(`<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema" xmlns:t="`+n.Space+`"><xs:import namespace="`+n.Space+`" schemaLocation="`+file+`"/><xs:element name="probe" type="t:`+n.Local+`"/></xs:schema>`))
		cmd := exec.CommandContext(t.Context(), "xmllint", "--nonet", "--noout", "--schema", probe, "-")
		cmd.Stdin = strings.NewReader(xml)
		out, err := cmd.CombinedOutput()
		if (err == nil) != want || !want && !strings.Contains(string(out), "fails to validate") {
			t.Errorf("%v %s", err, out)
		}
	})
}
