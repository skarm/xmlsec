//go:build interop

package schema_test

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestSchemaValuesJDK(t *testing.T) {
	load(t)
	dir := t.TempDir()
	for i, c := range append(cases(), extensionCases()...) {
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("%t-%d.xml", c.valid, i)), []byte(c.raw), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if out, err := exec.CommandContext(t.Context(), "java", "testdata/SchemaValues.java", os.Getenv("SAML_SCHEMA_DIR"), dir).CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
}
