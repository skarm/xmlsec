//go:build interop

package xades_test

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestPropertySchemasJDK(t *testing.T) {
	schema := propertySchemas(t)
	dir := t.TempDir()
	for i, tc := range schemaCases() {
		_, err := schema.Validate(t.Context(), baselineDocument(t, tc.raw))
		if (err == nil) != tc.valid {
			t.Fatal(tc.name, err)
		}
		name := fmt.Sprintf("%t-%d.xml", tc.valid, i)
		if err := os.WriteFile(filepath.Join(dir, name), []byte(tc.raw), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if out, err := exec.CommandContext(t.Context(), "java", "testdata/BaselineSchema.java", os.Getenv("XADES_SCHEMA_DIR"), dir).CombinedOutput(); err != nil {
		t.Fatalf("JDK properties: %v\n%s", err, out)
	}
}
