//go:build interop

package transform_test

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// TestSchemaHostsElementpath compares XDM operations in XPath and on XSLT
// document copies. The peer validates a fresh tree and evaluates the same
// expressions independently. It does not interpret XSLT instructions.
func TestSchemaHostsElementpath(t *testing.T) {
	python := os.Getenv("XMLSEC_XDM_PYTHON")
	if python == "" {
		t.Skip("set XMLSEC_XDM_PYTHON to Python with xmlschema 4.3.2 and elementpath 5.1.4")
	}
	src, err := json.Marshal(map[string]any{"schema": typedSchema, "input": typedInstance, "invalid": schemaInvalidInputs(), "expressions": schemaProbes()})
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), python, "testdata/schema_profile.py")
	cmd.Stdin = bytes.NewReader(src)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("independent schema host: %v\n%s", err, out)
	}
	nilled, values, ok := strings.Cut(strings.TrimSpace(string(out)), "\n")
	if !ok || (nilled != "1" && nilled != "0") || values != profileAnswers {
		t.Fatalf("unexpected peer output: %q", out)
	}
	t.Logf("elementpath nilled atomization count %s, excluded from comparison (XDM requires 0)", nilled)
	compareProfileValues(t, values)
	checkInvalidCopies(t)
}

func TestSchemaCopiesJAXP(t *testing.T) {
	dir := t.TempDir()
	inputs := append([]string{schemaWhitespace, sourceWhitespace, typedSchema, typedInstance}, schemaInvalidInputs()...)
	args := make([]string, len(inputs)+1)
	args[0] = "testdata/SchemaCopies.java"
	for i, data := range inputs {
		file := filepath.Join(dir, strconv.Itoa(i)+".xml")
		if err := os.WriteFile(file, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
		args[i+1] = file
	}
	out, err := exec.CommandContext(t.Context(), "java", args...).CombinedOutput()
	if err != nil {
		t.Fatalf("JAXP: %v\n%s", err, out)
	}
	spaces, rest, ok := strings.Cut(strings.TrimSpace(string(out)), "\n")
	if !ok {
		t.Fatalf("missing JAXP whitespace control %s", out)
	}
	checkWhitespaceIsolation(t, spaces)
	validated, stripped, ok := strings.Cut(rest, "\n")
	if !ok || validated == stripped {
		t.Fatalf("missing typed and stripped JAXP controls: %s", out)
	}
	checkNilledCopies(t, validated, stripped)
	checkInvalidCopies(t)
}
