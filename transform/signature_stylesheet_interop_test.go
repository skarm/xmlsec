//go:build interop

package transform_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestSignatureStylesheetLibXSLT(t *testing.T) {
	tool, err := exec.LookPath("xsltproc")
	if err != nil {
		t.Skip(err)
	}
	p := filepath.Join(t.TempDir(), "transform.xsl")
	if err := os.WriteFile(p, []byte(signatureStyle), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), tool, "--nonet", p, "-")
	cmd.Stdin = strings.NewReader(signatureInput)
	out, err := cmd.Output()
	if err != nil || string(out) != "SGk=" || string(out) != signatureOutput(t, false) {
		t.Fatal(string(out), err)
	}
}
