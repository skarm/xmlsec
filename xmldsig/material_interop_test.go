//go:build interop

package xmldsig_test

import (
	"crypto/x509"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestSignedMaterialXMLSec(t *testing.T) {
	tool, err := exec.LookPath("xmlsec1")
	if err != nil {
		t.Skip(err)
	}
	key := coreEC(t)
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	pub, doc := filepath.Join(dir, "public.pem"), filepath.Join(dir, "signed.xml")
	if err := os.WriteFile(pub, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range materialCases(t, key) {
		if err := os.WriteFile(doc, []byte(tc.source), 0o600); err != nil {
			t.Fatal(err)
		}
		output, err := exec.CommandContext(t.Context(), tool, "--verify", "--lax-key-search", "--pubkey-pem", pub, "--enabled-reference-uris", "same-doc", doc).CombinedOutput()
		if (err == nil) != tc.accepted || (err != nil && !strings.Contains(string(output), "Failure reason: SIGNATURE") && !strings.Contains(string(output), "Failure reason: REFERENCE")) {
			t.Errorf("%s: %v %s", tc.name, err, output)
		}
	}
}
