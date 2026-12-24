//go:build interop

package xades_test

import (
	"bytes"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/skarm/xmlsec/internal/testutil/testcert"
)

func TestIssuedLTJDKOpenSSL(t *testing.T) {
	raw, c, revoked := issuedLT(t)
	dir := t.TempDir()
	for file, contents := range map[string][]byte{"sig.xml": raw, "leaf.der": c.Leaf.Raw, "root.der": c.Root.Raw, "tsa.der": c.TSA.Raw, "revoked.crl": revoked, "root.pem": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Root.Raw})} {
		if err := os.WriteFile(filepath.Join(dir, file), contents, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	exports := []string{"--add-exports", "java.xml.crypto/com.sun.org.apache.xml.internal.security=ALL-UNNAMED", "--add-exports", "java.xml.crypto/com.sun.org.apache.xml.internal.security.c14n=ALL-UNNAMED"}
	if out, err := exec.CommandContext(t.Context(), "javac", append(exports, "-d", dir, "testdata/BaselineProperties.java", "testdata/BaselineValidation.java", "testdata/AdESSealing.java", "testdata/IssuedLT.java")...).CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	if out, err := exec.CommandContext(t.Context(), "java", append(exports, "-cp", dir, "IssuedLT", dir)...).CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	cmd := exec.CommandContext(t.Context(), "openssl", "ts", "-verify", "-token_in", "-in", "token.der", "-data", "value.bin", "-CAfile", "root.pem", "-attime", strconv.FormatInt(testcert.Now().Unix(), 10))
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	detail := exec.CommandContext(t.Context(), "openssl", "ts", "-reply", "-token_in", "-in", "token.der", "-text")
	detail.Dir = dir
	if out, err := detail.CombinedOutput(); err != nil || !bytes.Contains(bytes.Join(bytes.Fields(out), []byte(" ")), []byte("Oct 8 11:59:59 2026 GMT")) {
		t.Fatalf("%v %s", err, out)
	}
}
