//go:build interop

package xades_test

import (
	"bytes"
	"encoding/asn1"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/skarm/xmlsec/internal/testutil/testcert"
)

func TestArchivedSealJDKOpenSSL(t *testing.T) {
	raw, c := archivedSeal(t)
	dir := t.TempDir()
	for file, contents := range map[string][]byte{"sig.xml": raw, "leaf.der": c.Leaf.Raw, "root.pem": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Root.Raw})} {
		if err := os.WriteFile(filepath.Join(dir, file), contents, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	exports := []string{"--add-exports", "java.xml.crypto/com.sun.org.apache.xml.internal.security=ALL-UNNAMED", "--add-exports", "java.xml.crypto/com.sun.org.apache.xml.internal.security.c14n=ALL-UNNAMED"}
	if out, err := exec.CommandContext(t.Context(), "javac", append(exports, "-d", dir, "testdata/BaselineProperties.java", "testdata/AdESSealing.java", "testdata/ArchivedSeal.java")...).CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	if out, err := exec.CommandContext(t.Context(), "java", append(exports, "-cp", dir, "ArchivedSeal", dir)...).CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	der, err := os.ReadFile(filepath.Join(dir, "record.der"))
	if err != nil {
		t.Fatal(err)
	}
	for range 4 {
		var fields []asn1.RawValue
		if rest, err := asn1.Unmarshal(der, &fields); err != nil || len(rest) != 0 || len(fields) == 0 {
			t.Fatal("DER record", err)
		}
		der = fields[len(fields)-1].FullBytes
	}
	if err := os.WriteFile(filepath.Join(dir, "seal.der"), der, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, token := range []string{"archive", "seal"} {
		for _, input := range []string{token, "omitted"} {
			cmd := exec.CommandContext(t.Context(), "openssl", "ts", "-verify", "-token_in", "-in", token+".der", "-data", input+".bin", "-CAfile", "root.pem", "-attime", strconv.FormatInt(testcert.Now().Unix()+2, 10))
			cmd.Dir = dir
			out, err := cmd.CombinedOutput()
			if (err == nil) != (input == token) || err != nil && !bytes.Contains(out, []byte("message imprint mismatch")) {
				t.Fatalf("%s %s: %v %s", token, input, err, out)
			}
		}
	}
}
