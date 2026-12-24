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

func TestRenewBaselineArchiveJDKOpenSSL(t *testing.T) {
	dir := t.TempDir()
	exports := []string{"--add-exports", "java.xml.crypto/com.sun.org.apache.xml.internal.security=ALL-UNNAMED", "--add-exports", "java.xml.crypto/com.sun.org.apache.xml.internal.security.c14n=ALL-UNNAMED"}
	if out, err := exec.CommandContext(t.Context(), "javac", append(exports, "-d", dir, "testdata/BaselineProperties.java", "testdata/BaselineArchive.java")...).CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	for _, counter := range []bool{false, true} {
		raw, c, other := renewedArchive(t, counter)
		for filename, data := range map[string][]byte{"signed.xml": raw, "leaf.der": c.Leaf.Raw, "other.der": other.Leaf.Raw, "other-ca.der": other.Root.Raw, "root.der": c.Root.Raw, "root.pem": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Root.Raw})} {
			if err := os.WriteFile(filepath.Join(dir, filename), data, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if out, err := exec.CommandContext(t.Context(), "java", append(exports, "-cp", dir, "BaselineArchive", dir, strconv.FormatBool(counter))...).CombinedOutput(); err != nil {
			t.Fatalf("%v %s", err, out)
		}
		for i := range 2 {
			for j := range 2 {
				cmd := exec.CommandContext(t.Context(), "openssl", "ts", "-verify", "-token_in", "-in", strconv.Itoa(i)+".der", "-data", strconv.Itoa(j)+".bin", "-CAfile", "root.pem", "-attime", strconv.FormatInt(testcert.Now().Unix(), 10))
				cmd.Dir = dir
				out, err := cmd.CombinedOutput()
				if (err == nil) != (i == j) || err != nil && !bytes.Contains(out, []byte("message imprint mismatch")) {
					t.Fatalf("counter %v token %d input %d: %v %s", counter, i, j, err, out)
				}
			}
		}
	}
}
