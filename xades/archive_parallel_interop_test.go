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

func TestParallelArchiveJDKOpenSSL(t *testing.T) {
	raw, chain := parallelArchive(t)
	dir := t.TempDir()
	for file, data := range map[string][]byte{"signed.xml": raw, "leaf.der": chain.Leaf.Raw, "root.pem": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: chain.Root.Raw})} {
		if err := os.WriteFile(filepath.Join(dir, file), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	exports := []string{"--add-exports", "java.xml.crypto/com.sun.org.apache.xml.internal.security=ALL-UNNAMED", "--add-exports", "java.xml.crypto/com.sun.org.apache.xml.internal.security.c14n=ALL-UNNAMED"}
	if out, err := exec.CommandContext(t.Context(), "javac", append(exports, "-d", dir, "testdata/BaselineProperties.java", "testdata/ArchiveParallel.java")...).CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	if out, err := exec.CommandContext(t.Context(), "java", append(exports, "-cp", dir, "ArchiveParallel", dir)...).CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	for i := range 3 {
		for j := range 2 {
			cmd := exec.CommandContext(t.Context(), "openssl", "ts", "-verify", "-token_in", "-in", strconv.Itoa(i)+".der", "-data", strconv.Itoa(j)+".bin", "-CAfile", "root.pem", "-attime", strconv.FormatInt(testcert.Now().Unix()+1, 10))
			cmd.Dir = dir
			out, err := cmd.CombinedOutput()
			if (err == nil) != (i/2 == j) || err != nil && !bytes.Contains(out, []byte("message imprint mismatch")) {
				t.Fatalf("token %d input %d: %v %s", i, j, err, out)
			}
		}
	}
}
