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
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/xades"
)

func TestValidationTimeJDK(t *testing.T) {
	dir := t.TempDir()
	for _, kind := range []string{stampArchive, stampBoth, stampRefs} {
		for _, distributed := range []bool{false, true} {
			folder := filepath.Join(dir, kind+strconv.FormatBool(distributed))
			if err := os.Mkdir(folder, 0o700); err != nil {
				t.Fatal(err)
			}
			doc, cert, stamp, opts := validationTimeFixture(t, kind, distributed, nil)
			write := func(file string, data []byte) {
				t.Helper()
				if err := os.WriteFile(filepath.Join(folder, file), data, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			write("leaf.der", cert.Leaf.Raw)
			write("root.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Root.Raw}))
			raw, err := doc.XML(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			write("sig.xml", raw)
			if distributed {
				other, _ := tree.Unwrap(opts.Properties["other.xml#qp"])
				raw, err := other.XML(t.Context())
				if err != nil {
					t.Fatal(err)
				}
				write("other.xml", raw)
			}
			var buf bytes.Buffer
			if _, err := xades.WriteValidationTimestampInput(t.Context(), &buf, stamp, opts); err != nil {
				t.Fatal(err)
			}
			write("input.bin", buf.Bytes())
		}
	}
	exports := []string{"--add-exports", "java.xml.crypto/com.sun.org.apache.xml.internal.security=ALL-UNNAMED", "--add-exports", "java.xml.crypto/com.sun.org.apache.xml.internal.security.c14n=ALL-UNNAMED"}
	if out, err := exec.CommandContext(t.Context(), "javac", append(exports, "-d", dir, "testdata/BaselineProperties.java", "testdata/BaselineValidation.java", "testdata/ValidationTime.java")...).CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	if out, err := exec.CommandContext(t.Context(), "java", append(exports, "-cp", dir, "ValidationTime", dir)...).CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}

	for _, kind := range []string{stampArchive, stampBoth, stampRefs} {
		for _, distributed := range []bool{false, true} {
			folder := filepath.Join(dir, kind+strconv.FormatBool(distributed))
			for _, input := range []string{"input.bin", "later.bin"} {
				cmd := exec.CommandContext(t.Context(), "openssl", "ts", "-verify", "-token_in", "-in", "token.der", "-data", input, "-CAfile", "root.pem", "-attime", strconv.FormatInt(testcert.Now().Unix(), 10))
				cmd.Dir = folder
				out, err := cmd.CombinedOutput()
				if (err == nil) != (input == "input.bin") || err != nil && !bytes.Contains(out, []byte("message imprint mismatch")) {
					t.Fatalf("%s %s: %v %s", kind, input, err, out)
				}
			}
		}
	}
}
