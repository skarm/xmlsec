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
	"time"

	"github.com/skarm/xmlsec/internal/testutil/testcert"
)

func TestHistoryScopeJDKOpenSSL(t *testing.T) {
	c, archive, unprotected := historyScope(t)
	dir := t.TempDir()
	for name, data := range map[string][]byte{"archive.xml": archive, "lt.xml": unprotected, "leaf.der": c.Leaf.Raw, "tsa.der": c.TSA.Raw, "root.der": c.Root.Raw, "root.pem": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Root.Raw})} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	exports := []string{"--add-exports", "java.xml.crypto/com.sun.org.apache.xml.internal.security=ALL-UNNAMED", "--add-exports", "java.xml.crypto/com.sun.org.apache.xml.internal.security.c14n=ALL-UNNAMED"}
	if out, err := exec.CommandContext(t.Context(), "javac", append(exports, "-d", dir, "testdata/BaselineProperties.java", "testdata/HistoryScope.java")...).CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	now := testcert.Now().Add(48 * time.Hour)
	past := testcert.Now().Add(30 * time.Minute)
	if out, err := exec.CommandContext(t.Context(), "java", append(exports, "-cp", dir, "HistoryScope", dir, now.Format(time.RFC3339), past.Format(time.RFC3339))...).CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	for _, tc := range []struct {
		token, input string
		at           time.Time
		reason       string
	}{
		{"archive", "complete", now, ""}, {"archive", "omitted", now, "message imprint mismatch"}, {"earlier", "value", past, ""}, {"earlier", "value", now, "certificate has expired"},
	} {
		cmd := exec.CommandContext(t.Context(), "openssl", "ts", "-verify", "-token_in", "-in", tc.token+".der", "-data", tc.input+".bin", "-CAfile", "root.pem", "-attime", strconv.FormatInt(tc.at.Unix(), 10))
		cmd.Dir = dir
		out, err := cmd.CombinedOutput()
		if (err == nil) != (tc.reason == "") || !bytes.Contains(out, []byte(tc.reason)) {
			t.Fatalf("%+v %v %s", tc, err, out)
		}
	}
}
