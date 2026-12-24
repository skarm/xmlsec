//go:build interop

package xades_test

import (
	"bytes"
	"crypto"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/xmldsig"
)

func TestAdESCreationJDK(t *testing.T) {
	dir := t.TempDir()
	for label, trace := range map[string]creationTrace{"256": recordCreation(t, xmldsig.ECDSASHA256, crypto.SHA256), "384": recordCreation(t, xmldsig.ECDSASHA384, crypto.SHA384)} {
		for suffix, data := range map[string][]byte{"root": trace.root, "crl": trace.status, "xml": trace.xml, "der": trace.certificate, "digest": trace.digest, "info": trace.info, "0": trace.references[0], "1": trace.references[1]} {
			if err := os.WriteFile(filepath.Join(dir, label+"."+suffix), data, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	if out, err := exec.CommandContext(t.Context(), "javac", "-d", dir, "testdata/BaselineProperties.java", "testdata/AdESCreation.java").CombinedOutput(); err != nil {
		t.Fatalf("compile: %v %s", err, out)
	}
	if out, err := exec.CommandContext(t.Context(), "java", "-cp", dir, "AdESCreation", dir).CombinedOutput(); err != nil {
		t.Fatalf("creation: %v %s", err, out)
	}
}

func TestAdESTimedJDKOpenSSL(t *testing.T) {
	dir := t.TempDir()
	raw, chain := checkTimedClaims(t)
	for name, data := range map[string][]byte{"leaf.der": chain.Leaf.Raw, "timed.xml": raw, "place.xml": checkTimedPlace(t, chain), "root.pem": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: chain.Root.Raw})} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if out, err := exec.CommandContext(t.Context(), "javac", "-d", dir, "testdata/BaselineProperties.java", "testdata/AdESTimed.java").CombinedOutput(); err != nil {
		t.Fatalf("compile: %v %s", err, out)
	}
	if out, err := exec.CommandContext(t.Context(), "java", "-cp", dir, "AdESTimed", dir, testcert.Now().Add(-time.Second).Format(time.RFC3339Nano)).CombinedOutput(); err != nil {
		t.Fatalf("claims: %v %s", err, out)
	}
	rejected, err := os.ReadFile(filepath.Join(dir, "token.der"))
	if err != nil {
		t.Fatal(err)
	}
	rejected[len(rejected)-1] ^= 1
	if err := os.WriteFile(filepath.Join(dir, "altered.der"), rejected, 0o600); err != nil {
		t.Fatal(err)
	}
	expired := testcert.Now().Add(48 * time.Hour)
	for _, tc := range []struct {
		name  string
		at    time.Time
		valid bool
	}{
		{"token", testcert.Now(), true}, {"altered", testcert.Now(), false}, {"expired", expired, false}, {"changed", testcert.Now(), false},
	} {
		ok := tc.valid
		if tc.name == "changed" {
			raw, err := os.ReadFile(filepath.Join(dir, "value.xml"))
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "value.xml"), append(raw, ' '), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		file := "token.der"
		if tc.name == "altered" {
			file = "altered.der"
		}
		cmd := exec.CommandContext(t.Context(), "openssl", "ts", "-verify", "-token_in", "-in", file, "-data", "value.xml", "-CAfile", "root.pem", "-attime", strconv.FormatInt(tc.at.Unix(), 10))
		cmd.Dir = dir
		out, err := cmd.CombinedOutput()
		if (err == nil) != ok || tc.name == "altered" && !bytes.Contains(out, []byte("signature failure")) || tc.name == "changed" && !bytes.Contains(out, []byte("message imprint mismatch")) || tc.name == "expired" && !bytes.Contains(out, []byte("certificate has expired")) {
			t.Fatalf("timestamp expected valid=%v: %v %s", ok, err, out)
		}
	}
}

func TestAdESBasicPathReferencesJDK(t *testing.T) {
	dir := t.TempDir()
	chain := testcert.New(t)
	for name, data := range map[string][]byte{"leaf.der": chain.Leaf.Raw, "root.der": chain.Root.Raw, "foreign.der": chain.TSA.Raw, "path.xml": checkBasicCertificateReferences(t, chain, chain.Root.Raw), "foreign.xml": checkBasicCertificateReferences(t, chain, chain.TSA.Raw), "missing.xml": checkBasicCertificateReferences(t, chain, nil)} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if out, err := exec.CommandContext(t.Context(), "javac", "-d", dir, "testdata/BaselineProperties.java", "testdata/AdESCertificates.java").CombinedOutput(); err != nil {
		t.Fatalf("compile: %v %s", err, out)
	}
	if out, err := exec.CommandContext(t.Context(), "java", "-cp", dir, "AdESCertificates", dir, testcert.Now().Format(time.RFC3339)).CombinedOutput(); err != nil {
		t.Fatalf("path: %v %s", err, out)
	}
}

func TestAdESFreshnessJDKOpenSSL(t *testing.T) {
	dir := t.TempDir()
	chain := testcert.New(t)
	doc, crl := checkFreshnessPair(t, chain)
	response := checkOCSPFreshness(t, chain)
	for name, data := range map[string][]byte{"leaf.der": chain.Leaf.Raw, "root.der": chain.Root.Raw, "tsa.der": chain.TSA.Raw, "timed.xml": doc, "status.crl": crl, "status.ocsp": response, "root.pem": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: chain.Root.Raw})} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	now := testcert.Now()
	exports := []string{"--add-exports", "java.xml.crypto/com.sun.org.apache.xml.internal.security=ALL-UNNAMED", "--add-exports", "java.xml.crypto/com.sun.org.apache.xml.internal.security.c14n=ALL-UNNAMED"}
	if out, err := exec.CommandContext(t.Context(), "javac", append(exports, "-d", dir, "testdata/BaselineProperties.java", "testdata/AdESCertificates.java", "testdata/AdESSealing.java", "testdata/AdESFreshness.java")...).CombinedOutput(); err != nil {
		t.Fatalf("compile: %v %s", err, out)
	}
	if out, err := exec.CommandContext(t.Context(), "java", append(exports, "-cp", dir, "AdESFreshness", dir, now.Format(time.RFC3339))...).CombinedOutput(); err != nil {
		t.Fatalf("age: %v %s", err, out)
	}
	check := func(args ...string) []byte {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), "openssl", args...)
		cmd.Dir = dir
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("openssl: %v %s", err, out)
		}
		return out
	}
	at := strconv.FormatInt(now.Unix(), 10)
	check("ts", "-verify", "-token_in", "-in", "token.der", "-data", "value.xml", "-CAfile", "root.pem", "-attime", at)
	stamp := check("ts", "-reply", "-token_in", "-in", "token.der", "-text")
	status := check("ocsp", "-respin", "status.ocsp", "-verify_other", "root.pem", "-CAfile", "root.pem", "-attime", at, "-text")
	fmtTime := func(seconds int) []byte {
		return []byte(now.Add(-time.Duration(seconds) * time.Second).Format("Jan _2 15:04:05 2006 GMT"))
	}
	if !bytes.Contains(stamp, fmtTime(10)) || !bytes.Contains(status, fmtTime(1)) || !bytes.Contains(status, fmtTime(60)) || bytes.Contains(status, []byte("Next Update:")) || !bytes.Contains(status, []byte("Response verify OK")) {
		t.Fatalf("wrong dates: %s %s", stamp, status)
	}
}

func TestAdESSelectionJDKOpenSSL(t *testing.T) {
	dir := t.TempDir()
	chain, doc := checkProcessSelection(t)
	for name, data := range map[string][]byte{"leaf.der": chain.Leaf.Raw, "root.der": chain.Root.Raw, "tsa.der": chain.TSA.Raw, "lt.xml": doc, "invoice.xml": checkPresentation(t, chain, doc), "root.pem": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: chain.Root.Raw})} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	now := testcert.Now()
	exports := []string{"--add-exports", "java.xml.crypto/com.sun.org.apache.xml.internal.security=ALL-UNNAMED", "--add-exports", "java.xml.crypto/com.sun.org.apache.xml.internal.security.c14n=ALL-UNNAMED"}
	if out, err := exec.CommandContext(t.Context(), "javac", append(exports, "-d", dir, "testdata/BaselineProperties.java", "testdata/AdESCertificates.java", "testdata/AdESSealing.java", "testdata/AdESSelection.java")...).CombinedOutput(); err != nil {
		t.Fatalf("compile: %v %s", err, out)
	}
	if out, err := exec.CommandContext(t.Context(), "java", append(exports, "-cp", dir, "AdESSelection", dir, now.Format(time.RFC3339))...).CombinedOutput(); err != nil {
		t.Fatalf("selection: %v %s", err, out)
	}
	cmd := exec.CommandContext(t.Context(), "openssl", "ts", "-verify", "-token_in", "-in", "token.der", "-data", "value.xml", "-CAfile", "root.pem", "-attime", strconv.FormatInt(now.Unix(), 10))
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("token: %v %s", err, out)
	}
}

func TestAdESLongTermJDKOpenSSL(t *testing.T) {
	dir := t.TempDir()
	chain, doc := checkWithTimeMaterial(t, true)
	for name, data := range map[string][]byte{"leaf.der": chain.Leaf.Raw, "root.der": chain.Root.Raw, "tsa.der": chain.TSA.Raw, "lt.xml": doc, "root.pem": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: chain.Root.Raw})} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	now := testcert.Now()
	exports := []string{"--add-exports", "java.xml.crypto/com.sun.org.apache.xml.internal.security=ALL-UNNAMED", "--add-exports", "java.xml.crypto/com.sun.org.apache.xml.internal.security.c14n=ALL-UNNAMED"}
	if out, err := exec.CommandContext(t.Context(), "javac", append(exports, "-d", dir, "testdata/BaselineProperties.java", "testdata/AdESCertificates.java", "testdata/AdESSealing.java", "testdata/AdESLongTerm.java")...).CombinedOutput(); err != nil {
		t.Fatalf("compile: %v %s", err, out)
	}
	if out, err := exec.CommandContext(t.Context(), "java", append(exports, "-cp", dir, "AdESLongTerm", dir, now.Format(time.RFC3339))...).CombinedOutput(); err != nil {
		t.Fatalf("long term: %v %s", err, out)
	}
	cmd := exec.CommandContext(t.Context(), "openssl", "ts", "-verify", "-token_in", "-in", "token.der", "-data", "value.xml", "-CAfile", "root.pem", "-attime", strconv.FormatInt(now.Unix(), 10))
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("token: %v %s", err, out)
	}
	detail := exec.CommandContext(t.Context(), "openssl", "ts", "-reply", "-token_in", "-in", "token.der", "-text")
	detail.Dir = dir
	if out, err := detail.CombinedOutput(); err != nil || !bytes.Contains(bytes.Join(bytes.Fields(out), []byte(" ")), []byte("Oct 8 10:00:00 2026 GMT")) {
		t.Fatalf("time: %v %s", err, out)
	}
}

func TestAdESCommitmentsJDK(t *testing.T) {
	dir := t.TempDir()
	chain, docs := checkCreationCommitments(t)
	if err := os.WriteFile(filepath.Join(dir, "leaf.der"), chain.Leaf.Raw, 0o600); err != nil {
		t.Fatal(err)
	}
	for label, data := range docs {
		if err := os.WriteFile(filepath.Join(dir, label+".xml"), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if out, err := exec.CommandContext(t.Context(), "javac", "-d", dir, "testdata/BaselineProperties.java", "testdata/AdESCommitments.java").CombinedOutput(); err != nil {
		t.Fatalf("compile: %v %s", err, out)
	}
	if out, err := exec.CommandContext(t.Context(), "java", "-cp", dir, "AdESCommitments", dir).CombinedOutput(); err != nil {
		t.Fatalf("commitment: %v %s", err, out)
	}
}

func TestAdESLocalDigestOrderJDK(t *testing.T) {
	dir := t.TempDir()
	chain, docs := checkLocalDigestOrder(t)
	if err := os.WriteFile(filepath.Join(dir, "leaf.der"), chain.Leaf.Raw, 0o600); err != nil {
		t.Fatal(err)
	}
	for label, data := range docs {
		if err := os.WriteFile(filepath.Join(dir, label+".xml"), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if out, err := exec.CommandContext(t.Context(), "javac", "-d", dir, "testdata/BaselineProperties.java", "testdata/AdESOrder.java").CombinedOutput(); err != nil {
		t.Fatalf("compile: %v %s", err, out)
	}
	if out, err := exec.CommandContext(t.Context(), "java", "-cp", dir, "AdESOrder", dir).CombinedOutput(); err != nil {
		t.Fatalf("order: %v %s", err, out)
	}
}

func TestAdESSignerStatusJDK(t *testing.T) {
	dir := t.TempDir()
	for name, data := range checkSignerStatus(t) {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if out, err := exec.CommandContext(t.Context(), "javac", "-d", dir, "testdata/BaselineProperties.java", "testdata/AdESCertificates.java", "testdata/AdESStatus.java").CombinedOutput(); err != nil {
		t.Fatalf("compile: %v %s", err, out)
	}
	if out, err := exec.CommandContext(t.Context(), "java", "-cp", dir, "AdESStatus", dir, testcert.Now().Format(time.RFC3339)).CombinedOutput(); err != nil {
		t.Fatalf("PKIX status: %v %s", err, out)
	}
}

func TestAdESNamedTimeJDKOpenSSL(t *testing.T) {
	dir := t.TempDir()
	chain := testcert.New(t)
	files := checkNamedTime(t, chain)
	files["root.pem"] = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: chain.Root.Raw})
	for name, raw := range files {
		if err := os.WriteFile(filepath.Join(dir, name), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	now := testcert.Now()
	exports := []string{"--add-exports", "java.xml.crypto/com.sun.org.apache.xml.internal.security=ALL-UNNAMED", "--add-exports", "java.xml.crypto/com.sun.org.apache.xml.internal.security.c14n=ALL-UNNAMED"}
	if out, err := exec.CommandContext(t.Context(), "javac", append(exports, "-d", dir, "testdata/BaselineProperties.java", "testdata/AdESCertificates.java", "testdata/AdESSealing.java", "testdata/AdESWithTime.java")...).CombinedOutput(); err != nil {
		t.Fatalf("compile: %v %s", err, out)
	}
	if out, err := exec.CommandContext(t.Context(), "java", append(exports, "-cp", dir, "AdESWithTime", dir, now.Format(time.RFC3339))...).CombinedOutput(); err != nil {
		t.Fatalf("boundary: %v %s", err, out)
	}
	cmd := exec.CommandContext(t.Context(), "openssl", "ts", "-verify", "-token_in", "-in", "token.der", "-data", "value.xml", "-CAfile", "root.pem", "-attime", strconv.FormatInt(now.Unix(), 10))
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("token: %v %s", err, out)
	}
	detail := exec.CommandContext(t.Context(), "openssl", "ts", "-reply", "-token_in", "-in", "token.der", "-text")
	detail.Dir = dir
	if out, err := detail.CombinedOutput(); err != nil || !bytes.Contains(bytes.Join(bytes.Fields(out), []byte(" ")), []byte("Oct 8 11:50:00 2026 GMT")) {
		t.Fatalf("time: %v %s", err, out)
	}
}
