//go:build interop

package xades_test

import (
	"bytes"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/pki"
	"github.com/skarm/xmlsec/xades"
	"github.com/skarm/xmlsec/xmldsig"
)

func TestHistoricalCounterGraphJDK(t *testing.T) {
	dir := t.TempDir()
	chain := testcert.New(t)
	if err := os.WriteFile(filepath.Join(dir, "leaf.der"), chain.Leaf.Raw, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := historicalCounterOptions(t, chain)
	cfg.CounterSignatures = &xades.HistoricalCounterSignaturePolicy{Require: true, Validator: newHistoricalValidator(t, cfg)}
	validator := newHistoricalValidator(t, cfg)
	for _, tc := range []struct {
		name          string
		nested, wrong bool
	}{
		{"nested", true, false}, {"foreign", false, true},
	} {
		doc := historicalCounterFixture(t, chain, tc.nested, tc.nested, tc.wrong)
		if err := os.WriteFile(filepath.Join(dir, tc.name+".xml"), mustXML(t, doc), 0o600); err != nil {
			t.Fatal(err)
		}
		sigs := xmldsig.Signatures(doc)
		material := pki.Evidence{CRLs: [][]byte{testcert.CRL(t, chain)}}
		evidence := xades.ValidationEvidence{Signer: material}
		for _, sig := range sigs[1:] {
			evidence.CounterSignatures = append(evidence.CounterSignatures, xades.HistoricalCounterSignatureEvidence{Signature: sig, CertificateDER: chain.Leaf.Raw, Signer: material})
		}
		for _, mode := range baselineScopes() {
			result, report, err := validator.ValidateProcess(t.Context(), mode, doc, sigs[0], chain.Leaf.Raw, testcert.Now(), evidence)
			if tc.wrong {
				if result != nil || err == nil || report.SubIndication() != "SIG_CONSTRAINTS_FAILURE" {
					t.Fatal("unbound counter", err)
				}
			} else if err != nil || result == nil || len(result.CounterSignatures()) != 1 || len(result.CounterSignatures()[0].CounterSignatures()) != 1 {
				t.Fatal("missing nested counter", err)
			}
		}
	}
	if out, err := exec.CommandContext(t.Context(), "javac", "-d", dir, "testdata/BaselineProperties.java", "testdata/AdESCounter.java").CombinedOutput(); err != nil {
		t.Fatalf("compile: %v %s", err, out)
	}
	if out, err := exec.CommandContext(t.Context(), "java", "-cp", dir, "AdESCounter", dir).CombinedOutput(); err != nil {
		t.Fatalf("counter: %v %s", err, out)
	}
}

func TestHistoricalDataTimestampJDKOpenSSL(t *testing.T) {
	dir := t.TempDir()
	chain := testcert.New(t)
	save := func(name string, raw []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	save("leaf.der", chain.Leaf.Raw)
	save("root.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: chain.Root.Raw}))
	labels := []string{"all", "all-mismatch", "individual", "individual-mismatch"}
	for _, label := range labels {
		raw := checkHistoricalContent(t, chain, strings.HasPrefix(label, "individual"), !strings.HasSuffix(label, "-mismatch"))
		save(label+".xml", raw)
		if label == "all" {
			save("cutoff.crl", checkContentCutoff(t, chain, raw))
		}
	}
	if out, err := exec.CommandContext(t.Context(), "javac", "-d", dir, "testdata/BaselineProperties.java", "testdata/AdESContent.java").CombinedOutput(); err != nil {
		t.Fatalf("compile: %v %s", err, out)
	}
	if out, err := exec.CommandContext(t.Context(), "java", "-cp", dir, "AdESContent", dir, strconv.FormatInt(testcert.Now().Unix(), 10)).CombinedOutput(); err != nil {
		t.Fatalf("content: %v %s", err, out)
	}
	reply := exec.CommandContext(t.Context(), "openssl", "ts", "-reply", "-token_in", "-in", "all.der", "-text")
	reply.Dir = dir
	if out, err := reply.CombinedOutput(); err != nil || !bytes.Contains(bytes.Join(bytes.Fields(out), []byte(" ")), []byte("Oct 8 12:00:00 2026 GMT")) {
		t.Fatalf("generation: %v %s", err, out)
	}
	for _, label := range labels {
		valid := !strings.HasSuffix(label, "-mismatch")
		cmd := exec.CommandContext(t.Context(), "openssl", "ts", "-verify", "-token_in", "-in", label+".der", "-data", label+".data", "-CAfile", "root.pem", "-attime", strconv.FormatInt(testcert.Now().Unix(), 10))
		cmd.Dir = dir
		out, err := cmd.CombinedOutput()
		if (err == nil) != valid || !valid && !bytes.Contains(out, []byte("message imprint mismatch")) {
			t.Fatalf("%s: %v %s", label, err, out)
		}
	}
}
