//go:build interop

package xades_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/pki"
	"github.com/skarm/xmlsec/xades"
	"github.com/skarm/xmlsec/xmldsig"
)

// The two application carriers below use a pinned, offline test profile.
// Its signatures bind the carrier kind, authorization instant and exact holder.
func TestHistoricalAttributeCarriersJDK(t *testing.T) {
	dir := t.TempDir()
	save := func(name string, raw []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	chain := testcert.New(t)
	aa, key := historicalTestAA(t, chain)
	save("leaf.der", chain.Leaf.Raw)
	save("authority.der", aa.Raw)
	save("root.der", chain.Root.Raw)
	at := testcert.Now()
	cfg := historicalCounterOptions(t, chain)
	material := pki.Evidence{CRLs: [][]byte{testcert.CRL(t, chain)}}
	save("status.crl", material.CRLs[0])
	verifier, err := pki.NewVerifier(cfg.SignerPKI.PKI)
	if err != nil {
		t.Fatal(err)
	}
	digest := func(kind xades.HistoricalSignerAttributeKind, holder []byte, when time.Time) [sha256.Size]byte {
		return sha256.Sum256(append([]byte(string(kind)+"|editor|"+when.UTC().Format(time.RFC3339)+"|"), holder...))
	}
	sign := func(kind xades.HistoricalSignerAttributeKind, holder []byte) string {
		sum := digest(kind, holder, at)
		raw, err := ecdsa.SignASN1(rand.Reader, key, sum[:])
		if err != nil {
			t.Fatal(err)
		}
		return base64.StdEncoding.EncodeToString(raw)
	}
	verify := xades.HistoricalAttributeVerifierFunc(func(ctx context.Context, in xades.HistoricalAttributeInput) error {
		if _, _, err := verifier.Verify(ctx, aa.Raw, in.ValidationTime, material); err != nil {
			return err
		}
		raw, err := base64.StdEncoding.Strict().DecodeString(in.Element.Text())
		if err != nil {
			return err
		}
		sum := digest(in.Kind, in.SignerCertificateDER, in.ValidationTime)
		if !ecdsa.VerifyASN1(&key.PublicKey, sum[:], raw) {
			return xades.ErrProfile
		}
		return ctx.Err()
	})
	cfg.SignerAttributes = &xades.HistoricalSignerAttributePolicy{OtherCertificates: verify, SignedAssertions: verify, RequireSignedAssertions: true, RequireCertifiedRoles: true}
	validator := newHistoricalValidator(t, cfg)
	for _, label := range []string{"valid", "certificate", "assertion"} {
		holderA, holderB := chain.Leaf.Raw, chain.Leaf.Raw
		if label == "certificate" {
			holderA = chain.TSA.Raw
		}
		if label == "assertion" {
			holderB = chain.TSA.Raw
		}
		cert := sign(xades.HistoricalOtherAttributeCertificate, holderA)
		assertion := sign(xades.HistoricalSignedAssertion, holderB)
		other := parse(t, `<xades:CertifiedRole xmlns:xades="`+xades.Namespace+`"><xades:OtherAttributeCertificate>`+cert+`</xades:OtherAttributeCertificate></xades:CertifiedRole>`)
		doc := historicalCounterBase(t, chain, xades.BaselineProperties{CertifiedRoles: []xades.PropertyValue{{XML: other.Root()}}, SignedAssertions: []xades.PropertyValue{{Text: assertion}}})
		save(label+".xml", mustXML(t, doc))
		for _, mode := range baselineScopes() {
			result, report, err := validator.ValidateProcess(t.Context(), mode, doc, xmldsig.Signatures(doc)[0], chain.Leaf.Raw, at, xades.ValidationEvidence{Signer: material})
			if label == "valid" {
				if err != nil || len(result.SignerAttributes()) != 2 {
					t.Fatal(err)
				}
			} else if result != nil || !errors.Is(err, xades.ErrHistoricalConstraint) || report.SubIndication() != "SIG_CONSTRAINTS_FAILURE" {
				t.Fatal("foreign holder", label, err)
			}
		}
	}
	if out, err := exec.CommandContext(t.Context(), "javac", "-d", dir, "testdata/BaselineProperties.java", "testdata/AdESAuthorities.java").CombinedOutput(); err != nil {
		t.Fatalf("compile: %v %s", err, out)
	}
	if out, err := exec.CommandContext(t.Context(), "java", "-cp", dir, "AdESAuthorities", dir, at.Format(time.RFC3339)).CombinedOutput(); err != nil {
		t.Fatalf("attributes: %v %s", err, out)
	}
}

func TestHistoricalCertificateReferencesJDK(t *testing.T) {
	dir := t.TempDir()
	chain := testcert.New(t)
	save := func(name string, raw []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	save("leaf.der", chain.Leaf.Raw)
	save("root.der", chain.Root.Raw)
	save("foreign.der", chain.TSA.Raw)
	for _, tc := range []struct {
		name string
		der  []byte
	}{{"missing", nil}, {"path", chain.Root.Raw}, {"foreign", chain.TSA.Raw}} {
		var properties xades.BaselineProperties
		cfg := historicalCounterOptions(t, chain)
		cfg.RequireCertificatePathReferences = true
		if tc.der != nil {
			properties.AdditionalCertificates = []xades.CertificateIdentifier{{DER: tc.der}}
			cfg.Baseline.CertificateValues = [][]byte{tc.der}
		}
		doc := historicalCounterBase(t, chain, properties)
		save(tc.name+".xml", mustXML(t, doc))
		evidence := xades.ValidationEvidence{Signer: pki.Evidence{CRLs: [][]byte{testcert.CRL(t, chain)}}}
		result, report, err := newHistoricalValidator(t, cfg).Validate(t.Context(), doc, xmldsig.Signatures(doc)[0], chain.Leaf.Raw, testcert.Now(), evidence)
		if tc.name == "path" {
			if result == nil || err != nil {
				t.Fatal(err)
			}
		} else if result != nil || !errors.Is(err, xades.ErrHistoricalConstraint) || report.SubIndication() != "SIG_CONSTRAINTS_FAILURE" {
			t.Fatal("wrong reference accepted", err)
		}
	}
	if out, err := exec.CommandContext(t.Context(), "javac", "-d", dir, "testdata/BaselineProperties.java", "testdata/AdESCertificates.java").CombinedOutput(); err != nil {
		t.Fatalf("compile: %v %s", err, out)
	}
	if out, err := exec.CommandContext(t.Context(), "java", "-cp", dir, "AdESCertificates", dir, testcert.Now().Format(time.RFC3339)).CombinedOutput(); err != nil {
		t.Fatalf("certificate references: %v %s", err, out)
	}
}

func TestAdESProcessPoliciesJDK(t *testing.T) {
	chain := testcert.New(t)
	comparePolicyJDK(t, chain, checkProcessPolicies(t, chain))
}

func TestHistoricalPoliciesJDK(t *testing.T) {
	chain := testcert.New(t)
	comparePolicyJDK(t, chain, checkHistoricalPolicyMapping(t, chain))
}

func comparePolicyJDK(t *testing.T, chain testcert.Chain, docs map[string]*document.Document) {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "leaf.der"), chain.Leaf.Raw, 0o600); err != nil {
		t.Fatal(err)
	}
	for label, doc := range docs {
		if err := os.WriteFile(filepath.Join(dir, label+".xml"), mustXML(t, doc), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if out, err := exec.CommandContext(t.Context(), "javac", "-d", dir, "testdata/BaselineProperties.java", "testdata/AdESPolicy.java").CombinedOutput(); err != nil {
		t.Fatalf("compile: %v %s", err, out)
	}
	if out, err := exec.CommandContext(t.Context(), "java", "-cp", dir, "AdESPolicy", dir).CombinedOutput(); err != nil {
		t.Fatalf("policy: %v %s", err, out)
	}
}

func TestAdESBaseFormatJDK(t *testing.T) {
	dir := t.TempDir()
	chain, variants := checkBaseSignatureFormat(t)
	if err := os.WriteFile(filepath.Join(dir, "leaf.der"), chain.Leaf.Raw, 0o600); err != nil {
		t.Fatal(err)
	}
	for label, b := range variants {
		if err := os.WriteFile(filepath.Join(dir, label+".xml"), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if out, err := exec.CommandContext(t.Context(), "javac", "-d", dir, "testdata/BaselineProperties.java", "testdata/AdESFormat.java").CombinedOutput(); err != nil {
		t.Fatalf("compile: %v %s", err, out)
	}
	if out, err := exec.CommandContext(t.Context(), "java", "-cp", dir, "AdESFormat", dir).CombinedOutput(); err != nil {
		t.Fatalf("format: %v %s", err, out)
	}
}

func TestAdESSigningCertificateJDK(t *testing.T) {
	dir := t.TempDir()
	chain, variants := checkSigningCertificateID(t)
	for label, der := range map[string][]byte{"leaf": chain.Leaf.Raw, "root": chain.Root.Raw, "tsa": chain.TSA.Raw} {
		if err := os.WriteFile(filepath.Join(dir, label+".der"), der, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for label, doc := range variants {
		if err := os.WriteFile(filepath.Join(dir, label+".xml"), mustXML(t, doc), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if out, err := exec.CommandContext(t.Context(), "javac", "-d", dir, "testdata/BaselineProperties.java", "testdata/AdESCertificates.java", "testdata/AdESIdentification.java").CombinedOutput(); err != nil {
		t.Fatalf("compile: %v %s", err, out)
	}
	if out, err := exec.CommandContext(t.Context(), "java", "-cp", dir, "AdESIdentification", dir).CombinedOutput(); err != nil {
		t.Fatalf("identification: %v %s", err, out)
	}
}
