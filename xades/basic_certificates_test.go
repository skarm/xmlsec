package xades_test

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/pki"
	"github.com/skarm/xmlsec/timestamp"
	"github.com/skarm/xmlsec/xades"
	"github.com/skarm/xmlsec/xmldsig"
)

func checkBasicCertificateReferences(t *testing.T, chain testcert.Chain, extra []byte) []byte {
	t.Helper()
	now := testcert.Now()
	o := timeOptions(t, chain)
	sign := xades.SignOptions{SignatureMethod: xmldsig.ECDSASHA256, ClaimedSigningTime: now.Add(-time.Second)}
	if extra != nil {
		sign.AdditionalCertificateDigests = [][sha256.Size]byte{sha256.Sum256(extra)}
		o.Basic.AdditionalCertificateDigests = sign.AdditionalCertificateDigests
	}
	base, _, err := xades.SignBasicEnveloped(t.Context(), input(t), chain.LeafKey, chain.Leaf.Raw, sign)
	if err != nil {
		t.Fatal(err)
	}
	if extra != nil {
		if accepted, err := xades.VerifyBasicEnveloped(t.Context(), base, xmldsig.Signatures(base)[0], chain.Leaf.Raw, xades.VerifyOptions{}); err == nil || accepted != nil {
			t.Fatal("default profile allowed extra reference")
		}
	}
	doc, _, err := xades.AddSignatureTimestamp(t.Context(), base, xmldsig.Signatures(base)[0], chain.Leaf.Raw, datedTSA{chain, now, nil}, xades.AddTimestampOptions{Validation: o, Request: timestamp.RequestOptions{Policy: tsaPolicy()}})
	if err != nil {
		t.Fatal(err)
	}
	cfg := pki.Config{Roots: [][]byte{chain.Root.Raw}, Revocation: pki.RequireCRL}
	current, err := xades.NewValidator(xades.ValidatorConfig{Basic: o.Basic, SignerPKI: cfg, TSA: o.TSA, MinimumLevel: xades.LevelBT, RequireCertificatePathReferences: true})
	if err != nil {
		t.Fatal(err)
	}
	timed, err := xades.NewWithTimeValidator(xades.WithTimeConfig{Basic: o.Basic, SignerPKI: cfg, TSA: o.TSA, RequireCertificatePathReferences: true})
	if err != nil {
		t.Fatal(err)
	}
	clear(o.Basic.AdditionalCertificateDigests)
	sig := xmldsig.Signatures(doc)[0]
	evidence := xades.ValidationEvidence{Signer: o.Evidence, TSA: o.Evidence}
	a, errA := current.ValidateEnveloped(t.Context(), doc, sig, chain.Leaf.Raw, now, evidence)
	b, report, errB := timed.ValidateEnveloped(t.Context(), doc, sig, chain.Leaf.Raw, now, evidence)
	if bytes.Equal(extra, chain.Root.Raw) {
		if a == nil || b == nil || errA != nil || errB != nil || report.Indication() != xades.Passed {
			t.Fatal(errA, errB)
		}
	} else if a != nil || b != nil || !errors.Is(errA, xades.ErrCertificateReferences) || !errors.Is(errB, xades.ErrCertificateReferences) || report.SubIndication() != "SIG_CONSTRAINTS_FAILURE" || report.Indication() != xades.Indeterminate {
		t.Fatal("wrong outcome", errA, errB)
	}
	return mustXML(t, doc)
}

func TestAdESBasicPathReferences(t *testing.T) {
	t.Parallel()
	chain := testcert.New(t)
	for _, extra := range [][]byte{nil, chain.Root.Raw, chain.TSA.Raw} {
		checkBasicCertificateReferences(t, chain, extra)
	}
	root := sha256.Sum256(chain.Root.Raw)
	for _, extra := range [][][sha256.Size]byte{{root, root}, {sha256.Sum256(chain.Leaf.Raw)}, make([][sha256.Size]byte, 17)} {
		opts := xades.SignOptions{SignatureMethod: xmldsig.ECDSASHA256, ClaimedSigningTime: testcert.Now(), AdditionalCertificateDigests: extra}
		if doc, _, err := xades.SignBasicEnveloped(t.Context(), input(t), chain.LeafKey, chain.Leaf.Raw, opts); doc != nil || !errors.Is(err, xades.ErrProfile) {
			t.Fatal("invalid digest list", err)
		}
	}
}
