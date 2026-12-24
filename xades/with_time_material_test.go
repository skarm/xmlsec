package xades_test

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/pki"
	"github.com/skarm/xmlsec/xades"
	"github.com/skarm/xmlsec/xmldsig"
)

func checkWithTimeMaterial(t *testing.T, expired bool) (testcert.Chain, []byte) {
	t.Helper()
	now := testcert.Now()
	chain := testcert.New(t)
	proof := now.Add(-time.Second)
	if expired {
		chain = expiredChain(t)
		proof = now.Add(-2 * time.Hour)
	}
	opts := timeOptions(t, chain)
	material := xades.ValidationEvidence{Signer: opts.Evidence, TSA: opts.Evidence}
	if expired {
		material.Signer = pki.Evidence{CRLs: [][]byte{datedCRL(t, chain, proof, 1)}}
		material.TSA = pki.Evidence{CRLs: [][]byte{datedCRL(t, chain, now, 2)}}
	}
	validator, err := xades.NewWithTimeValidator(xades.WithTimeConfig{SignerPKI: pki.Config{Roots: [][]byte{chain.Root.Raw}, Revocation: pki.RequireCRL}, TSA: opts.TSA, AllowEmbeddedValidationData: true})
	if err != nil {
		t.Fatal(err)
	}
	doc := timedPastDocument(t, chain, proof, nil)
	selected := xmldsig.Signatures(doc)[0]
	before := mustXML(t, doc)
	for _, negative := range []xades.ValidationEvidence{{Signer: material.Signer}, {TSA: material.TSA}} {
		if next, report, err := validator.EmbedValidationMaterial(t.Context(), doc, selected, chain.Leaf.Raw, now, negative); err == nil || next != nil || report.Indication() == xades.Passed {
			t.Fatal("missing validation material", err)
		}
	}
	next, report, err := validator.EmbedValidationMaterial(t.Context(), doc, selected, chain.Leaf.Raw, now, material)
	if err != nil || next == nil || report.Indication() != xades.Passed || !report.ProofTime().Equal(proof) {
		t.Fatal("augmentation", err, report)
	}
	sig := xmldsig.Signatures(next)[0]
	result, detail, err := validator.ValidateEnveloped(t.Context(), next, sig, chain.Leaf.Raw, now, xades.ValidationEvidence{})
	if err != nil || result == nil || detail.Indication() != xades.Passed || !result.ProofTime().Equal(proof) || !bytes.Equal(before, mustXML(t, doc)) {
		t.Fatal("embedded validation", err)
	}
	if duplicate, prior, err := validator.EmbedValidationMaterial(t.Context(), next, sig, chain.Leaf.Raw, now, xades.ValidationEvidence{}); duplicate != nil || !errors.Is(err, xades.ErrProfile) || prior.Indication() != xades.Passed {
		t.Fatal("duplicate", err)
	}
	return chain, mustXML(t, next)
}

func TestAdESWithTimeMaterial(t *testing.T) {
	t.Parallel()
	checkWithTimeMaterial(t, false)
	checkWithTimeMaterial(t, true)
}
