package xades_test

import (
	"errors"
	"testing"
	"time"

	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/pki"
	"github.com/skarm/xmlsec/xades"
	"github.com/skarm/xmlsec/xmldsig"
)

func TestHistoricalCertificateReferencePath(t *testing.T) {
	t.Parallel()
	chain := testcert.New(t)
	material := xades.ValidationEvidence{Signer: pki.Evidence{CRLs: [][]byte{testcert.CRL(t, chain)}}}
	for _, tc := range []struct {
		name  string
		extra []byte
		valid bool
	}{
		{"only signer", nil, true}, {"full path", chain.Root.Raw, true}, {"non-path TSA", chain.TSA.Raw, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			config := historicalCounterOptions(t, chain)
			var properties xades.BaselineProperties
			if tc.extra != nil {
				properties.AdditionalCertificates = []xades.CertificateIdentifier{{DER: tc.extra}}
				config.Baseline.CertificateValues = [][]byte{tc.extra}
			}
			doc := historicalCounterBase(t, chain, properties)
			result, report, err := newHistoricalValidator(t, config).Validate(t.Context(), doc, xmldsig.Signatures(doc)[0], chain.Leaf.Raw, testcert.Now(), material)
			config.RequireCertificatePathReferences = true
			strict, detail, failure := newHistoricalValidator(t, config).Validate(t.Context(), doc, xmldsig.Signatures(doc)[0], chain.Leaf.Raw, testcert.Now(), material)
			if tc.valid && tc.extra != nil {
				if failure != nil || strict == nil {
					t.Fatal(failure)
				}
			} else if strict != nil || !errors.Is(failure, xades.ErrHistoricalConstraint) || detail.SubIndication() != "SIG_CONSTRAINTS_FAILURE" {
				t.Fatal("missing or off-path digest accepted", failure)
			}
			if tc.valid {
				if err != nil || result == nil {
					t.Fatal(err)
				}
			} else if !errors.Is(err, xades.ErrHistoricalConstraint) || report.SubIndication() != "SIG_CONSTRAINTS_FAILURE" || result != nil {
				t.Fatal("accepted off-path certificate", err)
			}
		})
	}
}

func TestHistoricalPastPathRequiresRootReference(t *testing.T) {
	t.Parallel()
	chain, archived, _, tsa := historicalArchivePair(t)
	zero := time.Duration(0)
	cfg := historicalCounterOptions(t, chain)
	cfg.TSA = tsa
	cfg.MissingTSAAccuracy = &zero
	cfg.RequireCertificatePathReferences = true
	result, report, err := newHistoricalValidator(t, cfg).Validate(t.Context(), archived, xmldsig.Signatures(archived)[0], chain.Leaf.Raw, testcert.Now().Add(48*time.Hour), xades.ValidationEvidence{})
	if result != nil || !errors.Is(err, xades.ErrHistoricalConstraint) || !errors.Is(err, xades.ErrCertificate) || report.SubIndication() != "SIG_CONSTRAINTS_FAILURE" {
		t.Fatal("missing signed root digest", err)
	}
}
