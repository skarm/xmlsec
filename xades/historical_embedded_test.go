package xades //nolint:testpackage // Reuses the timestamp and sealing fixtures.

import (
	"errors"
	"testing"
	"time"

	"github.com/skarm/xmlsec/internal/historical"
	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/pki"
	"github.com/skarm/xmlsec/xmldsig"
)

func TestEmbeddedSealValidation(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := newSealingFixture(t)
	f.cfg.EvidenceRecords = &HistoricalEvidenceRecordPolicy{RequireEmbeddedValidation: true}
	validator := f.validator(t)
	doc, item := f.timedSource(t)
	sig := xmldsig.Signatures(doc)[0]
	der := f.chain.Leaf.Raw
	issuer, called := f.issuer(t, f.at.Add(-time.Minute), 91)
	options := SealingEvidenceRecordOptions{ValidationData: []SealingTimestampData{item}}
	if _, _, err := validator.AddSealingEvidenceRecord(ctx, doc, sig, der, f.at, f.input, issuer, options); !errors.Is(err, ErrEvidenceRecord) || *called != [32]byte{} {
		t.Fatal("detached material reached issuer", err)
	}
	if _, _, err := validator.Validate(ctx, doc, sig, der, f.at, ValidationEvidence{}); !errors.Is(err, ErrEvidenceRecord) {
		t.Fatal("seal required outside issuance", err)
	}
	for _, format := range []SealingEvidenceRecordFormat{SealingEvidenceDER, SealingEvidenceXML} {
		options.Format = format
		next, _, err := validator.AddSealingEvidenceRecord(ctx, doc, sig, der, f.at, ValidationEvidence{}, issuer, options)
		if err != nil {
			t.Fatal(format, err)
		}
		selected := xmldsig.Signatures(next)[0]
		if _, _, err := validator.Validate(ctx, next, selected, der, f.at, ValidationEvidence{}); err != nil {
			t.Fatal(format, err)
		}
		if _, _, err := validator.Validate(ctx, next, selected, der, f.at, f.input); !errors.Is(err, ErrEvidenceRecord) {
			t.Fatal("accepted detached data", err)
		}
	}
}

func TestEmbeddedSealTimeBounds(t *testing.T) {
	t.Parallel()
	f := newSealingFixture(t)
	check := func(want bool, stamps ...historical.Stamp) {
		t.Helper()
		err := checkSealingTimes(f.chain.Leaf.Raw, &historical.Report{Stamps: stamps}, nil)
		if (err == nil) != want {
			t.Fatal(stamps, err)
		}
	}
	valid := historical.Stamp{Indication: historical.Passed, Upper: f.chain.Leaf.NotAfter.Add(-time.Nanosecond)}
	late := historical.Stamp{Indication: historical.Passed, Upper: f.chain.Leaf.NotAfter}
	check(true, valid)
	check(false, valid, late)
	check(false)
	late.Archive = true
	check(false, late)
	check(true, valid, late)
}

// An earlier proof may support historical recovery. It must not excuse a
// second signature timestamp that reaches the signed revocation instant.
func TestEmbeddedSealRevocationBoundary(t *testing.T) {
	t.Parallel()
	f := newSealingFixture(t)
	raw := testcert.CRL(t, f.chain, f.chain.Leaf)
	session, err := pki.NewHistoricalSession(t.Context(), f.cfg.SignerPKI, f.at, pki.Evidence{CRLs: [][]byte{raw}})
	if err != nil {
		t.Fatal(err)
	}
	der := f.chain.Leaf.Raw
	_, assessment, err := session.ValidateCurrentCertificate(t.Context(), der)
	if err == nil || len(assessment.Evidence) != 1 {
		t.Fatal("missing authenticated revocation", err)
	}
	end := f.at.Add(-time.Hour)
	if !assessment.Evidence[0].RevokedAt().Equal(end) {
		t.Fatal("unexpected revocation time")
	}
	before := historical.Stamp{Indication: historical.Passed, Upper: end.Add(-time.Nanosecond)}
	state := &historical.Report{Initial: assessment, Stamps: []historical.Stamp{before}}
	if err := checkSealingTimes(der, state, nil); err != nil {
		t.Fatal(err)
	}
	state.Stamps = append(state.Stamps, historical.Stamp{Indication: historical.Passed, Upper: end})
	if err := checkSealingTimes(der, state, nil); !errors.Is(err, ErrEvidenceRecord) {
		t.Fatal("accepted signature timestamp at revocation", err)
	}
}
