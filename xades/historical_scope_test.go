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

func baselineScopes() []xades.ValidationProcess {
	return []xades.ValidationProcess{xades.ProcessCurrent, xades.ProcessWithTime, xades.ProcessHistorical}
}

func TestHistoricalScopeBoundaries(t *testing.T) {
	t.Parallel()
	chain := expiredChain(t)
	now := testcert.Now()
	proof := now.Add(-2 * time.Hour)
	doc := timedPastDocument(t, chain, proof, nil)
	cfg := historicalCounterOptions(t, chain)
	zero := time.Duration(0)
	cfg.MissingTSAAccuracy = &zero
	cfg.RequireAllTimestamps = true
	validator := newHistoricalValidator(t, cfg)
	evidence := xades.ValidationEvidence{Signer: pki.Evidence{CRLs: [][]byte{datedCRL(t, chain, proof, 1)}}, TSA: timeOptions(t, chain).Evidence}
	sig := xmldsig.Signatures(doc)[0]
	if result, report, err := validator.ValidateProcess(t.Context(), xades.ProcessCurrent, doc, sig, chain.Leaf.Raw, now, evidence); result != nil || err == nil || report.Indication() == xades.Passed || !report.BestSignatureTime().Equal(now) {
		t.Fatal("current process backdated", err, report)
	}
	result, report, err := validator.ValidateProcess(t.Context(), xades.ProcessWithTime, doc, sig, chain.Leaf.Raw, now, evidence)
	if result == nil || err != nil || report.Indication() != xades.Passed || !report.ValidationTime().Equal(proof) || result.PastSignerTrust() != nil {
		t.Fatal("proof-time process", err, report)
	}
	if result, _, err := validator.ValidateProcess(t.Context(), "unknown", doc, sig, chain.Leaf.Raw, now, evidence); result != nil || !errors.Is(err, xades.ErrProfile) {
		t.Fatal(err)
	}
	archiveChain, archive, _, tsa := historicalArchivePair(t)
	cfg = historicalCounterOptions(t, archiveChain)
	cfg.MissingTSAAccuracy = &zero
	cfg.TSA = tsa
	archived := newHistoricalValidator(t, cfg)
	late := now.Add(48 * time.Hour)
	for _, mode := range baselineScopes() {
		result, report, err := archived.ValidateProcess(t.Context(), mode, archive, xmldsig.Signatures(archive)[0], archiveChain.Leaf.Raw, late, xades.ValidationEvidence{})
		if (mode == xades.ProcessHistorical) != (result != nil && err == nil && report.Indication() == xades.Passed) {
			t.Fatal("archive recovery", mode, err, report.SubIndication())
		}
	}
}

func TestHistoricalScopedCounters(t *testing.T) {
	t.Parallel()
	chain := testcert.New(t)
	cfg := historicalCounterOptions(t, chain)
	cfg.CounterSignatures = &xades.HistoricalCounterSignaturePolicy{Require: true, Validator: newHistoricalValidator(t, cfg)}
	validator := newHistoricalValidator(t, cfg)
	doc := historicalCounterFixture(t, chain, true, true, false)
	sigs := xmldsig.Signatures(doc)
	status := pki.Evidence{CRLs: [][]byte{testcert.CRL(t, chain)}}
	evidence := xades.ValidationEvidence{Signer: status}
	for _, sig := range sigs[1:] {
		evidence.CounterSignatures = append(evidence.CounterSignatures, xades.HistoricalCounterSignatureEvidence{Signature: sig, CertificateDER: chain.Leaf.Raw, Signer: status})
	}
	for _, mode := range baselineScopes() {
		result, report, err := validator.ValidateProcess(t.Context(), mode, doc, sigs[0], chain.Leaf.Raw, testcert.Now(), evidence)
		if result == nil || err != nil || len(report.CounterSignatures()) != 1 || !result.CounterSignatures()[0].CounterSignatures()[0].XMLSignature().Signature().Same(sigs[2]) {
			t.Fatal(mode, err, report)
		}
		missing := evidence
		missing.CounterSignatures = missing.CounterSignatures[:1]
		if result, report, err := validator.ValidateProcess(t.Context(), mode, doc, sigs[0], chain.Leaf.Raw, testcert.Now(), missing); result != nil || !errors.Is(err, xades.ErrHistoricalConstraint) || report.SubIndication() != "SIG_CONSTRAINTS_FAILURE" {
			t.Fatal("missing nested evidence", mode, err, report)
		}
	}
}
