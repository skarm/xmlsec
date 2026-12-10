package xades_test

import (
	"context"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/skarm/xmlsec/evidence/ers"
	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/pki"
	"github.com/skarm/xmlsec/timestamp"
	"github.com/skarm/xmlsec/xades"
	"github.com/skarm/xmlsec/xmldsig"
)

func TestHistoricalSealingPreservesCountersignatureEvidenceHandles(t *testing.T) {
	t.Parallel()

	chain := testcert.New(t)
	doc := historicalCounterFixture(t, chain, true, true, false)
	selected := xmldsig.Signatures(doc)
	at := testcert.Now()
	material := pki.Evidence{CRLs: [][]byte{testcert.CRL(t, chain)}}
	input := xades.ValidationEvidence{Signer: material, TSA: material, CounterSignatures: []xades.HistoricalCounterSignatureEvidence{
		{Signature: selected[1], CertificateDER: chain.Leaf.Raw, Signer: material},
		{Signature: selected[2], CertificateDER: chain.Leaf.Raw, Signer: material},
	}}

	config := historicalCounterOptions(t, chain)
	config.CounterSignatures = &xades.HistoricalCounterSignaturePolicy{Validator: newHistoricalValidator(t, config), Require: true}
	config.EvidenceRecords = &xades.HistoricalEvidenceRecordPolicy{Require: true}
	validator := newHistoricalValidator(t, config)
	issuer := ers.TokenIssuerFunc(func(ctx context.Context, imprint timestamp.Imprint) ([]byte, error) {
		request, err := timestamp.CreateImprintRequest(imprint, timestamp.RequestOptions{})
		if err != nil {
			return nil, err
		}

		accuracy := time.Millisecond
		response, err := timestamp.IssueResponse(ctx, request.DER(), chain.TSAKey, chain.TSA.Raw, timestamp.IssueOptions{
			Policy: tsaPolicy(), SerialNumber: big.NewInt(15), GenTime: at.Add(-time.Second), Accuracy: &accuracy,
		})
		if err != nil {
			return nil, err
		}

		parsed, err := timestamp.ParseResponse(ctx, response)
		if err != nil {
			return nil, err
		}

		return parsed.TokenDER(), nil
	})

	sealed, result, err := validator.AddSealingEvidenceRecord(t.Context(), doc, selected[0], chain.Leaf.Raw, at, input, issuer, xades.SealingEvidenceRecordOptions{})
	if err != nil {
		t.Fatal(err)
	}

	current := xmldsig.Signatures(sealed)
	children := result.CounterSignatures()
	if len(result.EvidenceRecords()) != 1 || len(children) != 1 || !children[0].XMLSignature().Signature().Same(current[1]) {
		t.Fatal("expected the sealed signature and its exact remapped child")
	}

	nested := children[0].CounterSignatures()
	if len(nested) != 1 || !nested[0].XMLSignature().Signature().Same(current[2]) {
		t.Fatal("nested countersignature did not move to the published snapshot")
	}

	if !input.CounterSignatures[0].Signature.Same(selected[1]) || !input.CounterSignatures[1].Signature.Same(selected[2]) {
		t.Fatal("caller countersignature evidence was mutated")
	}

	childConfig := historicalCounterOptions(t, chain)
	childConfig.EvidenceRecords = &xades.HistoricalEvidenceRecordPolicy{Require: true}
	config.CounterSignatures = &xades.HistoricalCounterSignaturePolicy{Validator: newHistoricalValidator(t, childConfig), Require: true}
	config.EvidenceRecords = nil
	validator = newHistoricalValidator(t, config)
	if result, _, err := validator.Validate(t.Context(), doc, selected[0], chain.Leaf.Raw, at, input); result != nil || !errors.Is(err, xades.ErrEvidenceRecord) {
		t.Fatalf("explicit child sealing requirement did not apply: %v, %v", result, err)
	}
}
