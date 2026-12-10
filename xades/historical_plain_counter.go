package xades

import (
	"context"
	"crypto/sha256"
	"errors"
	"time"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/historical"
	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/xmldsig"
)

func (v *HistoricalValidator) validatePlainCounterSignature(ctx context.Context, doc *document.Document, enclosing *BasicResult, at time.Time, entry HistoricalCounterSignatureEvidence) (*HistoricalResult, *HistoricalReport, error) {
	report := &HistoricalReport{state: &historical.Report{At: at}}

	basic, err := v.verifyPlainCounterSignature(ctx, doc, enclosing, entry)
	if err != nil {
		report.state.Cause = err
		report.state.SubIndication = codeFormatFailure

		if errors.Is(err, xmldsig.ErrDigest) || errors.Is(err, xmldsig.ErrSignature) {
			report.state.Indication = historical.Failed
			report.state.SubIndication = lexicon.HistoricalCodeSigCryptoFailure
		}

		return nil, report, err
	}

	objects := &historicalObjects{ctx: ctx, maximum: v.workflow.MaxObjects, remaining: v.workflow.MaxBytes, index: make(map[[sha256.Size]byte]int)}

	builder := historicalInputBuilder{ctx: ctx, config: v.workflow, objects: objects, sig: entry.Signature}
	if err := buildPlainCounterInput(&builder, basic); err != nil {
		report.state.Cause = err
		report.state.SubIndication = codeFormatFailure

		return nil, report, err
	}

	state, err := historical.Validate(ctx, v.workflow, builder.result, at, entry.Signer, entry.TSA)
	report.state = state

	if err != nil || state.Indication != historical.Passed {
		return nil, report, errors.Join(ErrHistorical, err)
	}

	if p := v.signerAttributes; p != nil && (p.RequireCertifiedRoles || p.RequireSignedAssertions) {
		return nil, report, report.constraintFailure(clauseHistoricalSignerAttributes, "signer-attributes", ErrProfile)
	}

	return &HistoricalResult{basic: basic, report: report}, report, nil
}

func (v *HistoricalValidator) verifyPlainCounterSignature(ctx context.Context, doc *document.Document, enclosing *BasicResult, entry HistoricalCounterSignatureEvidence) (*BasicResult, error) {
	certificate, err := cert(entry.CertificateDER)
	if err != nil {
		return nil, err
	}

	target, err := childNamed(enclosing.Signature().Signature(), ds(lexicon.DSigElementSignatureValue))
	if err != nil {
		return nil, err
	}

	options := baselineCanonicalizationOptions(v.baseline.Signature)
	options.RequiredElements = append(options.RequiredElements[:len(options.RequiredElements):len(options.RequiredElements)], target)

	signature, err := xmldsig.VerifySignature(ctx, doc, entry.Signature, certificate.PublicKey, options)
	if err != nil {
		return nil, err
	}

	if err := bindHistoricalCounter(ctx, enclosing, signature); err != nil {
		return nil, err
	}

	return &BasicResult{signature: signature, certificate: certificate.Raw}, nil
}

func buildPlainCounterInput(builder *historicalInputBuilder, basic *BasicResult) error {
	if err := builder.initializeSignature(basic); err != nil {
		return err
	}

	if err := builder.recordReferences(basic); err != nil {
		return err
	}

	if err := builder.recordSignedInfo(basic); err != nil {
		return err
	}

	builder.result.Objects = builder.objects.objects

	return nil
}
