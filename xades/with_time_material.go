package xades

import (
	"context"
	"time"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/xmldsig"
)

// EmbedValidationMaterial validates a signature with time, embeds the signer
// and TSA evidence, then validates the resulting signature without detached
// evidence. The returned report describes validation of the input, even if
// later augmentation fails. AllowEmbeddedValidationData is required.
// A failed operation never returns an augmented document.
func (v *WithTimeValidator) EmbedValidationMaterial(ctx context.Context, doc *document.Document, selected document.Element, certificate []byte, at time.Time, evidence ValidationEvidence) (*document.Document, *WithTimeReport, error) {
	if ctx == nil || v == nil || !v.allowEmbedded {
		return nil, nil, ErrProfile
	}

	prior, report, err := v.ValidateEnveloped(ctx, doc, selected, certificate, at, evidence)
	if err != nil {
		return nil, report, err
	}

	present, err := hasPreservation(selected)
	if err != nil || present {
		return nil, report, ErrProfile
	}

	next, err := embedValidatedMaterial(ctx, doc, selected, certificate, evidence, prior.trust, prior.timestamps)
	if err != nil {
		return nil, report, err
	}

	checked, _, err := v.ValidateEnveloped(ctx, next, xmldsig.Signatures(next)[0], certificate, at, ValidationEvidence{})
	if err != nil {
		return nil, report, err
	}

	if !checked.ProofTime().Equal(prior.ProofTime()) {
		return nil, report, ErrTimestamp
	}

	return next, report, nil
}
