package xades

import (
	"context"
	"fmt"
	"time"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/pki"
	"github.com/skarm/xmlsec/timestamp"
	"github.com/skarm/xmlsec/xmldsig"
)

// TimestampEnveloped issues one SignatureTimeStamp using current signer
// and TSA validation. It requires positive signer revocation evidence before
// contacting the TSA. All signature timestamps must predate signer expiry
// and must not extend beyond the caller's trusted verification time.
// A validator configured for LevelLT additionally embeds signer and TSA
// material and revalidates using that material. LevelLTA requires a separate
// archive step and is rejected here. A completed TSA request cannot be undone.
func (v *Validator) TimestampEnveloped(ctx context.Context, doc *document.Document, selected document.Element, certificate []byte, at time.Time, evidence ValidationEvidence, transport timestamp.Transport, request timestamp.RequestOptions) (*document.Document, *ValidationResult, error) {
	if ctx == nil || v == nil || v.signer == nil || v.tsa == nil || v.minimum == LevelLTA || v.signer.RevocationMode() == pki.NoRevocation || v.tsa.RevocationMode() == pki.NoRevocation {
		return nil, nil, ErrProfile
	}

	base := *v
	base.minimum = LevelBB

	prior, err := base.ValidateEnveloped(ctx, doc, selected, certificate, at, evidence)
	if err != nil {
		return nil, nil, err
	}

	if prior.Level() != LevelBB && prior.Level() != LevelBT {
		return nil, nil, ErrLevel
	}

	if err := checkSignerWindow(prior, certificate); err != nil {
		return nil, nil, err
	}

	timed := TimedOptions{Basic: v.basic, TSA: v.tsa, At: at, Evidence: evidence.TSA, MaxTimestamps: v.maxTimestamps, MaxTokenBytes: v.maxTokenBytes}

	next, _, err := AddSignatureTimestamp(ctx, doc, selected, certificate, transport, AddTimestampOptions{Validation: timed, Request: request})
	if err != nil {
		return nil, nil, err
	}

	sig := xmldsig.Signatures(next)[0]
	base.minimum = LevelBT

	checked, err := base.ValidateEnveloped(ctx, next, sig, certificate, at, evidence)
	if err != nil {
		return nil, nil, err
	}

	if err := checkSignerWindow(checked, certificate); err != nil {
		return nil, nil, err
	}

	if v.minimum == LevelLT {
		return v.EmbedValidationMaterial(ctx, next, sig, certificate, at, evidence)
	}

	return next, checked, nil
}

func checkSignerWindow(result *ValidationResult, certificate []byte) error {
	signer, err := cert(certificate)
	if err != nil {
		return err
	}

	if result.SignerTrust().RevocationStatus() != pki.Valid || !result.VerificationTime().Before(signer.NotAfter) {
		return fmt.Errorf("%w: signer status or expiry", ErrTimestamp)
	}

	for _, token := range result.Timestamps() {
		info := token.Info()
		accuracy, _ := info.Accuracy()

		latest := info.GenTime().Add(accuracy)
		if info.GenTime().Add(-accuracy).Before(signer.NotBefore) || !latest.Before(signer.NotAfter) || latest.After(result.VerificationTime()) {
			return fmt.Errorf("%w: signature timestamp outside signer validity", ErrTimestamp)
		}
	}

	return nil
}
