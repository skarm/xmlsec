package historical

import (
	"crypto/sha256"
	"time"
)

// A verified timestamp inside signed data places a lower bound on creation
// of the signature. An unsigned signature timestamp only gives an upper
// bound and cannot prove that the signature was created after a cutoff.
func (w *validationWorkflow) rejectLateContent(sub string) error {
	cutoff := w.signerCutoff(sub)

	for _, stamp := range w.report.Stamps {
		if !stamp.Content || stamp.Indication != Passed {
			continue
		}

		lower := stamp.Generation.Add(-stamp.Upper.Sub(stamp.Generation))

		switch {
		case !cutoff.IsZero() && lower.After(cutoff):
			w.report.Indication, w.report.SubIndication = Failed, "EXPIRED"
			if sub == revoked {
				w.report.SubIndication = "REVOKED"
			}
		case sub == cryptoFailure && !signatureReliable(w.input.SignatureMethod, 0, w.certificate, lower, w.config.SignerHistory.CryptoConstraints):
			w.report.SubIndication = "CRYPTO_CONSTRAINTS_FAILURE"
		default:
			continue
		}

		w.report.Steps = append(w.report.Steps, Step{Clause: "5.3.4", Action: "signed-content-time", Object: w.input.Signature, Source: stamp.Token, Before: cutoff, After: lower, SubIndication: w.report.SubIndication})

		return ErrValidation
	}

	return nil
}

func (w *validationWorkflow) signerCutoff(sub string) time.Time {
	switch sub {
	case tryLater, "CERTIFICATE_CHAIN_GENERAL_FAILURE":
		if w.now.After(w.certificate.NotAfter) {
			return w.certificate.NotAfter
		}
	case outOfBounds, outNotRevoked:
		return w.certificate.NotAfter
	case revoked:
		digest := sha256.Sum256(w.input.Certificate)
		for _, claim := range w.report.Certificate.Evidence {
			if claim.AssertedStatus() == assertedRevoked && decodeDigest(claim.TargetCertificateSHA256()) == digest {
				return claim.RevokedAt()
			}
		}
	}

	return time.Time{}
}
