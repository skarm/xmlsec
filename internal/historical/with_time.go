package historical

import (
	"errors"

	"github.com/skarm/xmlsec/pki"
)

// The named with-time process first requires an independently checked
// current path. A proof about SignatureValue cannot backdate an untrusted
// root, a missing certificate or expired status-signing algorithms.
func (w *validationWorkflow) assessInitialStatus() error {
	_, initial, err := w.signerSession.ValidateCurrentCertificate(w.ctx, w.input.Certificate)
	w.report.Initial = initial
	w.report.Certificate = initial

	if w.ctx.Err() != nil || errors.Is(err, pki.ErrLimit) {
		return errors.Join(w.ctx.Err(), err)
	}

	sub := initial.SubIndication
	w.report.Steps = append(w.report.Steps, Step{Clause: "5.5.4", Action: "compare-basic-status", SubIndication: sub, Object: w.input.Signature, Before: w.now, After: w.report.Best})

	if err == nil {
		return nil
	}

	if cause := w.rejectLateContent(sub); cause != nil {
		return errors.Join(cause, err)
	}

	// A stale pre-expiry list does not establish retention for the
	// with-time process, even if it would be fresh at the signature time.
	if initial.StaleEvidence != nil && initial.At.After(w.certificate.NotAfter) {
		w.report.SubIndication = outOfBounds
		return errors.Join(ErrValidation, err)
	}

	if w.initialStatusRecoverable(initial) {
		return nil
	}

	w.report.SubIndication = sub

	return errors.Join(ErrValidation, err)
}

func (w *validationWorkflow) initialStatusRecoverable(initial pki.CertificateAssessment) bool {
	if !w.report.Best.Before(w.certificate.NotAfter) {
		return false
	}

	switch initial.SubIndication {
	case outNotRevoked:
		return true
	case revoked, revokedCA, tryLater:
		for _, claim := range initial.Evidence {
			if claim.AssertedStatus() != assertedRevoked {
				continue
			}

			invalidity := claim.InvalidityDate()

			return w.report.Best.Before(claim.RevokedAt()) && (invalidity.IsZero() || w.report.Best.Before(invalidity))
		}

		return initial.SubIndication == tryLater && freshForSignature(w.input.Certificate, initial.Evidence, w.report.Best, w.config.SignerHistory.RevocationFreshness)
	}

	return false
}
