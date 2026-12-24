package historical

import (
	"errors"

	"github.com/skarm/xmlsec/pki"
)

func (w *validationWorkflow) checkScope() error {
	if w.config.Scope == Complete {
		return nil
	}

	if len(w.input.ArchiveProofs) != 0 {
		return ErrInput
	}

	for _, stamp := range w.input.Timestamps {
		if stamp.Archive {
			return ErrInput
		}
	}

	return nil
}

func (w *validationWorkflow) returnClause() string {
	switch w.config.Scope {
	case CurrentOnly:
		return "5.3"
	case WithTime:
		return "5.5"
	default:
		return clause563410
	}
}

// The scoped processes check a single instant. No path search may slide its
// control time, and no archived timestamp can recover an expired authority.
func (w *validationWorkflow) verifyScopedSigner() error {
	control := w.report.Best

	session := w.signerSession
	if !control.Equal(w.now) {
		if w.config.CheckBasicFirst {
			if err := w.assessInitialStatus(); err != nil {
				return err
			}
		}

		var err error

		session, err = w.config.Signer.NewHistoricalSession(w.ctx, w.config.SignerHistory, control, w.signerEvidence)
		if err != nil {
			return err
		}
	}

	current, detail, err := session.ValidateCurrentCertificate(w.ctx, w.input.Certificate)

	w.report.Certificate = detail
	if err != nil {
		if w.ctx.Err() != nil || errors.Is(err, pki.ErrLimit) {
			return err
		}

		if cause := w.rejectLateContent(detail.SubIndication); cause != nil {
			return errors.Join(cause, err)
		}

		w.report.SubIndication = detail.SubIndication

		return errors.Join(ErrValidation, err)
	}

	if initial := w.report.Initial.Path; initial != nil && initial.FingerprintSHA256() != detail.Path.FingerprintSHA256() {
		w.report.SubIndication = "CHAIN_CONSTRAINTS_FAILURE"

		return ErrValidation
	}

	w.material = signedMaterial{digest: w.input.Signature, certificate: w.input.Certificate, algorithm: w.input.SignatureMethod, hashes: w.input.Hashes, uses: w.input.Uses}
	if !materialReliable(w.material, w.certificate, control, w.config.SignerHistory.CryptoConstraints) {
		if cause := w.rejectLateContent(cryptoFailure); cause != nil {
			return cause
		}

		w.report.SubIndication = cryptoFailure

		return ErrValidation
	}

	w.report.Current, w.report.Validation = current, control

	return nil
}
