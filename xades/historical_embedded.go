package xades

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/skarm/xmlsec/evidence/ers"
	"github.com/skarm/xmlsec/internal/historical"
	"github.com/skarm/xmlsec/pki"
)

// Check the input before mixing any caller-supplied values with material
// from the signed document. Source observations still need exact bindings.
func checkSealingInputs(ctx context.Context, baseline *BaselineResult, input ValidationEvidence) error {
	for _, e := range []pki.Evidence{input.Signer, input.TSA} {
		if len(e.Intermediates)+len(e.CRLs)+len(e.OCSPResponses) != 0 {
			return fmt.Errorf("%w: detached validation material", ErrEvidenceRecord)
		}
	}

	if baseline.signingTime == "" || len(baseline.CertificateReferences()) == 0 {
		return fmt.Errorf("%w: missing signed time or certificate identifier", ErrEvidenceRecord)
	}

	basic := baseline.Basic()

	candidates, err := embeddedSigningCandidates(ctx, basic.Signature().Signature())
	if err != nil {
		return errors.Join(ErrEvidenceRecord, err)
	}

	der := basic.CertificateDER()

	if !slices.ContainsFunc(candidates, func(b []byte) bool { return bytes.Equal(der, b) }) {
		return errors.Join(ErrEvidenceRecord, ErrNoSigningCertificate)
	}

	return nil
}

// A successful recovery at the earliest proof does not establish that
// every later signature timestamp preceded expiration or revocation.
func checkSealingTimes(der []byte, state *historical.Report, records []*ers.Result) error {
	signer, err := cert(der)
	if err != nil {
		return errors.Join(ErrEvidenceRecord, err)
	}

	end := signer.NotAfter
	digest := sha256.Sum256(der)
	target := hex.EncodeToString(digest[:])

	for _, group := range [][]*pki.VerifiedEvidence{state.Initial.Evidence, state.Certificate.Evidence, state.Current.Evidence(), state.Past.Evidence()} {
		for _, e := range group {
			if e.TargetCertificateSHA256() == target {
				end = earlierBound(end, e.RevokedAt())
				end = earlierBound(end, e.InvalidityDate())
			}
		}
	}

	var firstSeal time.Time
	for _, record := range records {
		firstSeal = earlierBound(firstSeal, record.FirstTime())
	}

	found := false

	for _, stamp := range state.Stamps {
		if stamp.Archive || stamp.Content {
			continue
		}

		found = true

		if stamp.Indication != historical.Passed || stamp.Upper.IsZero() || !stamp.Upper.Before(end) || !firstSeal.IsZero() && stamp.Upper.After(firstSeal) {
			return fmt.Errorf("%w: signature timestamp outside sealing interval", ErrEvidenceRecord)
		}
	}

	if !found {
		return fmt.Errorf("%w: signature timestamp required", ErrEvidenceRecord)
	}

	return nil
}

func earlierBound(bound, candidate time.Time) time.Time {
	if !candidate.IsZero() && (bound.IsZero() || candidate.Before(bound)) {
		return candidate
	}

	return bound
}
