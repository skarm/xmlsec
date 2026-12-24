package xades

import (
	"errors"
	"fmt"
	"time"

	"github.com/skarm/xmlsec/pki"
	"github.com/skarm/xmlsec/timestamp"
)

// ErrRevocationFreshness means an authenticated assertion used by PKI
// does not meet the additional EN 319 102-1 clause 5.2.5 age constraint.
var ErrRevocationFreshness = errors.New("xades: insufficient revocation freshness")

// RevocationFreshness sets additional strict age limits on the status data
// actually used by PKI. A nil duration derives the interval from thisUpdate
// and nextUpdate, failing if nextUpdate is absent. A configured age cannot
// extend PKI validity or make a revoked certificate valid.
type RevocationFreshness struct {
	// Signer applies to signer verification, at proof time in the B-T profile.
	Signer *time.Duration
	// TSA applies at validation time to signature and archive timestamps.
	TSA *time.Duration
}

func (f *RevocationFreshness) snapshot() (*RevocationFreshness, error) {
	if f == nil {
		return nil, nil
	}

	out := *f
	for _, slot := range []**time.Duration{&out.Signer, &out.TSA} {
		if *slot != nil {
			age := **slot
			if age < 0 {
				return nil, ErrProfile
			}

			*slot = &age
		}
	}

	return &out, nil
}

func (f *RevocationFreshness) check(signer *pki.Result, tokens ...[]*timestamp.Result) error {
	if f == nil {
		return nil
	}

	if err := checkStatusAge(signer, f.Signer); err != nil {
		return err
	}

	for _, group := range tokens {
		for _, token := range group {
			if err := checkStatusAge(token.Trust(), f.TSA); err != nil {
				return err
			}
		}
	}

	return nil
}

func checkStatusAge(trust *pki.Result, maximum *time.Duration) error {
	if trust == nil || trust.RevocationStatus() != pki.Valid {
		return ErrRevocationFreshness
	}

	for _, item := range trust.Evidence() {
		limit := item.NextUpdate().Sub(item.ThisUpdate())
		if maximum != nil {
			limit = *maximum
		} else if item.NextUpdate().IsZero() || limit <= 0 {
			return fmt.Errorf("%w: no usable nextUpdate for %s", ErrRevocationFreshness, item.TargetCertificateSHA256())
		}

		if !item.IssuedAt().After(item.ValidationTime().Add(-limit)) {
			return fmt.Errorf("%w: %s for %s at %s", ErrRevocationFreshness, item.FingerprintSHA256(), item.TargetCertificateSHA256(), item.ValidationTime().UTC().Format(time.RFC3339Nano))
		}
	}

	return nil
}
