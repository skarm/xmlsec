package xades

import (
	"errors"
	"strings"
	"time"
)

// HistoricalClaimConstraints selects optional signed-property checks.
// Zero values disable the corresponding checks. A match establishes only
// what the signer claimed. No claim contributes proof of existence.
type HistoricalClaimConstraints struct {
	// SigningTimeFrom and SigningTimeThrough bound SigningTime inclusively.
	SigningTimeFrom time.Time
	// SigningTimeThrough includes the exact endpoint, without rounding fractions.
	SigningTimeThrough time.Time
	// ObjectReference and MIMEType must be specified together. They require
	// an exact DataObjectFormat match for this signed Reference fragment.
	ObjectReference string
	// MIMEType is compared literally, including parameters and case.
	MIMEType string
	// CountryName requires an exact production-place CountryName claim.
	CountryName string
}

func (c HistoricalClaimConstraints) checkConfig() error {
	if !c.SigningTimeFrom.IsZero() && !c.SigningTimeThrough.IsZero() && c.SigningTimeFrom.UTC().After(c.SigningTimeThrough.UTC()) {
		return ErrProfile
	}

	if (c.ObjectReference == "") != (c.MIMEType == "") || (c.ObjectReference != "" && (!strings.HasPrefix(c.ObjectReference, "#") || len(c.ObjectReference) == 1)) {
		return ErrProfile
	}

	return nil
}

func (c HistoricalClaimConstraints) check(b *BaselineResult, report *HistoricalReport) error {
	var failures []error

	record := func(clause, action string, ok bool) {
		if ok {
			report.recordConstraint(clause, action, "")
			return
		}

		failures = append(failures, report.constraintFailure(clause, action, ErrProfile))
	}
	if !c.SigningTimeFrom.IsZero() || !c.SigningTimeThrough.IsZero() {
		ok := b.SigningTimeLexical() != ""
		if !c.SigningTimeFrom.IsZero() {
			cmp, err := b.CompareSigningTime(c.SigningTimeFrom)
			ok = ok && err == nil && cmp >= 0
		}

		if !c.SigningTimeThrough.IsZero() {
			cmp, err := b.CompareSigningTime(c.SigningTimeThrough)
			ok = ok && err == nil && cmp <= 0
		}

		record("5.2.8.4.2.2", "claimed-signing-time", ok)
	}

	if c.ObjectReference != "" {
		want := c.ObjectReference
		if b != nil && b.indirect != nil && b.indirect.Document != nil {
			want = b.indirect.SignatureURI + want
		}

		match := false

		for _, format := range b.DataObjects() {
			if format.ObjectReference == want && format.MIMEType == c.MIMEType {
				match = true
				break
			}
		}

		record("5.2.8.4.2.3", "data-object-format", match)
	}

	if c.CountryName != "" {
		place := b.ProductionPlace()
		record("5.2.8.4.2.4", "production-place", place != nil && place.CountryName == c.CountryName)
	}

	return errors.Join(failures...)
}
