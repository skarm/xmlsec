package protocol //nolint:testpackage // Tests private time policies without signatures or transport.

import (
	"errors"
	"testing"
	"time"

	"github.com/skarm/xmlsec/document"
)

func TestAuthorityLifetimeWithoutConditions(t *testing.T) {
	issued := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	limits := Limits{MaxAssertionLifetime: time.Minute, ClockSkew: time.Second}
	deadline := issued.Add(limits.MaxAssertionLifetime + limits.ClockSkew)
	var conditions document.Element
	var assertion VerifiedAuthorityAssertion

	if err := authorityTimeWindow(conditions, issued, AssertionOptions{At: deadline.Add(-time.Nanosecond)}, limits, &assertion); err != nil {
		t.Fatal(err)
	}

	if err := authorityTimeWindow(conditions, issued, AssertionOptions{At: deadline}, limits, &assertion); !errors.Is(err, ErrConditions) {
		t.Fatalf("local expiry check returned %v, want %v", err, ErrConditions)
	}

	if !assertion.NotOnOrAfter().IsZero() {
		t.Fatal("local deadline was exposed as a signed expiry")
	}
}
