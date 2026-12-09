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

func TestMessageAgeBoundaryIsExclusive(t *testing.T) {
	const kind = string(AttributeQuery)
	raw := []byte(`<p:` + kind + ` xmlns:p="` + ProtocolNamespace + `" ID="_query" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"/>`)
	doc, err := document.Parse(t.Context(), raw, document.Limits{})
	if err != nil {
		t.Fatal(err)
	}

	issued := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	limits := Limits{MaxMessageAge: time.Minute}
	deadline := issued.Add(limits.MaxMessageAge)

	if _, _, err := header(doc.Root(), kind, deadline.Add(-time.Nanosecond), limits); err != nil {
		t.Fatal(err)
	}

	if _, _, err := header(doc.Root(), kind, deadline, limits); !errors.Is(err, ErrConditions) {
		t.Fatalf("message age check returned %v, want %v", err, ErrConditions)
	}
}
