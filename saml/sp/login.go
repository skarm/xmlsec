package sp

import (
	"bytes"
	"context"
	"slices"
	"time"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/saml/metadata"
	"github.com/skarm/xmlsec/saml/protocol"
	"github.com/skarm/xmlsec/saml/replay"
)

func (s *ServiceProvider) verifyLogin(ctx context.Context, message *document.Document, other *metadata.Role, opt protocol.ResponseOptions, unsolicited bool) ([]*protocol.VerifiedAssertion, error) {
	verify, verifySet := protocol.VerifyResponse, protocol.VerifyResponseSet
	if unsolicited {
		verify, verifySet = protocol.VerifyUnsolicitedResponse, protocol.VerifyUnsolicitedResponseSet
	}

	var results []*protocol.VerifiedAssertion

	var err error
	if s.c.AllowMultipleAssertions {
		results, err = verifySet(ctx, message, other.SigningKeys(), opt)
	} else {
		var single *protocol.VerifiedAssertion

		single, err = verify(ctx, message, other.SigningKeys(), opt)
		results = []*protocol.VerifiedAssertion{single}
	}

	if err != nil {
		return nil, err
	}

	first := results[0]
	if len(other.Endpoints(metadata.SingleLogoutService)) > 0 && first.SessionIndex() == "" {
		return nil, protocol.ErrProfile
	}

	for _, next := range results[1:] {
		if !sameLogin(first, next) {
			return nil, protocol.ErrProfile
		}
	}

	return results, nil
}

// Protocol already checks the complete NameID and trusted issuer. Require
// one explicit session and authentication event. No equivalence rule exists
// here for two inline XML declarations.
func sameLogin(a, b *protocol.VerifiedAssertion) bool {
	x, y := a.ContextDeclaration(), b.ContextDeclaration()

	return a.SessionIndex() != "" && a.SessionIndex() == b.SessionIndex() &&
		a.SessionNotOnOrAfter().Equal(b.SessionNotOnOrAfter()) &&
		a.AuthnInstant().Equal(b.AuthnInstant()) && a.AuthnContext() == b.AuthnContext() &&
		!x.Inline.Valid() && !y.Inline.Valid() && x.Reference == y.Reference &&
		slices.Equal(a.AuthenticatingAuthorities(), b.AuthenticatingAuthorities()) &&
		a.SubjectConfirmationMethod() == b.SubjectConfirmationMethod() && a.Attester() == b.Attester() &&
		bytes.Equal(a.HolderOfKeyCertificate(), b.HolderOfKeyCertificate())
}

func (s *ServiceProvider) selectAssertion(ctx context.Context, results []*protocol.VerifiedAssertion) (*protocol.VerifiedAssertion, error) {
	if len(results) == 1 || s.c.SelectAssertion == nil {
		return results[0], nil
	}

	snapshot := make([]protocol.VerifiedAssertion, len(results))
	for i, result := range results {
		snapshot[i] = *result
	}

	index, err := s.c.SelectAssertion(ctx, snapshot)
	if err != nil {
		return nil, err
	}

	if index < 0 || index >= len(results) {
		return nil, ErrPolicy
	}

	return results[index], nil
}

func (s *ServiceProvider) consumeReplay(ctx context.Context, results []*protocol.VerifiedAssertion, issuer string, at time.Time, requestID string, requestExpiry time.Time) error {
	result := results[0]
	latest := result.NotOnOrAfter()

	for _, assertion := range results[1:] {
		if expiry := assertion.NotOnOrAfter(); expiry.After(latest) {
			latest = expiry
		}
	}

	expires, err := s.replayExpiry(at, requestExpiry, latest)
	if err != nil {
		return err
	}

	entries := make([]replay.Entry, 0, len(results)+2)
	if requestID != "" {
		entries = append(entries, replay.Entry{Scope: scope("request", s.c.EntityID, issuer), ID: requestID, ExpiresAt: expires})
	}

	for _, assertion := range results {
		entries = append(entries, replay.Entry{Scope: scope("assertion", s.c.EntityID, issuer), ID: assertion.AssertionID(), ExpiresAt: expires})
	}

	if requestID != "" || result.ResponseAuthenticated() {
		entries = append(entries, replay.Entry{Scope: scope("response", s.c.EntityID, issuer), ID: result.ResponseID(), ExpiresAt: expires})
	}

	return s.c.Replay.Consume(ctx, entries, at)
}

func (s *ServiceProvider) replayExpiry(at, requestExpiry, assertionExpiry time.Time) (time.Time, error) {
	age, _, skew, err := protocol.AcceptanceWindow(s.c.Limits)
	if err != nil {
		return time.Time{}, err
	}

	// Retain the identifiers through every configured acceptance window.
	expires := assertionExpiry.Add(skew)
	if requestExpiry.After(expires) {
		expires = requestExpiry
	}

	// The message can first be accepted with IssueInstant at at+skew.
	// Keep the replay entry through its inclusive assertion age boundary.
	if window := at.Add(age + 2*skew + time.Nanosecond); window.After(expires) {
		expires = window
	}

	return expires, nil
}
