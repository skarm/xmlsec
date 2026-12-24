package sp

import (
	"context"
	"slices"
	"time"
	"unicode/utf8"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/saml/binding"
	"github.com/skarm/xmlsec/saml/internal/profile"
	"github.com/skarm/xmlsec/saml/metadata"
	"github.com/skarm/xmlsec/saml/protocol"
	"github.com/skarm/xmlsec/saml/replay"
)

// UnsolicitedOptions supplies trusted expectations for an IdP-initiated login.
// The application selects Issuer and Destination independently of the response.
type UnsolicitedOptions struct {
	Issuer        string
	Destination   string
	At            time.Time
	ClientAddress string
	// Authorize optionally applies application browser or account policy after
	// authentication and before the atomic replay-store operation. RelayState is
	// opaque binding data and may be absent. Create application sessions only
	// after the consume operation has succeeded.
	Authorize func(context.Context, *protocol.VerifiedAssertion, *string) error
}

// ConsumeUnsolicitedPOST authenticates a response delivered by the HTTP-POST
// binding and consumes its replay identifiers. It never uses pending request
// state or interprets RelayState as a redirect URL.
func (s *ServiceProvider) ConsumeUnsolicitedPOST(ctx context.Context, form []byte, options UnsolicitedOptions) (*protocol.VerifiedAssertion, error) {
	if err := s.checkUnsolicited(ctx, options); err != nil {
		return nil, err
	}

	message, err := binding.DecodePOST(ctx, form, binding.Response, s.c.POSTLimits)
	if err != nil {
		return nil, err
	}

	var relay *string
	if value, present := message.RelayState(); present {
		relay = &value
	}

	return s.consumeUnsolicited(ctx, message.UnverifiedDocument(), metadata.HTTPPost, relay, options)
}

// ConsumeUnsolicitedArtifact accepts an IdP-initiated response retrieved by an
// authenticated, single-use HTTP-Artifact resolution exchange with the
// expected issuer. The application supplies the resolved response and relay.
func (s *ServiceProvider) ConsumeUnsolicitedArtifact(ctx context.Context, message *document.Document, relay *string, options UnsolicitedOptions) (*protocol.VerifiedAssertion, error) {
	if err := s.checkUnsolicited(ctx, options); err != nil {
		return nil, err
	}

	if relay != nil && (len(*relay) > profile.HTTPRelayStateMaxBytes || !utf8.ValidString(*relay)) {
		return nil, ErrPolicy
	}

	return s.consumeUnsolicited(ctx, message, metadata.HTTPArtifact, relay, options)
}

func (s *ServiceProvider) checkUnsolicited(ctx context.Context, options UnsolicitedOptions) error {
	if s == nil || ctx == nil || options.At.IsZero() || !contains(s.c.UnsolicitedIDPs, options.Issuer) || !profile.Endpoint(options.Destination, true) {
		return ErrPolicy
	}

	return ctx.Err()
}

func (s *ServiceProvider) consumeUnsolicited(ctx context.Context, message *document.Document, transport string, relay *string, options UnsolicitedOptions) (*protocol.VerifiedAssertion, error) {
	if message == nil {
		return nil, ErrPolicy
	}

	own, other, err := s.roles(ctx, options.Issuer, options.At)
	if err != nil {
		return nil, err
	}

	if !slices.ContainsFunc(own.Endpoints(metadata.AssertionConsumerService), func(endpoint metadata.Endpoint) bool {
		return endpoint.Location == options.Destination && endpoint.AcceptsTransport(transport, false)
	}) {
		return nil, ErrPolicy
	}

	decryption, err := s.decryptionFor(own)
	if err != nil {
		return nil, err
	}

	verify := protocol.ResponseOptions{
		AllowContextDeclaration: s.c.AllowContextDeclaration, AllowUUIDXML: s.c.AllowUUIDXML,
		Schemas: s.c.Schemas,
		Issuer:  options.Issuer, Audience: s.c.EntityID, Destination: options.Destination,
		At: options.At, ExpectedAddress: options.ClientAddress, Limits: s.c.Limits, Policy: s.c.VerificationPolicy,
		AllowUnsignedResponse: s.c.AllowUnsignedResponse, AllowUnsignedAssertion: s.c.AllowUnsignedAssertion, Decryption: decryption,
		RequireEncryption: s.c.RequireEncryption, AllowedNameIDFormats: own.NameIDFormats(),
		AllowProxyRestriction: s.c.AllowProxyRestriction, BaseIDs: s.c.BaseIDs,
	}
	responseMetadataPolicy("", own, &verify)

	result, err := protocol.VerifyUnsolicitedResponse(ctx, message, other.SigningKeys(), verify)
	if err != nil {
		return nil, err
	}

	if len(other.Endpoints(metadata.SingleLogoutService)) > 0 && result.SessionIndex() == "" {
		return nil, protocol.ErrProfile
	}

	if options.Authorize != nil {
		if err := options.Authorize(ctx, result, relay); err != nil {
			return nil, err
		}
	}

	if err := s.consumeReplay(ctx, result, options.Issuer, options.At, "", time.Time{}); err != nil {
		return nil, err
	}

	return result, nil
}

func (s *ServiceProvider) consumeReplay(ctx context.Context, result *protocol.VerifiedAssertion, issuer string, at time.Time, requestID string, requestExpiry time.Time) error {
	expires, err := s.replayExpiry(at, requestExpiry, result.NotOnOrAfter())
	if err != nil {
		return err
	}

	entries := make([]replay.Entry, 0, 3)
	if requestID != "" {
		entries = append(entries, replay.Entry{Scope: scope("request", s.c.EntityID, issuer), ID: requestID, ExpiresAt: expires})
	}

	entries = append(entries, replay.Entry{Scope: scope("assertion", s.c.EntityID, issuer), ID: result.AssertionID(), ExpiresAt: expires})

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
