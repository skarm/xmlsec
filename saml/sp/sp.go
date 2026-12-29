package sp

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"net/url"
	"slices"
	"time"

	"github.com/skarm/xmlsec/saml/schema"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/nilcheck"
	"github.com/skarm/xmlsec/internal/signature"
	"github.com/skarm/xmlsec/saml/artifact"
	"github.com/skarm/xmlsec/saml/binding"
	"github.com/skarm/xmlsec/saml/ecp"
	"github.com/skarm/xmlsec/saml/internal/profile"
	"github.com/skarm/xmlsec/saml/internal/rotation"
	"github.com/skarm/xmlsec/saml/internal/xmlsig"
	"github.com/skarm/xmlsec/saml/metadata"
	"github.com/skarm/xmlsec/saml/proof"
	"github.com/skarm/xmlsec/saml/protocol"
	"github.com/skarm/xmlsec/saml/replay"
	"github.com/skarm/xmlsec/saml/state"
	"github.com/skarm/xmlsec/xmldsig"
)

var (
	// ErrPolicy reports SAML SP policy rejected.
	ErrPolicy = errors.New("SAML SP policy rejected")
	// ErrCorrelation reports SAML browser/request correlation failed.
	ErrCorrelation = errors.New("SAML browser/request correlation failed")
)

// Config supplies trusted metadata, signing keys, request and replay stores, and
// response validation policy.
type Config struct {
	// AllowMultipleAssertions accepts up to eight complete plaintext login
	// assertions in a signed response. All must identify the same subject and
	// session. By default the first assertion supplies application claims. All IDs
	// are consumed together. Applies to solicited and unsolicited login.
	AllowMultipleAssertions bool
	// SelectAssertion optionally chooses a zero-based index from multiple
	// verified assertions in signed order. Receives copies after session
	// checks, before replay consumption. Return an error to reject the set.
	// Only create a session after the consume operation has succeeded.
	SelectAssertion func(context.Context, []protocol.VerifiedAssertion) (int, error)
	// AllowContextDeclaration accepts inline and referenced declarations. A requested class still has to match.
	AllowContextDeclaration bool
	// AllowUUIDXML permits opaque structured values on UUID-named attributes.
	AllowUUIDXML bool
	// Schemas optionally checks Web SSO XML against the pinned OASIS schemas.
	Schemas *schema.Set
	// EntityID is the local entity identifier used for issuer and audience checks.
	EntityID string
	// Metadata supplies authenticated or explicitly trusted metadata and must honor
	// cancellation.
	Metadata metadata.Resolver
	// Signing supplies the local signer and its matching certificate.
	Signing protocol.SigningKey
	// AllowSigningKeyRotation enables explicit RotateSigningKey calls.
	AllowSigningKeyRotation bool
	// AllowDecryptionKeyRotation enables RotateDecryptionKeys and requires a
	// nonempty Decryption policy with a published key at use time.
	AllowDecryptionKeyRotation bool
	// VerificationPolicy sets algorithms accepted for peer XML signatures.
	VerificationPolicy xmldsig.Policy
	// Requests stores browser-bound pending requests; use shared storage across service
	// instances.
	Requests state.Store
	// Replay atomically consumes scoped identifiers; use shared storage across service
	// instances.
	Replay replay.Store
	// Limits bounds protocol message age, assertion lifetime and attribute values.
	Limits protocol.Limits
	// POSTLimits bounds POST binding messages and generated forms.
	POSTLimits binding.POSTLimits
	// RedirectLimits sets Redirect binding signature policy and query, inflation and XML
	// limits. An empty policy inherits Signing.Policy; an explicit policy must permit
	// the outgoing signature together with Signing.Policy.
	RedirectLimits binding.Options
	// RequestLifetime bounds pending requests; zero selects five minutes.
	// Values must be between one second and ten minutes.
	RequestLifetime time.Duration
	// AllowUnsignedResponse permits an unsigned Response envelope; the Assertion still
	// requires authentication.
	AllowUnsignedResponse bool
	// AllowUnsignedAssertion accepts an unsigned assertion only under an
	// authenticated Response when the local SP metadata permits it. A present
	// assertion signature must validate.
	AllowUnsignedAssertion bool
	// AllowProxyRestriction permits authenticated ProxyRestriction conditions.
	AllowProxyRestriction bool
	// BaseIDs permits the configured custom subject types when the request
	// does not require a specific NameID format.
	BaseIDs *protocol.BaseIDPolicy
	// UnsolicitedIDPs opts in to Web Browser SSO started by these exact trusted
	// identity providers. Empty disables unsolicited responses.
	UnsolicitedIDPs []string
	// Decryption selects explicit local RSA providers and exact algorithms.
	// Only providers authorized by this SP's trusted encryption metadata are used.
	Decryption *protocol.DecryptionOptions
	// RequireEncryption rejects plaintext at selected assertion positions.
	RequireEncryption protocol.EncryptionTargets
}

// BeginOptions selects an IdP, binding and authentication conditions and supplies the
// browser correlation secret.
type BeginOptions struct {
	// Consent is the issuer’s own statement. Empty omits the attribute.
	Consent protocol.Consent
	// At is the explicit trusted time used by this operation.
	At time.Time
	// ACSIndex selects an exact metadata endpoint index. Nil uses the default endpoint;
	// a pointer to zero selects index zero explicitly.
	ACSIndex *uint16
	// IDP selects the trusted identity provider by its metadata entity identifier.
	IDP string
	// Binding selects HTTP-Redirect (default), HTTP-POST, HTTP-Artifact or PAOS (ECP).
	Binding string
	// ResponseBinding selects HTTP-POST (default), HTTP-Artifact or PAOS.
	// PAOS initiation always selects PAOS responses.
	ResponseBinding string
	// NameIDFormat optionally requests an exact subject identifier format URI.
	NameIDFormat string
	// BrowserBinding is a server-generated, unpredictable browser or session secret.
	BrowserBinding []byte
	// RequestedContexts lists requested authentication context class URIs for exact
	// comparison.
	RequestedContexts []string
	// Scoping carries SAML proxy context and restrictions to the selected IdP.
	Scoping *protocol.Scoping
	// ChannelBindings enables the negotiated ECP 2.0 channel binding option.
	// Supply data from the actual client/SP TLS connection; PAOS is required.
	ChannelBindings []protocol.ChannelBinding
	// ForceAuthn requests fresh authentication.
	ForceAuthn bool
	// IsPassive forbids interaction with the subject when true.
	IsPassive bool
	// AllowCreateNameID permits the IdP to create a new subject identifier when true.
	AllowCreateNameID bool
	// HolderOfKey requires ECP HoK; the handler must check client negotiation.
	HolderOfKey bool
}

// ConsumeOptions supplies trusted verification time, browser correlation secret and an
// optional expected client address.
type ConsumeOptions struct {
	// At is the explicit trusted time used by this operation.
	At time.Time
	// BrowserBinding is an unpredictable, application-protected browser correlation secret.
	BrowserBinding []byte
	// ClientAddress is the expected client address when validating subject confirmation.
	ClientAddress string
	// ExpectedRequestID optionally binds consumption to a particular pending
	// request even when multiple requests share the same browser session.
	ExpectedRequestID string
	proof             *proof.Verified
}

// ServiceProvider initiates solicited SAML login and validates and consumes correlated
// responses.
type ServiceProvider struct {
	active     *rotation.Store
	decryption *rotation.Decryption
	c          Config
}

// EntityID returns the service provider's configured SAML entity identifier.
func (s *ServiceProvider) EntityID() string {
	if s == nil {
		return ""
	}

	return s.c.EntityID
}

// NewServiceProvider validates and snapshots ServiceProvider policy and required trusted adapters.
func NewServiceProvider(c Config) (*ServiceProvider, error) {
	const (
		defaultRequestLifetime = 5 * time.Minute
		maximumRequestLifetime = 10 * time.Minute
		minimumRequestLifetime = time.Second
	)

	if !profile.URI(c.EntityID) || nilcheck.IsNil(c.Metadata) || nilcheck.IsNil(c.Requests) || nilcheck.IsNil(c.Replay) || nilcheck.IsNil(c.Signing.Key) || c.Signing.Secret != nil || protocol.ValidatePolicy(c.Limits) != nil {
		return nil, ErrPolicy
	}

	if c.RequestLifetime == 0 {
		c.RequestLifetime = defaultRequestLifetime
	}

	if c.RequestLifetime < minimumRequestLifetime || c.RequestLifetime > maximumRequestLifetime {
		return nil, ErrPolicy
	}

	public := signature.SignerPublic(c.Signing.Key)
	if e := signature.Key(public); e != nil {
		return nil, e
	}

	if c.Signing.SignatureMethod == "" {
		switch public.(type) {
		case *rsa.PublicKey:
			c.Signing.SignatureMethod = xmldsig.RSASHA256
		case *ecdsa.PublicKey:
			c.Signing.SignatureMethod = xmldsig.ECDSASHA256
		default:
			return nil, ErrPolicy
		}
	}

	c.VerificationPolicy = xmlsig.ClonePolicy(c.VerificationPolicy)
	c.Signing.CertificateDER = bytes.Clone(c.Signing.CertificateDER)
	c.Signing.InclusivePrefixes = append([]string(nil), c.Signing.InclusivePrefixes...)
	c.Signing.Policy = xmlsig.ClonePolicy(c.Signing.Policy)
	c.RedirectLimits.Policy = xmlsig.ClonePolicy(c.RedirectLimits.Policy)

	var err error

	c.UnsolicitedIDPs, err = profile.CloneEntityAllowlist(c.UnsolicitedIDPs)
	if err != nil {
		return nil, ErrPolicy
	}

	c.Decryption, err = protocol.CloneDecryption(c.Decryption)
	if err != nil || c.RequireEncryption&^(protocol.EncryptAssertion|protocol.EncryptNameID|protocol.EncryptAttributes) != 0 || c.RequireEncryption != 0 && c.Decryption == nil {
		return nil, ErrPolicy
	}

	provider := &ServiceProvider{c: c}
	if c.AllowDecryptionKeyRotation {
		if c.Decryption == nil {
			return nil, ErrPolicy
		}

		provider.decryption = rotation.NewDecryption(c.Decryption, c.Metadata, c.EntityID, ErrPolicy, rotation.Pin{Role: metadata.ServiceProvider})
		provider.c.Decryption = nil
	}

	if c.AllowSigningKeyRotation {
		provider.active = rotation.New(c.Signing, c.Metadata, c.EntityID, ErrPolicy, rotation.Pin{Role: metadata.ServiceProvider})
		provider.c.Signing = protocol.SigningKey{}
	}

	return provider, nil
}

// RotateDecryptionKeys replaces the entire ordered RSA provider list. Enable
// AllowDecryptionKeyRotation and publish all keys for encryption first. Install
// both providers during overlap, then only the new one. Keep providers usable
// for exchanges in flight. Algorithm policy and attempt limits stay fixed.
func (s *ServiceProvider) RotateDecryptionKeys(ctx context.Context, keys []crypto.Decrypter, at time.Time) error {
	if s == nil || s.decryption == nil {
		return ErrPolicy
	}

	return s.decryption.Rotate(ctx, keys, at)
}

// RotateSigningKey switches future requests to a matching signer and certificate
// of the same key family. Enable AllowSigningKeyRotation and publish the key in
// trusted SP metadata first. Keep both signers usable during the handover.
// A competing change during validation returns ErrPolicy.
func (s *ServiceProvider) RotateSigningKey(ctx context.Context, key crypto.Signer, certificateDER []byte, at time.Time) error {
	if s == nil || s.active == nil {
		return ErrPolicy
	}

	return s.active.Rotate(ctx, key, certificateDER, at)
}

// Begin creates a signed solicited request and records its browser-bound pending state
// before returning transport data.
func (s *ServiceProvider) Begin(ctx context.Context, o BeginOptions) (*Outbound, error) {
	const (
		fieldRelayState         = "RelayState"
		fieldSAMLEncoding       = "SAMLEncoding"
		fieldSAMLRequest        = "SAMLRequest"
		fieldSAMLResponse       = "SAMLResponse"
		fieldSignature          = "Signature"
		fieldSignatureAlgorithm = "SigAlg"
		relayStateRandomBytes   = 32
	)

	if s == nil || ctx == nil || o.At.IsZero() || !profile.URI(o.IDP) {
		return nil, ErrPolicy
	}

	if e := ctx.Err(); e != nil {
		return nil, e
	}

	browser, e := state.BrowserDigest(o.BrowserBinding)
	if e != nil {
		return nil, e
	}

	if err := normalizeBeginBindings(&o); err != nil {
		return nil, err
	}

	own, other, e := s.roles(ctx, o.IDP, o.At)
	if e != nil {
		return nil, e
	}

	signing := s.c.Signing
	if s.active != nil {
		signing = s.active.Load()
	}

	if !rotation.Allowed(signature.SignerPublic(signing.Key), own) {
		return nil, ErrPolicy
	}

	acs, e := beginACS(own, o)
	if e != nil {
		return nil, e
	}

	if err := s.checkNameIDFormat(o.NameIDFormat, own, other); err != nil {
		return nil, err
	}

	destination, e := beginEndpoint(other, o)
	if e != nil {
		return nil, e
	}

	u, e := url.Parse(destination)
	if e != nil {
		return nil, ErrPolicy
	}

	values, e := url.ParseQuery(u.RawQuery)
	if e != nil {
		return nil, ErrPolicy
	}

	for _, k := range []string{fieldSAMLRequest, fieldSAMLResponse, fieldRelayState, fieldSignatureAlgorithm, fieldSignature, fieldSAMLEncoding} {
		if _, ok := values[k]; ok {
			return nil, ErrPolicy
		}
	}

	requestID, e := profile.NewID()
	if e != nil {
		return nil, e
	}

	relayBytes := make([]byte, relayStateRandomBytes)
	if _, e = rand.Read(relayBytes); e != nil {
		return nil, e
	}

	relay := base64.RawURLEncoding.EncodeToString(relayBytes)

	expires := o.At.Add(s.c.RequestLifetime)
	if own.ExpiresAt().Before(expires) {
		expires = own.ExpiresAt()
	}

	if other.ExpiresAt().Before(expires) {
		expires = other.ExpiresAt()
	}

	spec := protocol.AuthnRequest{Schemas: s.c.Schemas, Consent: o.Consent, ID: requestID, Issuer: s.c.EntityID, Destination: destination, ACS: acs.Location, ResponseBinding: o.ResponseBinding, IssueInstant: o.At, NameIDFormat: o.NameIDFormat, RequestedContexts: append([]string(nil), o.RequestedContexts...), ForceAuthn: o.ForceAuthn, IsPassive: o.IsPassive, AllowCreateNameID: o.AllowCreateNameID}
	spec.SOAPContext = o.Binding == metadata.HTTPArtifact
	spec.Scoping = o.Scoping

	spec.ChannelBindings = protocol.CloneChannelBindings(o.ChannelBindings)

	var signed *document.Document

	switch o.Binding {
	case metadata.HTTPRedirect:
		signed, e = protocol.BuildAuthnRequest(ctx, spec)
	case metadata.PAOS:
		if o.HolderOfKey {
			signed, e = ecp.HoKChallenge(ctx, spec, signing, &relay, "")
		} else {
			signed, e = ecp.Challenge(ctx, spec, signing, &relay, "")
		}
	default:
		signed, e = protocol.SignAuthnRequest(ctx, spec, signing)
	}

	if e != nil {
		return nil, e
	}

	out := &Outbound{destination: destination, binding: o.Binding, requestID: requestID, relay: relay, expires: expires, doc: signed, limits: s.c.POSTLimits}
	out.issuer = s.c.EntityID

	out.recipient = o.IDP
	switch o.Binding {
	case metadata.HTTPRedirect:
		out.query, e = s.signRedirect(ctx, signed, &relay, signing)
	case metadata.HTTPPost:
		_, e = binding.WritePOST(ctx, io.Discard, signed, binding.Request, &relay, s.c.POSTLimits)
	}

	if e != nil {
		return nil, e
	}

	pending := state.Pending{SP: s.c.EntityID, IDP: o.IDP, RequestID: requestID, RelayState: relay, ACS: acs.Location, IssuedAt: o.At, ExpiresAt: expires, BrowserSHA256: browser, NameIDFormat: pendingNameID(o.NameIDFormat), RequestedContexts: append([]string(nil), o.RequestedContexts...), ForceAuthn: o.ForceAuthn}

	pending.ResponseBinding = o.ResponseBinding

	pending.ChannelBindings = protocol.CloneChannelBindings(spec.ChannelBindings)

	pending.RequireHolderOfKey = o.HolderOfKey
	if e = s.c.Requests.Put(ctx, pending, o.At); e != nil {
		return nil, e
	}

	return out, nil
}

func (s *ServiceProvider) signRedirect(ctx context.Context, d *document.Document, relay *string, signing protocol.SigningKey) (string, error) {
	opt := s.c.RedirectLimits
	if opt.Policy.IsZero() {
		opt.Policy = signing.Policy
	}

	var err error

	opt.Policy, err = xmldsig.IntersectPolicies(signing.Policy, opt.Policy)
	if err != nil {
		return "", err
	}

	opt.SignatureMethod = signing.SignatureMethod

	return binding.SignRedirect(ctx, d, binding.Request, relay, signing.Key, opt)
}

func pendingNameID(s string) string {
	if s == protocol.NameIDUnspecified {
		return ""
	}

	return s
}

func (s *ServiceProvider) checkNameIDFormat(format string, own, other *metadata.Role) error {
	if format == protocol.NameIDEncrypted {
		decryption, err := s.decryptionFor(own)
		if err != nil || decryption == nil {
			return ErrPolicy
		}

		return nil
	}

	if format != "" && format != protocol.NameIDUnspecified {
		ownFormats, otherFormats := own.NameIDFormats(), other.NameIDFormats()
		if len(ownFormats) > 0 && !contains(ownFormats, format) || len(otherFormats) > 0 && !contains(otherFormats, format) {
			return ErrPolicy
		}
	}

	return nil
}

func beginACS(own *metadata.Role, o BeginOptions) (metadata.Endpoint, error) {
	if o.HolderOfKey {
		if endpoint, err := own.HoKACS(o.ResponseBinding, o.ACSIndex); err == nil {
			return endpoint, nil
		}
	}

	return own.ACS(o.ResponseBinding, o.ACSIndex)
}

func beginEndpoint(other *metadata.Role, o BeginOptions) (string, error) {
	requestBinding := o.Binding
	if requestBinding == metadata.PAOS {
		requestBinding = metadata.SOAP
	}

	endpoints := other.Endpoints(metadata.SingleSignOnService)

	var destination string

	preferHoK := o.HolderOfKey && slices.ContainsFunc(endpoints, func(ep metadata.Endpoint) bool { return ep.HolderOfKey() && ep.TransportBinding() == requestBinding })
	for _, ep := range endpoints {
		if ep.HolderOfKey() == preferHoK && ep.TransportBinding() == requestBinding {
			if destination != "" {
				return "", ErrPolicy
			}

			destination = ep.Location
		}
	}

	if destination == "" {
		return "", ErrPolicy
	}

	return destination, nil
}

// ConsumePOST returns an assertion only AFTER browser correlation, metadata,
// all protocol checks, and an atomic replay-store commit. RelayState by itself
// is insufficient and is never used as an open redirect destination.
func (s *ServiceProvider) ConsumePOST(ctx context.Context, form []byte, o ConsumeOptions) (*protocol.VerifiedAssertion, error) {
	if s == nil || ctx == nil || o.At.IsZero() {
		return nil, ErrPolicy
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	if _, err := state.BrowserDigest(o.BrowserBinding); err != nil {
		return nil, err
	}

	message, e := binding.DecodePOST(ctx, form, binding.Response, s.c.POSTLimits)
	if e != nil {
		return nil, e
	}

	relay, present := message.RelayState()
	if !present {
		return nil, ErrCorrelation
	}

	return s.consumeDocument(ctx, message.UnverifiedDocument(), relay, metadata.HTTPPost, o)
}

// ConsumePAOS validates an ECP response using the same browser binding, metadata,
// assertion policy and atomic replay checks as HTTP-POST Web SSO.
func (s *ServiceProvider) ConsumePAOS(ctx context.Context, raw []byte, o ConsumeOptions) (*protocol.VerifiedAssertion, error) {
	d, relay, err := ecp.DecodeResponse(ctx, raw, "", binding.SOAPOptions{})
	if err != nil {
		return nil, err
	}

	if relay == nil {
		return nil, ErrCorrelation
	}

	return s.consumeDocument(ctx, d, *relay, metadata.PAOS, o)
}

// ConsumeECP validates a PAOS response with possession established for its exact
// SOAP snapshot. SAML signatures, pending HoK requirements and replay are checked.
func (s *ServiceProvider) ConsumeECP(ctx context.Context, p *proof.Verified, o ConsumeOptions) (*protocol.VerifiedAssertion, error) {
	if p == nil {
		return nil, ErrPolicy
	}

	d, relay, err := ecp.ExtractResponse(ctx, p.Message(), "")
	if err != nil {
		return nil, err
	}

	if relay == nil {
		return nil, ErrCorrelation
	}

	o.proof = p

	return s.consumeDocument(ctx, d, *relay, metadata.PAOS, o)
}

// ConsumeArtifact validates a resolved artifact's SAML response. Resolution must
// already have authenticated the peer and single-use artifact. RelayState and
// browser binding are correlated with the enclosed response's own request ID.
func (s *ServiceProvider) ConsumeArtifact(ctx context.Context, message *document.Document, relay string, o ConsumeOptions) (*protocol.VerifiedAssertion, error) {
	return s.consumeDocument(ctx, message, relay, metadata.HTTPArtifact, o)
}

func (s *ServiceProvider) consumeDocument(ctx context.Context, message *document.Document, relay, responseBinding string, o ConsumeOptions) (*protocol.VerifiedAssertion, error) {
	const (
		minimumRelayStateBytes = 16
	)

	if s == nil || s.c.Requests == nil || ctx == nil || o.At.IsZero() || message == nil {
		return nil, ErrPolicy
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	browser, e := state.BrowserDigest(o.BrowserBinding)
	if e != nil {
		return nil, e
	}

	if len(relay) < minimumRelayStateBytes {
		return nil, ErrCorrelation
	}

	pending, e := s.c.Requests.Get(ctx, s.c.EntityID, relay, o.At)
	if e != nil {
		return nil, e
	}

	if pending.SP != s.c.EntityID || pending.RelayState != relay || !o.At.Before(pending.ExpiresAt) || pending.IssuedAt.After(o.At) || subtle.ConstantTimeCompare(pending.BrowserSHA256[:], browser[:]) != 1 {
		return nil, ErrCorrelation
	}

	if o.ExpectedRequestID != "" && o.ExpectedRequestID != pending.RequestID {
		return nil, ErrCorrelation
	}

	expectedBinding := pending.ResponseBinding
	if expectedBinding == "" {
		expectedBinding = metadata.HTTPPost
	}

	if responseBinding != expectedBinding {
		return nil, ErrPolicy
	}

	own, other, e := s.roles(ctx, pending.IDP, o.At)
	if e != nil {
		return nil, e
	}

	allowedACS := slices.ContainsFunc(own.Endpoints(metadata.AssertionConsumerService), func(ep metadata.Endpoint) bool {
		return ep.AcceptsTransport(responseBinding, pending.RequireHolderOfKey) && ep.Location == pending.ACS
	})
	if !allowedACS {
		return nil, ErrPolicy
	}

	opt := protocol.ResponseOptions{Schemas: s.c.Schemas, Issuer: pending.IDP, Audience: s.c.EntityID, Destination: pending.ACS, ExpectedRequestID: pending.RequestID, At: o.At, RequestIssueInstant: pending.IssuedAt, ForceAuthn: pending.ForceAuthn, ExpectedAuthnContexts: append([]string(nil), pending.RequestedContexts...), ExpectedAddress: o.ClientAddress, Limits: s.c.Limits, Policy: s.c.VerificationPolicy, AllowUnsignedResponse: s.c.AllowUnsignedResponse}
	opt.AllowUnsignedAssertion = s.c.AllowUnsignedAssertion
	opt.AllowContextDeclaration = s.c.AllowContextDeclaration
	opt.AllowUUIDXML = s.c.AllowUUIDXML
	opt.AllowProxyRestriction = s.c.AllowProxyRestriction
	opt.BaseIDs = s.c.BaseIDs
	opt.ExpectedChannelBindings = protocol.CloneChannelBindings(pending.ChannelBindings)
	opt.Proof = o.proof
	opt.RequireHolderOfKey = pending.RequireHolderOfKey

	opt.RequireEncryption = s.c.RequireEncryption

	opt.Decryption, e = s.decryptionFor(own)
	if e != nil {
		return nil, e
	}

	responseMetadataPolicy(pending.NameIDFormat, own, &opt)

	results, e := s.verifyLogin(ctx, message, other, opt, false)
	if e != nil {
		if status, ok := errors.AsType[*protocol.StatusError](e); ok {
			if id := status.VerifiedResponseID(message); id != "" {
				if err := s.consumeRefusal(ctx, pending, id, o.At); err != nil {
					return nil, err
				}
			}
		}

		return nil, e
	}

	selected, e := s.selectAssertion(ctx, results)
	if e != nil {
		return nil, e
	}

	if e = s.consumeReplay(ctx, results, pending.IDP, o.At, pending.RequestID, pending.ExpiresAt); e != nil {
		return nil, e
	}

	return selected, nil
}

// A signed refusal is terminal for this browser-bound request. Consume the
// same request and response scopes as a grant in a single transaction.
func (s *ServiceProvider) consumeRefusal(ctx context.Context, pending state.Pending, id string, at time.Time) error {
	expires, err := s.replayExpiry(at, pending.ExpiresAt, time.Time{})
	if err != nil {
		return err
	}

	return s.c.Replay.Consume(ctx, []replay.Entry{
		{Scope: scope("request", s.c.EntityID, pending.IDP), ID: pending.RequestID, ExpiresAt: expires},
		{Scope: scope("response", s.c.EntityID, pending.IDP), ID: id, ExpiresAt: expires},
	}, at)
}

func (s *ServiceProvider) roles(ctx context.Context, idp string, at time.Time) (*metadata.Role, *metadata.Role, error) {
	if s.c.Metadata == nil {
		return nil, nil, ErrPolicy
	}

	a, e := s.c.Metadata.Lookup(ctx, s.c.EntityID, at)
	if e != nil {
		return nil, nil, e
	}

	if a.ID() != s.c.EntityID {
		return nil, nil, ErrPolicy
	}

	own, e := a.Role(metadata.ServiceProvider, at)
	if e != nil {
		return nil, nil, e
	}

	b, e := s.c.Metadata.Lookup(ctx, idp, at)
	if e != nil {
		return nil, nil, e
	}

	if b.ID() != idp {
		return nil, nil, ErrPolicy
	}

	other, e := b.Role(metadata.IdentityProvider, at)
	if e != nil {
		return nil, nil, e
	}

	return own, other, nil
}

// Outbound retains an immutable signed request and its binding-specific transport
// data.
type Outbound struct {
	destination       string
	binding           string
	requestID         string
	relay             string
	query             string
	limits            binding.POSTLimits
	doc               *document.Document
	expires           time.Time
	issuer, recipient string
}

// IssueArtifact creates a one-time AuthnRequest artifact bound to the selected
// IdP. Deliver it at Destination using binding.ArtifactURL or ArtifactForm.
func (o *Outbound) IssueArtifact(ctx context.Context, issuer artifact.Issuer, at time.Time, lifetime time.Duration) (binding.Artifact, error) {
	if o == nil || o.binding != metadata.HTTPArtifact || issuer.EntityID != o.issuer {
		return binding.Artifact{}, ErrPolicy
	}

	return issuer.Issue(ctx, o.doc, o.recipient, at, lifetime)
}

// PAOS returns the immutable ECP challenge envelope for an HTTP 200 response
// with Content-Type application/vnd.paos+xml. Negotiate ECP before calling Begin.
func (o *Outbound) PAOS() (*document.Document, error) {
	if o == nil || o.binding != metadata.PAOS {
		return nil, ErrPolicy
	}

	return o.doc, nil
}

// Destination returns the validated destination endpoint.
func (o *Outbound) Destination() string {
	if o == nil {
		return ""
	}

	return o.destination
}

// Binding returns the selected SAML binding URI.
func (o *Outbound) Binding() string {
	if o == nil {
		return ""
	}

	return o.binding
}

// RequestID returns the generated request identifier.
func (o *Outbound) RequestID() string {
	if o == nil {
		return ""
	}

	return o.requestID
}

// RelayState returns the generated opaque request correlation value.
func (o *Outbound) RelayState() string {
	if o == nil {
		return ""
	}

	return o.relay
}

// RawQuery returns the signed raw Redirect query.
func (o *Outbound) RawQuery() string {
	if o == nil {
		return ""
	}

	return o.query
}

// WritePOST writes the signed POST request directly to dst, which remains open.
// The immutable XML snapshot is retained; a complete form is not. Errors may
// leave partial output which the caller must discard. Redirect requests are rejected.
func (o *Outbound) WritePOST(ctx context.Context, dst io.Writer) (int64, error) {
	if o == nil || o.binding != metadata.HTTPPost {
		return 0, ErrPolicy
	}

	return binding.WritePOST(ctx, dst, o.doc, binding.Request, &o.relay, o.limits)
}

// WritePOSTForm writes a complete HTML POST form to the metadata-selected
// endpoint. It leaves dst open and may leave partial output on failure.
func (o *Outbound) WritePOSTForm(ctx context.Context, dst io.Writer) (int64, error) {
	if o == nil || o.binding != metadata.HTTPPost {
		return 0, ErrPolicy
	}

	return binding.WritePOSTForm(ctx, dst, o.destination, o.doc, binding.Request, &o.relay, o.limits)
}

// ExpiresAt returns the exclusive expiration boundary.
func (o *Outbound) ExpiresAt() time.Time {
	if o == nil {
		return time.Time{}
	}

	return o.expires
}

// RedirectURL returns the destination URL with the signed query appended for a Redirect
// request. RelayState is an opaque signed query value, not a return destination.
func (o *Outbound) RedirectURL() (string, error) {
	if o == nil || o.binding != metadata.HTTPRedirect {
		return "", ErrPolicy
	}

	u, e := url.Parse(o.destination)
	if e != nil {
		return "", ErrPolicy
	}

	if u.RawQuery != "" {
		u.RawQuery += "&"
	}

	u.RawQuery += o.query

	return u.String(), nil
}

func contains(a []string, s string) bool {
	return slices.Contains(a, s)
}

func scope(kind, sp, idp string) string {
	const (
		scopeSPPrefix  = "saml:sp:"
		scopeSeparator = "\u0000"
	)

	sum := sha256.Sum256([]byte(sp + scopeSeparator + idp))

	return scopeSPPrefix + kind + ":" + hex.EncodeToString(sum[:])
}

func (s *ServiceProvider) decryptionFor(own *metadata.Role) (*protocol.DecryptionOptions, error) {
	if s.decryption != nil {
		return s.decryption.ForRole(own)
	}

	return rotation.Filter(s.c.Decryption, own), nil
}

func normalizeBeginBindings(o *BeginOptions) error {
	if (len(o.ChannelBindings) != 0 || o.HolderOfKey) && o.Binding != metadata.PAOS {
		return ErrPolicy
	}

	if o.Binding == "" {
		o.Binding = metadata.HTTPRedirect
	}

	if o.Binding != metadata.HTTPRedirect && o.Binding != metadata.HTTPPost && o.Binding != metadata.PAOS && o.Binding != metadata.HTTPArtifact {
		return ErrPolicy
	}

	if o.ResponseBinding == "" {
		o.ResponseBinding = metadata.HTTPPost
	}

	if o.Binding == metadata.PAOS {
		o.ResponseBinding = metadata.PAOS
	}

	if !contains([]string{metadata.HTTPPost, metadata.HTTPArtifact, metadata.PAOS}, o.ResponseBinding) {
		return ErrPolicy
	}

	if o.ResponseBinding == metadata.PAOS && o.Binding != metadata.PAOS {
		return ErrPolicy
	}

	return nil
}

func responseMetadataPolicy(nameIDFormat string, own *metadata.Role, options *protocol.ResponseOptions) {
	if own.WantAssertionsSigned() {
		options.AllowUnsignedAssertion = false
	}

	if nameIDFormat == protocol.NameIDEncrypted {
		options.RequireEncryption |= protocol.EncryptNameID
		options.AllowedNameIDFormats = own.NameIDFormats()
	} else if nameIDFormat != "" && nameIDFormat != protocol.NameIDUnspecified {
		options.AllowedNameIDFormats = []string{nameIDFormat}
		options.BaseIDs = nil
	} else {
		options.AllowedNameIDFormats = own.NameIDFormats()
	}
}
