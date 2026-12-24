package idp

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/skarm/xmlsec/saml/internal/profile"
	"github.com/skarm/xmlsec/saml/internal/proxyissue"
	"github.com/skarm/xmlsec/saml/metadata"
	"github.com/skarm/xmlsec/saml/protocol"
)

// ErrProxyCountExceeded means the authenticated request permits no more proxy
// hops. A responder that cannot authenticate directly sends ProxyCountExceeded.
var ErrProxyCountExceeded = errors.New("SAML proxy hop count exhausted")

// ProxyCountExceeded is the SAML Core second-level response status URI.
const ProxyCountExceeded = "urn:oasis:names:tc:SAML:2.0:status:ProxyCountExceeded"

// EntityID returns the identity provider's configured SAML entity identifier.
func (i *IdentityProvider) EntityID() string {
	if i == nil {
		return ""
	}

	return i.c.EntityID
}

// ProxyRequest retains one authenticated downstream request and the authorized
// upstream IdP. Its owner is the only IdP instance that can finish issuance.
type ProxyRequest struct {
	owner    *IdentityProvider
	request  *Request
	upstream string
	scoping  *protocol.Scoping
}

// PlanProxy prepares a new request to an explicitly authorized upstream IdP.
// The result keeps the original authentication requirements and attenuates
// Scoping. Application HTTP and selection of the upstream IdP stay explicit.
func (i *IdentityProvider) PlanProxy(ctx context.Context, request *Request, upstream string, at time.Time) (*ProxyRequest, error) {
	if !i.acceptsIssueRequest(ctx, request, at) || request.verified.Subject().Valid() || !contains(i.c.ProxyIDPs, upstream) ||
		upstream == i.c.EntityID || upstream == request.SP() || request.proof != nil || len(request.channels) != 0 || request.channelErr != nil {
		return nil, ErrPolicy
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	if binding := request.verified.ResponseBinding(); binding != metadata.HTTPPost && binding != metadata.HTTPArtifact {
		return nil, ErrPolicy
	}

	scoping := request.verified.Scoping()
	if scoping == nil {
		scoping = &protocol.Scoping{}
	}

	if contains(scoping.RequesterIDs, i.c.EntityID) || contains(scoping.RequesterIDs, upstream) || contains(scoping.RequesterIDs, request.SP()) {
		return nil, ErrPolicy
	}

	const maximumProxyRequesterIDs = 16
	if len(scoping.RequesterIDs) >= maximumProxyRequesterIDs {
		return nil, ErrPolicy
	}

	count := uint16(0)

	if scoping.ProxyCount != nil {
		if *scoping.ProxyCount == 0 {
			return nil, ErrProxyCountExceeded
		}

		count = *scoping.ProxyCount - 1
	}

	scoping.ProxyCount = &count
	scoping.RequesterIDs = append(scoping.RequesterIDs, request.SP())

	return &ProxyRequest{owner: i, request: request, upstream: upstream, scoping: scoping}, nil
}

// Scoping returns the proxy restrictions and chain for the upstream request.
func (r *ProxyRequest) Scoping() *protocol.Scoping { return protocol.CloneScoping(r.scoping) }

// ForceAuthn reports whether the upstream request must request fresh authentication.
func (r *ProxyRequest) ForceAuthn() bool { return r.request.ForceAuthn() }

// IsPassive reports whether the upstream request must be passive.
func (r *ProxyRequest) IsPassive() bool { return r.request.IsPassive() }

// RequestedContexts returns the downstream authenticated exact context requirements.
func (r *ProxyRequest) RequestedContexts() []string { return r.request.RequestedContexts() }

// ExpiresAt bounds completion by the original authenticated request.
func (r *ProxyRequest) ExpiresAt() time.Time { return r.request.ExpiresAt() }

type proxiedAuthentication struct {
	authorities []string
	restriction *protocol.ProxyRestriction
	expiry      time.Time
}

type proxyIssuance = proxyissue.Access[*ProxyRequest, Authentication, *Issued]

func proxyAccess(identity *IdentityProvider) proxyIssuance {
	return proxyissue.NewAccess(identity.issueProxied)
}

// issueProxied is reached only by the internal bridge for saml/proxy's
// correlated upstream Web Browser exchange.
func (i *IdentityProvider) issueProxied(ctx context.Context, plan *ProxyRequest, upstreamRequestID string, upstream *protocol.VerifiedAssertion, identity Authentication, at time.Time) (*Issued, error) {
	if i == nil || plan == nil || plan.owner != i || upstream == nil || !profile.ID(upstreamRequestID) ||
		!at.Before(upstream.NotOnOrAfter()) || upstream.Issuer() != plan.upstream || upstream.Audience() != i.c.EntityID ||
		upstream.InResponseTo() != upstreamRequestID || upstream.SubjectConfirmationMethod() != protocol.Bearer ||
		identity.ProxyRestriction != nil || identity.Declaration.Inline.Valid() || identity.Declaration.Reference != "" || identity.Locality != nil || len(identity.HolderOfKeyCertificate) != 0 {
		return nil, ErrPolicy
	}

	restriction, err := forwardedRestriction(upstream.ProxyRestriction(), plan.request.SP())
	if err != nil {
		return nil, err
	}

	authorities := append(upstream.AuthenticatingAuthorities(), plan.upstream)
	if contains(authorities, i.c.EntityID) || contains(authorities, plan.request.SP()) || len(authorities) > 8 {
		return nil, ErrPolicy
	}

	if _, err := profile.CloneEntityAllowlist(authorities); err != nil {
		return nil, ErrPolicy
	}

	identity.AuthnContext = upstream.AuthnContext()
	identity.AuthnInstant = upstream.AuthnInstant()

	identity.FreshAuthentication = true
	if identity.SessionNotOnOrAfter.IsZero() || upstream.NotOnOrAfter().Before(identity.SessionNotOnOrAfter) {
		identity.SessionNotOnOrAfter = upstream.NotOnOrAfter()
	}

	return i.issue(ctx, plan.request, identity, at, &proxiedAuthentication{
		authorities: authorities, restriction: restriction, expiry: upstream.NotOnOrAfter(),
	})
}

func forwardedRestriction(restriction *protocol.ProxyRestriction, audience string) (*protocol.ProxyRestriction, error) {
	if restriction == nil {
		return nil, nil
	}

	if len(restriction.Audiences) != 0 && !slices.Contains(restriction.Audiences, audience) {
		return nil, ErrPolicy
	}

	if restriction.Count != nil {
		if *restriction.Count == 0 {
			return nil, ErrProxyCountExceeded
		}

		*restriction.Count--
	}

	return restriction, nil
}
