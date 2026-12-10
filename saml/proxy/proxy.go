// Package proxy composes the IdP and SP roles for explicitly authorized SAML
// Web Browser SSO proxying. The application owns the browser flow, persistent
// pending state, metadata, transport and downstream identity mapping.
package proxy

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/saml/idp"
	"github.com/skarm/xmlsec/saml/internal/proxyissue"
	"github.com/skarm/xmlsec/saml/metadata"
	"github.com/skarm/xmlsec/saml/protocol"
	"github.com/skarm/xmlsec/saml/sp"
)

// ErrPolicy reports a proxy flow outside the selected Web Browser SSO profile.
var ErrPolicy = errors.New("SAML proxy policy rejected")

// Flow binds an authenticated downstream request to one outbound upstream
// request. Retain the flow in application-owned browser state until completion.
// HTTP handlers and redirect decisions remain application responsibilities.
type Flow struct {
	identity *idp.IdentityProvider
	service  *sp.ServiceProvider
	plan     *idp.ProxyRequest
	outbound *sp.Outbound
	issuer   string
	binding  string
}

// Begin forwards the original request's constraints to an explicitly chosen
// upstream IdP. The SP role uses the proxy IdP's own entity identifier and
// must accept ProxyRestriction conditions. Scoping and conditions originate
// in the authenticated downstream request. Application policy can make the
// outgoing ForceAuthn, IsPassive and RequestedContexts more restrictive.
func Begin(ctx context.Context, identity *idp.IdentityProvider, service *sp.ServiceProvider, request *idp.Request, options sp.BeginOptions) (*Flow, error) {
	if identity.EntityID() == "" || identity.EntityID() != service.EntityID() || options.Scoping != nil || options.HolderOfKey || len(options.ChannelBindings) != 0 || !webBindings(options) {
		return nil, ErrPolicy
	}

	plan, err := identity.PlanProxy(ctx, request, options.IDP, options.At)
	if err != nil {
		return nil, err
	}

	options.Scoping = plan.Scoping()
	options.ForceAuthn = options.ForceAuthn || plan.ForceAuthn()

	options.IsPassive = options.IsPassive || plan.IsPassive()
	if contexts := plan.RequestedContexts(); len(contexts) != 0 {
		if len(options.RequestedContexts) == 0 {
			options.RequestedContexts = contexts
		} else if !contextsWithin(options.RequestedContexts, contexts) {
			return nil, ErrPolicy
		}
	}

	out, err := service.Begin(ctx, options)
	if err != nil {
		return nil, err
	}

	responseBinding := options.ResponseBinding
	if responseBinding == "" {
		responseBinding = metadata.HTTPPost
	}

	return &Flow{identity: identity, service: service, plan: plan, outbound: out, issuer: options.IDP, binding: responseBinding}, nil
}

func webBindings(o sp.BeginOptions) bool {
	switch o.Binding {
	case "", metadata.HTTPRedirect, metadata.HTTPPost, metadata.HTTPArtifact:
	default:
		return false
	}

	return o.ResponseBinding == "" || o.ResponseBinding == metadata.HTTPPost || o.ResponseBinding == metadata.HTTPArtifact
}

func contextsWithin(selected, originals []string) bool {
	for _, current := range selected {
		if !slices.Contains(originals, current) {
			return false
		}
	}

	return true
}

// Outbound returns the signed or binding-authenticated request for upstream delivery.
func (f *Flow) Outbound() *sp.Outbound {
	if f == nil {
		return nil
	}

	return f.outbound
}

// AcceptPOST authenticates and consumes the matching upstream response.
func (f *Flow) AcceptPOST(ctx context.Context, form []byte, options sp.ConsumeOptions) (*Verified, error) {
	if !f.matches(options, metadata.HTTPPost) {
		return nil, ErrPolicy
	}

	options.ExpectedRequestID = f.outbound.RequestID()
	result, err := f.service.ConsumePOST(ctx, form, options)

	return f.accept(result, err)
}

// AcceptArtifact consumes an upstream response from an authenticated, single-use
// Artifact resolution exchange with the selected IdP.
func (f *Flow) AcceptArtifact(ctx context.Context, message *document.Document, relay string, options sp.ConsumeOptions) (*Verified, error) {
	if !f.matches(options, metadata.HTTPArtifact) {
		return nil, ErrPolicy
	}

	options.ExpectedRequestID = f.outbound.RequestID()
	result, err := f.service.ConsumeArtifact(ctx, message, relay, options)

	return f.accept(result, err)
}

func (f *Flow) matches(options sp.ConsumeOptions, transport string) bool {
	return f != nil && f.binding == transport && !options.At.IsZero() && options.At.Before(f.plan.ExpiresAt()) &&
		(options.ExpectedRequestID == "" || options.ExpectedRequestID == f.outbound.RequestID())
}

func (f *Flow) accept(result *protocol.VerifiedAssertion, err error) (*Verified, error) {
	if err != nil {
		return nil, err
	}

	if result.Issuer() != f.issuer || result.InResponseTo() != f.outbound.RequestID() || result.SubjectConfirmationMethod() != protocol.Bearer {
		return nil, ErrPolicy
	}

	return &Verified{flow: f, assertion: result}, nil
}

// Verified retains the upstream assertion after browser correlation and replay
// consumption. An application can retry downstream issuance with this result if
// mapping or signing fails before the original request is consumed.
type Verified struct {
	flow      *Flow
	assertion *protocol.VerifiedAssertion
}

// Assertion exposes the authenticated upstream identity for application mapping.
func (v *Verified) Assertion() *protocol.VerifiedAssertion {
	if v == nil {
		return nil
	}

	return v.assertion
}

// Issue signs for the original SP using the application's mapped identifier,
// attributes and session. The upstream authentication time and context are
// used, existing proxy restrictions are attenuated, and the original request
// is consumed atomically before a result is returned.
func (v *Verified) Issue(ctx context.Context, mapped idp.Authentication, at time.Time) (*idp.Issued, error) {
	if v == nil || v.flow == nil {
		return nil, ErrPolicy
	}

	f := v.flow

	return proxyissue.Issue(ctx, f.identity, f.plan, f.outbound.RequestID(), v.assertion, mapped, at)
}
