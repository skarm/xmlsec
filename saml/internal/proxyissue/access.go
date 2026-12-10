// Package proxyissue connects the two roles after the browser proxy flow has
// consumed its exact upstream exchange.
package proxyissue

import (
	"context"
	"time"

	"github.com/skarm/xmlsec/saml/protocol"
)

// Access holds an identity provider's private issuance method.
type Access[Plan, Identity, Result any] struct {
	issue func(context.Context, Plan, string, *protocol.VerifiedAssertion, Identity, time.Time) (Result, error)
}

// NewAccess binds the identity provider and its local policy.
func NewAccess[Plan, Identity, Result any](issue func(context.Context, Plan, string, *protocol.VerifiedAssertion, Identity, time.Time) (Result, error)) Access[Plan, Identity, Result] {
	return Access[Plan, Identity, Result]{issue: issue}
}

func (a Access[Plan, Identity, Result]) proxyIssuance() Access[Plan, Identity, Result] { return a }

type responder[Plan, Identity, Result any] interface {
	proxyIssuance() Access[Plan, Identity, Result]
}

// Issue completes a verified browser proxy exchange.
func Issue[Plan, Identity, Result any](ctx context.Context, idp responder[Plan, Identity, Result], plan Plan, upstreamRequestID string, upstream *protocol.VerifiedAssertion, identity Identity, at time.Time) (Result, error) {
	return idp.proxyIssuance().issue(ctx, plan, upstreamRequestID, upstream, identity, at)
}
