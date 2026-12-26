package protocol

import (
	"context"
	"crypto"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/saml/internal/profile"
	"github.com/skarm/xmlsec/saml/internal/xmlutil"
)

// SignUnsolicitedResponse issues a signed Web Browser SSO response without an
// AuthnRequest. The Response and its bearer confirmation omit InResponseTo.
// The issuer, audience and assertion consumer endpoint come from application
// policy. SOAPContext may prepare the signature for HTTP-Artifact resolution.
func SignUnsolicitedResponse(ctx context.Context, s Response, key SigningKey) (*document.Document, error) {
	if s.InResponseTo != "" || len(s.Assertion.HolderOfKeyCertificate) != 0 || len(s.Assertion.ChannelBindings) != 0 {
		return nil, ErrProfile
	}

	s.unsolicited = true

	return SignResponse(ctx, s, key)
}

// VerifyUnsolicitedResponse checks an unsolicited Web Browser SSO response
// under explicit issuer, audience, destination and time policy. The bearer
// assertion must be protected by a selected XML signature. Applications must consume replay
// identifiers, for example through the saml/sp entry points.
func VerifyUnsolicitedResponse(ctx context.Context, d *document.Document, keys []crypto.PublicKey, options ResponseOptions) (*VerifiedAssertion, error) {
	set, err := verifyUnsolicited(ctx, d, keys, options, false)
	if err != nil {
		return nil, err
	}

	return set[0], nil
}

// VerifyUnsolicitedResponseSet applies VerifyUnsolicitedResponse's correlation
// rules and VerifyResponseSet's set policy. Consume all authenticated IDs
// atomically before using any result.
func VerifyUnsolicitedResponseSet(ctx context.Context, d *document.Document, keys []crypto.PublicKey, options ResponseOptions) ([]*VerifiedAssertion, error) {
	return verifyUnsolicited(ctx, d, keys, options, true)
}

func verifyUnsolicited(ctx context.Context, d *document.Document, keys []crypto.PublicKey, options ResponseOptions, multiple bool) ([]*VerifiedAssertion, error) {
	if options.ExpectedRequestID != "" || !options.RequestIssueInstant.IsZero() || options.ForceAuthn ||
		options.RequireHolderOfKey || options.Proof != nil || len(options.ExpectedChannelBindings) != 0 {
		return nil, ErrProfile
	}

	options.unsolicited = true

	return verifyResponseSet(ctx, d, keys, options, multiple)
}

func validResponseCorrelation(requestID string, unsolicited bool) bool {
	if unsolicited {
		return requestID == ""
	}

	return profile.ID(requestID)
}

func responseCorrelationAttrs(e document.Element, unsolicited bool, required, optional []string) error {
	if unsolicited {
		optional = append(optional, nameInResponseTo)
	} else {
		required = append(required, nameInResponseTo)
	}

	return xmlutil.Attrs(e, required, optional)
}

func (o ResponseOptions) matchesCorrelation(e document.Element) bool {
	value, present := e.Attribute(document.Name{Local: nameInResponseTo})

	return present != o.unsolicited && value == o.ExpectedRequestID
}

func bearerHasCorrelation(confirmation document.Element) bool {
	for _, child := range confirmation.Children() {
		if child.Name() == xmlutil.Name(AssertionNamespace, xmlNameSubjectConfirmationData) {
			if _, present := child.Attribute(document.Name{Local: nameInResponseTo}); present {
				return true
			}
		}
	}

	return false
}
