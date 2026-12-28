package idp

import (
	"context"
	"io"
	"time"
	"unicode/utf8"

	"github.com/skarm/xmlsec/internal/signature"
	"github.com/skarm/xmlsec/saml/internal/profile"
	"github.com/skarm/xmlsec/saml/metadata"
	"github.com/skarm/xmlsec/saml/protocol"
)

// UnsolicitedOptions selects the relying party, binding and issuance time for
// an IdP-initiated login. The destination is derived from trusted SP metadata.
type UnsolicitedOptions struct {
	SP string
	At time.Time
	// Binding selects HTTP-POST or HTTP-Artifact. Empty uses the selected
	// metadata endpoint's binding.
	Binding string
	// ACSIndex selects a declared endpoint for the binding. Nil selects its
	// metadata default.
	ACSIndex *uint16
	// RelayState carries optional opaque state agreed with the SP.
	RelayState *string
}

// IssueUnsolicited produces a signed bearer response for an application-
// authenticated subject. The target must be enabled in UnsolicitedSPs. Both
// this response and its assertion have fresh IDs and omit request correlation.
func (i *IdentityProvider) IssueUnsolicited(ctx context.Context, options UnsolicitedOptions, authentication Authentication) (*Issued, error) {
	if i == nil || ctx == nil || options.At.IsZero() || !contains(i.c.UnsolicitedSPs, options.SP) || len(authentication.HolderOfKeyCertificate) != 0 {
		return nil, ErrPolicy
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	if options.Binding != "" && options.Binding != metadata.HTTPPost && options.Binding != metadata.HTTPArtifact {
		return nil, ErrPolicy
	}

	var relay string
	if options.RelayState != nil {
		relay = *options.RelayState
		if len(relay) > profile.HTTPRelayStateMaxBytes || !utf8.ValidString(relay) {
			return nil, ErrPolicy
		}
	}

	own, other, err := i.roles(ctx, options.SP, options.At)
	if err != nil {
		return nil, err
	}

	signing := i.signingKey()
	if !keyAllowed(signature.SignerPublic(signing.Key), own) || len(own.Endpoints(metadata.SingleLogoutService)) > 0 && authentication.SessionIndex == "" {
		return nil, ErrPolicy
	}

	acs, err := other.BrowserACS(options.Binding, options.ACSIndex)
	if err != nil {
		return nil, err
	}

	if !i.issueIdentifierAllowed(&authentication, "", own, other) {
		return nil, ErrPolicy
	}

	expires := i.assertionExpiry(own, other, options.At)

	spec, err := i.responseSpec(authentication, options.SP, acs.Location, options.At, expires)
	if err != nil {
		return nil, err
	}

	spec.SOAPContext = acs.Binding == metadata.HTTPArtifact

	spec.Encryption, err = i.encryptionFor(other, false)
	if err != nil {
		return nil, err
	}

	doc, err := protocol.SignUnsolicitedResponse(ctx, spec, signing)
	if err != nil {
		return nil, err
	}

	issued := &Issued{
		doc: doc, destination: acs.Location, relay: relay, relayPresent: options.RelayState != nil,
		limits: i.c.POSTLimits, responseBinding: acs.Binding, issuer: i.c.EntityID, recipient: options.SP,
	}
	if acs.Binding == metadata.HTTPPost {
		if _, err := issued.WritePOSTForm(ctx, io.Discard); err != nil {
			return nil, err
		}
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	return issued, nil
}

func (i *IdentityProvider) responseSpec(authentication Authentication, audience, destination string, at, expires time.Time) (protocol.Response, error) {
	assertionID, err := profile.NewID()
	if err != nil {
		return protocol.Response{}, err
	}

	responseID, err := profile.NewID()
	if err != nil {
		return protocol.Response{}, err
	}

	return protocol.Response{
		Schemas: i.c.Schemas,
		Consent: authentication.Consent, Limits: i.c.Limits, ID: responseID, Issuer: i.c.EntityID, Audience: audience, BaseIDs: i.c.BaseIDs,
		Destination: destination, IssueInstant: at,
		Assertion: protocol.AssertionData{
			Locality: authentication.Locality, Declaration: authentication.Declaration, OneTimeUse: authentication.OneTimeUse, Advice: authentication.Advice, ID: assertionID, NameID: authentication.NameID, NameIDFormat: authentication.NameIDFormat, BaseID: authentication.BaseID,
			NameQualifier: authentication.NameQualifier, SPNameQualifier: authentication.SPNameQualifier, SPProvidedID: authentication.SPProvidedID,
			NotBefore: at, NotOnOrAfter: expires, AuthnInstant: authentication.AuthnInstant, AuthnContext: authentication.AuthnContext,
			SessionIndex: authentication.SessionIndex, SessionNotOnOrAfter: authentication.SessionNotOnOrAfter, Attributes: authentication.Attributes,
			ProxyRestriction: authentication.ProxyRestriction,
		},
	}, nil
}
