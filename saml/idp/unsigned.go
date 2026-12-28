package idp

import (
	"context"
	"time"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/signature"
	"github.com/skarm/xmlsec/saml/binding"
	"github.com/skarm/xmlsec/saml/metadata"
	"github.com/skarm/xmlsec/saml/protocol"
)

// RejectUnsigned returns the E7 signed refusal when the configured SP
// advertises AuthnRequestsSigned and omits the required signature. Supply
// the raw POST form or original Redirect query bytes and the actual binding.
// This path is separate from authentication. It neither creates a Request
// nor consumes the unauthenticated ID in the issuance replay store.
func (i *IdentityProvider) RejectUnsigned(ctx context.Context, raw []byte, transport, sp, destination string, at time.Time) (*Issued, error) {
	o, role, err := i.requestPolicy(ctx, sp, destination, transport, at)
	if err != nil {
		return nil, err
	}

	if !role.AuthnRequestsSigned() {
		return nil, ErrPolicy
	}

	doc, relay, err := i.unsignedMessage(ctx, raw, transport)
	if err != nil {
		return nil, err
	}

	id, ep, err := protocol.UnsignedRequestErrorTarget(ctx, doc, o)
	if err != nil {
		return nil, err
	}

	own, err := i.c.Metadata.Lookup(ctx, i.c.EntityID, at)
	if err != nil {
		return nil, err
	}

	signing := i.signingKey()

	signer, err := own.Role(metadata.IdentityProvider, at)
	if err != nil || !keyAllowed(signature.SignerPublic(signing.Key), signer) {
		return nil, ErrPolicy
	}

	response, err := protocol.SignStatusResponse(ctx, protocol.StatusResponse{Issuer: i.c.EntityID, Destination: ep.Location, IssueInstant: at, Kind: lexicon.SAMLElementResponse, InResponseTo: id, Status: protocol.Status{Code: protocol.Requester, Subcodes: []string{"urn:oasis:names:tc:SAML:2.0:status:RequestDenied"}}, SOAPContext: ep.Binding == metadata.HTTPArtifact}, signing)
	if err != nil {
		return nil, err
	}

	result := &Issued{doc: response, limits: i.c.POSTLimits, destination: ep.Location, responseBinding: ep.Binding, issuer: i.c.EntityID, recipient: sp}
	if relay != nil {
		result.relay, result.relayPresent = *relay, true
	}

	return result, nil
}

func (i *IdentityProvider) unsignedMessage(ctx context.Context, raw []byte, transport string) (*document.Document, *string, error) {
	switch transport {
	case metadata.HTTPRedirect:
		return binding.UnsignedRedirectRequest(ctx, raw, i.c.RedirectLimits)
	case metadata.HTTPPost:
		msg, err := binding.DecodePOST(ctx, raw, binding.Request, i.c.POSTLimits)
		if err != nil {
			return nil, nil, err
		}

		var state *string
		if relay, present := msg.RelayState(); present {
			state = &relay
		}

		return msg.UnverifiedDocument(), state, nil
	default:
		return nil, nil, ErrPolicy
	}
}
