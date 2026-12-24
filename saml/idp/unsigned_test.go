package idp //nolint:testpackage // Checks that refusal leaves the issuance replay store untouched.

import (
	"crypto"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/saml/binding"
	"github.com/skarm/xmlsec/saml/metadata"
	"github.com/skarm/xmlsec/saml/protocol"
)

func TestUnsignedRequestRefusal(t *testing.T) {
	t.Parallel()
	at := testcert.Now()
	cfg, signer := issuanceConfig(t, metadata.HTTPPost, at.Add(time.Hour), at.Add(time.Hour))
	store := &issuanceReplayStore{}
	cfg.Replay = store
	cfg.Metadata.(*metadataResolverSpy).entities[spEntityID] = issuanceEntity(t, metadata.EntityDescriptor{EntityID: spEntityID, ValidUntil: at.Add(time.Hour), SP: &metadata.RoleDescriptor{AuthnRequestsSigned: true, Keys: []metadata.KeyDescriptor{{Use: "signing", CertificateDER: signer.CertificateDER}}, Endpoints: map[string][]metadata.Endpoint{metadata.AssertionConsumerService: {{Binding: metadata.HTTPPost, Location: assertionConsumerURL, Indexed: true}}}}})
	provider, err := NewIdentityProvider(cfg)
	if err != nil {
		t.Fatal(err)
	}
	spec := protocol.AuthnRequest{ID: "_unsigned", Issuer: spEntityID, Destination: singleSignOnURL, ACS: assertionConsumerURL, IssueInstant: at}
	relay := "state +"
	doc, err := protocol.BuildAuthnRequest(t.Context(), spec)
	if err != nil {
		t.Fatal(err)
	}
	form, err := binding.EncodePOST(t.Context(), doc, binding.Request, &relay, binding.POSTLimits{})
	if err != nil {
		t.Fatal(err)
	}
	query, err := binding.SignRedirect(t.Context(), doc, binding.Request, &relay, signer.Key, cfg.RedirectLimits)
	if err != nil {
		t.Fatal(err)
	}
	bare, _, _ := strings.Cut(query, "&SigAlg=")
	if req, err := provider.AcceptPOST(t.Context(), form, spEntityID, singleSignOnURL, at); err == nil || req != nil {
		t.Fatal("unsigned POST accepted")
	}
	if req, err := provider.AcceptRedirect(t.Context(), bare, spEntityID, singleSignOnURL, at); err == nil || req != nil {
		t.Fatal("unsigned redirect accepted")
	}
	for transport, raw := range map[string][]byte{metadata.HTTPPost: form, metadata.HTTPRedirect: []byte(bare)} {
		result, err := provider.RejectUnsigned(t.Context(), raw, transport, spEntityID, singleSignOnURL, at)
		if err != nil {
			t.Fatal(err)
		}
		if result.Destination() != assertionConsumerURL || result.relayState() == nil || *result.relayState() != relay || store.calls != 0 {
			t.Fatal("refusal changed state or routing")
		}
		var refusal *protocol.StatusError
		got, err := protocol.VerifyResponse(t.Context(), result.Document(), []crypto.PublicKey{cfg.Signing.Key.Public()}, issuanceResponseOptions(spec.ID, at))
		if got != nil || !errors.As(err, &refusal) || refusal.Code != protocol.Requester {
			t.Fatal(err)
		}
	}
	other := spec
	other.ACS = "https://other.test/acs"
	forged, err := protocol.BuildAuthnRequest(t.Context(), other)
	if err != nil {
		t.Fatal(err)
	}
	bad, err := binding.EncodePOST(t.Context(), forged, binding.Request, nil, binding.POSTLimits{})
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{query, bare + "&Signature=x", bare + "&SigAlg=bad", bare + "&RelayState=x", "SAMLRequest=?"} {
		if issued, err := provider.RejectUnsigned(t.Context(), []byte(raw), metadata.HTTPRedirect, spEntityID, singleSignOnURL, at); err == nil || issued != nil {
			t.Fatal("invalid redirect")
		}
	}
	if issued, err := provider.RejectUnsigned(t.Context(), bad, metadata.HTTPPost, spEntityID, singleSignOnURL, at); err == nil || issued != nil {
		t.Fatal("reflected to unregistered ACS")
	}
	signed, err := protocol.SignAuthnRequest(t.Context(), spec, signer)
	if err != nil {
		t.Fatal(err)
	}
	form, err = binding.EncodePOST(t.Context(), signed, binding.Request, nil, binding.POSTLimits{})
	if err != nil {
		t.Fatal(err)
	}
	if issued, err := provider.RejectUnsigned(t.Context(), form, metadata.HTTPPost, spEntityID, singleSignOnURL, at); err == nil || issued != nil {
		t.Fatal("signed POST treated as unsigned")
	}
	if req, err := provider.AcceptPOST(t.Context(), form, spEntityID, singleSignOnURL, at); err != nil || req == nil {
		t.Fatal(err)
	}
}
