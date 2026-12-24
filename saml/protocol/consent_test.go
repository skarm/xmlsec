package protocol_test

import (
	"crypto"
	"errors"
	"testing"

	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/saml/metadata"
	"github.com/skarm/xmlsec/saml/protocol"
)

func TestWebConsent(t *testing.T) {
	t.Parallel()
	c := testcert.New(t)
	key := protocol.SigningKey{Key: c.LeafKey, CertificateDER: c.Leaf.Raw}
	keys := []crypto.PublicKey{c.LeafKey.Public()}
	at := testcert.Now()
	req := protocol.AuthnRequest{ID: nameRequest, Issuer: sp, Destination: sso, ACS: acs, IssueInstant: at}
	ro := protocol.RequestOptions{Issuer: sp, Destination: sso, ACS: []metadata.Endpoint{{Binding: metadata.HTTPPost, Location: acs}}, At: at}
	spec := responseSpec()
	for _, tc := range []struct {
		value    protocol.Consent
		obtained bool
	}{
		{"", false}, {protocol.ConsentUnspecified, false}, {protocol.ConsentPrior, true}, {protocol.ConsentImplicit, true}, {protocol.ConsentExplicit, true}, {protocol.ConsentObtained, true}, {protocol.ConsentUnavailable, false}, {protocol.ConsentInapplicable, false}, {"urn:test:other", false},
	} {
		req.Consent = tc.value
		spec.Consent = tc.value
		want := tc.value
		if want == "" {
			want = protocol.ConsentUnspecified
		}
		signed, err := protocol.SignAuthnRequest(t.Context(), req, key)
		if err != nil {
			t.Fatal(err)
		}
		request, err := protocol.VerifyAuthnRequest(t.Context(), signed, keys, ro)
		if err != nil || request.Consent() != want || request.Consent().Obtained() != tc.obtained {
			t.Fatalf("request %q: %v", tc.value, err)
		}
		doc, err := protocol.SignResponse(t.Context(), spec, key)
		if err != nil {
			t.Fatal(err)
		}
		assertion, err := protocol.VerifyResponse(t.Context(), doc, keys, options())
		if err != nil || assertion.Consent() != want || assertion.Consent().Obtained() != tc.obtained {
			t.Fatalf("response %q: %v", tc.value, err)
		}
		o := options()
		o.AllowUnsignedResponse = true
		untrusted, err := protocol.VerifyResponse(t.Context(), removeSignatures(t, doc, false), keys, o)
		if want == protocol.ConsentUnspecified {
			if err != nil || untrusted.Consent() != "" {
				t.Fatalf("unsigned default: %v", err)
			}
		} else if !errors.Is(err, protocol.ErrProfile) || untrusted != nil {
			t.Fatalf("unsigned %q: %v", tc.value, err)
		}
	}
	for _, invalid := range []protocol.Consent{"relative", "urn:test:with space"} {
		req.Consent = invalid
		spec.Consent = invalid
		if d, err := protocol.SignAuthnRequest(t.Context(), req, key); d != nil || !errors.Is(err, protocol.ErrProfile) {
			t.Fatal(err)
		}
		if d, err := protocol.SignResponse(t.Context(), spec, key); d != nil || !errors.Is(err, protocol.ErrProfile) {
			t.Fatal(err)
		}
	}
}
