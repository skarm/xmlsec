package protocol_test

import (
	"context"
	"crypto"
	"errors"
	"testing"

	"github.com/skarm/xmlsec/document"

	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/saml/metadata"
	"github.com/skarm/xmlsec/saml/protocol"
)

func TestWebAdvice(t *testing.T) {
	t.Parallel()
	c := testcert.New(t)
	key := protocol.SigningKey{Key: c.LeafKey, CertificateDER: c.Leaf.Raw}
	keys := []crypto.PublicKey{key.Key.Public()}
	wrap := func(s string) string {
		return `<a:Advice xmlns:a="urn:oasis:names:tc:SAML:2.0:assertion">` + s + `</a:Advice>`
	}
	spec := responseSpec()
	spec.Assertion.OneTimeUse = true
	spec.Assertion.Advice = queryXML(t, wrap(`<a:AssertionIDRef>_old</a:AssertionIDRef><a:AssertionURIRef>urn:test:note</a:AssertionURIRef><x xmlns="urn:ext"/>`))
	spec.Assertion.ChannelBindings = []protocol.ChannelBinding{{Type: "urn:channel", Data: []byte{1, 2}}}
	doc, err := protocol.SignResponse(t.Context(), spec, key)
	if err != nil {
		t.Fatal(err)
	}
	o := options()
	o.ExpectedChannelBindings = spec.Assertion.ChannelBindings
	got, err := protocol.VerifyResponse(t.Context(), doc, keys, o)
	if err != nil || !got.OneTimeUse() || len(got.Advice().Children()) != 4 || got.Advice().Children()[0].Text() != "_old" {
		t.Fatal(err)
	}
	o.ExpectedChannelBindings = []protocol.ChannelBinding{{Type: "urn:other", Data: []byte{1, 2}}}
	if bad, err := protocol.VerifyResponse(t.Context(), doc, keys, o); bad != nil || err == nil {
		t.Fatal("unconfirmed channel")
	}
	for _, bad := range []string{`<a:AssertionIDRef>1bad</a:AssertionIDRef>`, `<a:AssertionURIRef>%zz</a:AssertionURIRef>`, `<a:Unknown/>`, `<x/>`, `<x xmlns="` + protocol.ChannelBindingNamespace + `"/>`} {
		spec.Assertion.Advice = queryXML(t, wrap(bad))
		if d, err := protocol.SignResponse(t.Context(), spec, key); err == nil || d != nil {
			t.Fatal(bad)
		}
	}
}

func TestWebScoping(t *testing.T) {
	t.Parallel()
	c := testcert.New(t)
	key := protocol.SigningKey{Key: c.LeafKey, CertificateDER: c.Leaf.Raw}
	keys := []crypto.PublicKey{key.Key.Public()}
	limit := uint16(2)
	entry := protocol.IDPEntry{ProviderID: idp, Name: "Provider", Location: "../metadata"}
	scoping := &protocol.Scoping{ProxyCount: &limit, IDPList: []protocol.IDPEntry{entry}, GetComplete: "urn:test:more", RequesterIDs: []string{sp}}
	spec := protocol.AuthnRequest{ID: nameRequest, Issuer: sp, Destination: sso, ACS: acs, IssueInstant: testcert.Now(), Scoping: scoping}
	d, err := protocol.SignAuthnRequest(t.Context(), spec, key)
	if err != nil {
		t.Fatal(err)
	}
	o := protocol.RequestOptions{Issuer: sp, Destination: sso, At: testcert.Now(), ACS: []metadata.Endpoint{{Location: acs, Binding: metadata.HTTPPost}}}
	if r, err := protocol.VerifyAuthnRequest(t.Context(), d, keys, o); err == nil || r != nil {
		t.Fatal("unexpected proxy acceptance")
	}
	o.AllowScoping = true
	r, err := protocol.VerifyAuthnRequest(t.Context(), d, keys, o)
	if err != nil {
		t.Fatal(err)
	}
	copyScope := r.Scoping()
	*copyScope.ProxyCount = 0
	copyScope.IDPList[0].Name = ""
	got := r.Scoping()
	if *got.ProxyCount != limit || got.IDPList[0] != entry || got.GetComplete != scoping.GetComplete || got.RequesterIDs[0] != sp {
		t.Fatal(got)
	}
	for _, bad := range []protocol.Scoping{{IDPList: []protocol.IDPEntry{entry, entry}}, {GetComplete: "urn:test:more"}, {IDPList: []protocol.IDPEntry{{ProviderID: idp, Location: "%zz"}}}, {IDPList: []protocol.IDPEntry{{Name: "only"}}}} {
		spec.Scoping = &bad
		if d, err := protocol.BuildAuthnRequest(t.Context(), spec); err == nil || d != nil {
			t.Fatal(bad)
		}
	}
}

func TestWebSignedAdvice(t *testing.T) {
	t.Parallel()
	issuer := testcert.New(t)
	signer := protocol.SigningKey{Key: issuer.LeafKey}
	keys := []crypto.PublicKey{issuer.LeafKey.Public()}
	inner := authorityAssertion(t, queryRequest(t, protocol.AttributeQuery), "_embedded", signer)
	raw, err := inner.XML(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	spec := responseSpec()
	spec.Assertion.Advice = queryXML(t, `<saml:Advice xmlns:saml="`+protocol.AssertionNamespace+`">`+string(raw)+`</saml:Advice>`)
	signer.PreserveKeys = func(context.Context, document.Element) ([]crypto.PublicKey, error) { return keys, nil }
	doc, err := protocol.SignResponse(t.Context(), spec, signer)
	if err != nil {
		t.Fatal(err)
	}
	o := options()
	if _, err := protocol.VerifyResponse(t.Context(), doc, keys, o); !errors.Is(err, protocol.ErrProfile) {
		t.Fatal("default must reject extra signatures", err)
	}
	o.AdviceKeys = func(context.Context, document.Element) ([]crypto.PublicKey, error) { return nil, context.Canceled }
	if _, err := protocol.VerifyResponse(t.Context(), doc, keys, o); !errors.Is(err, context.Canceled) {
		t.Fatal("key failure", err)
	}
	o.AdviceKeys = signer.PreserveKeys
	got, err := protocol.VerifyResponse(t.Context(), doc, keys, o)
	if err != nil || got.AssertionID() != spec.Assertion.ID || len(got.Attributes()) != len(spec.Assertion.Attributes) {
		t.Fatal("nested statement affected login", err)
	}
	spec.Assertion.Advice = queryXML(t, `<saml:Advice xmlns:saml="`+protocol.AssertionNamespace+`"><x:Container xmlns:x="urn:ext">`+string(raw)+`</x:Container></saml:Advice>`)
	if _, err := protocol.SignResponse(t.Context(), spec, signer); err == nil {
		t.Fatal("unaccounted signature in an extension")
	}
}
