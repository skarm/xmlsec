package protocol_test

import (
	"context"
	"crypto"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/saml/protocol"
)

func TestAuthorityConfirmation(t *testing.T) {
	t.Parallel()
	c := testcert.New(t)
	at := testcert.Now()
	const recipient = "https://requester.test/present"
	makeAssertion := func(method, body string) *protocol.VerifiedAuthorityAssertion {
		subject := queryXML(t, `<s:Subject xmlns:s="`+protocol.AssertionNamespace+`" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><s:NameID>user</s:NameID><s:SubjectConfirmation Method="`+method+`">`+body+`</s:SubjectConfirmation></s:Subject>`)
		d, err := protocol.SignAuthorityAssertion(t.Context(), protocol.AuthorityAssertion{ID: "_assertion", Issuer: idp, IssueInstant: at, Subject: subject, Statements: []*document.Document{queryStatement(t, protocol.AuthenticationQuery)}}, protocol.SigningKey{Key: c.LeafKey})
		if err != nil {
			t.Fatal(err)
		}
		a, err := protocol.VerifyAuthorityAssertion(t.Context(), d, []crypto.PublicKey{c.LeafKey.Public()}, protocol.AssertionOptions{Issuer: idp, At: at})
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	const delegate = `<s:NameID>delegate</s:NameID>`
	data := `<s:SubjectConfirmationData Recipient="` + recipient + `" Address="192.0.2.1" InResponseTo="_id" NotBefore="` + at.Format(time.RFC3339) + `" NotOnOrAfter="` + at.Add(time.Minute).Format(time.RFC3339) + `"/>`
	a := makeAssertion(protocol.SenderVouches, delegate+data)
	called := 0
	o := protocol.AuthorityConfirmation{Method: protocol.SenderVouches, At: at, Recipient: recipient, Address: "192.0.2.1", InResponseTo: "_id", Attester: &protocol.NameIdentifier{Value: "delegate"}, Vouch: func(_ context.Context, v *protocol.VerifiedAuthorityAssertion) error {
		called++
		if v != a {
			return protocol.ErrConditions
		}
		return nil
	}}
	if err := a.ConfirmSubject(t.Context(), o); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*protocol.AuthorityConfirmation){
		func(o *protocol.AuthorityConfirmation) { o.At = at.Add(time.Minute) },
		func(o *protocol.AuthorityConfirmation) { o.At = at.Add(-time.Second) },
		func(o *protocol.AuthorityConfirmation) { o.Address = "192.0.2.2" },
		func(o *protocol.AuthorityConfirmation) { o.InResponseTo = "_other" },
		func(o *protocol.AuthorityConfirmation) { o.Recipient = "urn:other" },
		func(o *protocol.AuthorityConfirmation) { o.Vouch = nil },
		func(o *protocol.AuthorityConfirmation) { o.Attester = nil },
		func(o *protocol.AuthorityConfirmation) { o.Method = protocol.Bearer },
	} {
		bad := o
		change(&bad)
		if a.ConfirmSubject(t.Context(), bad) == nil {
			t.Fatal("accepted invalid presentation")
		}
	}
	if called != 1 {
		t.Fatal("callback before restrictions")
	}
	o.Attester = nil
	a = makeAssertion(protocol.SenderVouches, "")
	if err := a.ConfirmSubject(t.Context(), o); err != nil {
		t.Fatal(err)
	}
	o.Vouch = func(context.Context, *protocol.VerifiedAuthorityAssertion) error { return protocol.ErrConditions }
	if err := a.ConfirmSubject(t.Context(), o); err == nil {
		t.Fatal("unauthorized sender")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := a.ConfirmSubject(ctx, o); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	const first = `<ds:KeyInfo><ds:KeyName>By-Tor</ds:KeyName></ds:KeyInfo>`
	const second = `<ds:KeyInfo><ds:KeyName>Snow Dog</ds:KeyName></ds:KeyInfo>`
	const typeName = ` xsi:type="s:KeyInfoConfirmationDataType"`
	cert := `<ds:KeyInfo><ds:X509Data><ds:X509Certificate>` + base64.StdEncoding.EncodeToString(c.TSA.Raw) + `</ds:X509Certificate></ds:X509Data></ds:KeyInfo>`
	for _, tc := range []struct {
		typ, keys string
		ok        bool
	}{
		{"", first + second, true},
		{typeName, first + second, true},
		{typeName, cert, true},
		{typeName, first, false},
		{typeName, "", false},
		{` xsi:type="s:Other"`, second, false},
		{typeName, second + `<ds:KeyInfo><ds:KeyName>a</ds:KeyName><ds:KeyName>b</ds:KeyName></ds:KeyInfo>`, false},
	} {
		v := makeAssertion(protocol.HolderOfKey, `<s:SubjectConfirmationData`+tc.typ+`>`+tc.keys+`</s:SubjectConfirmationData>`)
		opt := protocol.AuthorityConfirmation{Method: protocol.HolderOfKey, At: at, PresenterKey: c.TSAKey.Public(), NamedKeys: map[string]crypto.PublicKey{"Snow Dog": c.TSAKey.Public()}}
		if err := v.ConfirmSubject(t.Context(), opt); (err == nil) != tc.ok {
			t.Fatal(tc, err)
		}
		opt.PresenterKey = c.LeafKey.Public()
		if err := v.ConfirmSubject(t.Context(), opt); err == nil {
			t.Fatal("wrong presenter")
		}
	}
}
