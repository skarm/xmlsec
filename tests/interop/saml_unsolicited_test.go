//go:build interop

package interop_test

import (
	"crypto"
	"errors"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/skarm/xmlsec/saml/protocol"
)

func TestUnsolicitedSAMLNativeSignatures(t *testing.T) {
	selected(t, "portable")
	fixture := newInteropFixture(t)
	dir := t.TempDir()
	key := generateKey(t, dir, nameRSASHA256)
	at := time.Date(2026, 9, 1, 21, 20, 0, 0, time.UTC)
	expires := at.Add(time.Minute)

	const (
		issuer      = "https://idp.example.test/entity"
		audience    = "https://sp.example.test/entity"
		destination = "https://sp.example.test/acs"
		authnClass  = "urn:test:password"
	)
	options := protocol.ResponseOptions{Issuer: issuer, Audience: audience, Destination: destination, At: at}
	const wire = `<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_javaResponse" Version="2.0" IssueInstant="%s" Destination="` + destination + `"%s>` +
		`<saml:Issuer>` + issuer + `</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>` +
		`<saml:Assertion ID="_javaAssertion" Version="2.0" IssueInstant="%s"><saml:Issuer>` + issuer + `</saml:Issuer>` +
		`<saml:Subject><saml:NameID>external-user</saml:NameID><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">` +
		`<saml:SubjectConfirmationData Recipient="` + destination + `" NotOnOrAfter="%s"%s/></saml:SubjectConfirmation></saml:Subject>` +
		`<saml:Conditions NotBefore="%s" NotOnOrAfter="%s"><saml:AudienceRestriction><saml:Audience>` + audience + `</saml:Audience></saml:AudienceRestriction></saml:Conditions>` +
		`<saml:AuthnStatement AuthnInstant="%s"><saml:AuthnContext><saml:AuthnContextClassRef>` + authnClass + `</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement></saml:Assertion></samlp:Response>`
	for _, tc := range []struct {
		name             string
		envelope, bearer string
		wantErr          error
	}{
		{"uncorrelated", "", "", nil},
		{"correlated envelope", ` InResponseTo="_signed"`, "", protocol.ErrCorrelation},
		{"correlated bearer", "", ` InResponseTo=""`, protocol.ErrCorrelation},
	} {
		t.Run(tc.name, func(t *testing.T) {
			instant, end := at.Format(time.RFC3339), expires.Format(time.RFC3339)
			unsigned := fmt.Sprintf(wire, instant, tc.envelope, instant, end, tc.bearer, instant, end, instant)
			from := write(t, filepath.Join(dir, "unsigned.xml"), []byte(unsigned))
			to := filepath.Join(dir, "signed.xml")
			java(t, fixture, "CoreOracle", "sign-saml", key.private, from, to, key.method)
			checkSAMLProfileSignatures(t, fixture, to, "response", key.public)

			got, err := protocol.VerifyUnsolicitedResponse(t.Context(), xmlDoc(t, read(t, to)), []crypto.PublicKey{key.cert.PublicKey}, options)
			if !errors.Is(err, tc.wantErr) || (got != nil) != (tc.wantErr == nil) {
				t.Fatalf("verification = %v, %v; want %v", got, err, tc.wantErr)
			}

			if got != nil && (got.NameID() != "external-user" || got.InResponseTo() != "") {
				t.Fatalf("unexpected assertion = %v", got)
			}
		})
	}
}
