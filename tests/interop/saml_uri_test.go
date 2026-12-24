//go:build interop

package interop_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/saml/authority"
	"github.com/skarm/xmlsec/saml/metadata"
	"github.com/skarm/xmlsec/saml/protocol"
)

func TestSAMLAssertionURIJava(t *testing.T) {
	selected(t, "portable")
	f := newInteropFixture(t)
	at := time.Now().UTC()
	const issuer = "https://authority.test/entity"
	key := generateKey(t, t.TempDir(), nameRSASHA256)
	presenter := generateKey(t, t.TempDir(), nameRSASHA256)
	const recipient = "https://requester.test/present"
	subject := xmlDoc(t, []byte(`<s:Subject xmlns:s="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><s:NameID>reader</s:NameID>`+
		`<s:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:holder-of-key"><s:SubjectConfirmationData Recipient="`+recipient+`" xsi:type="s:KeyInfoConfirmationDataType"><ds:KeyInfo><ds:KeyName>By-Tor</ds:KeyName></ds:KeyInfo><ds:KeyInfo><ds:KeyName>Snow Dog</ds:KeyName></ds:KeyInfo></s:SubjectConfirmationData></s:SubjectConfirmation>`+
		`<s:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:sender-vouches"><s:SubjectConfirmationData Recipient="`+recipient+`"/></s:SubjectConfirmation></s:Subject>`))
	statement := xmlDoc(t, []byte(`<saml:AttributeStatement xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"><saml:Attribute Name="role"><saml:AttributeValue>reader</saml:AttributeValue></saml:Attribute></saml:AttributeStatement>`))
	assertion, err := protocol.SignAuthorityAssertion(t.Context(), protocol.AuthorityAssertion{ID: "_held", Issuer: issuer, IssueInstant: at, Subject: subject, Statements: []*document.Document{statement}}, protocol.SigningKey{Key: key.signer})
	if err != nil {
		t.Fatal(err)
	}
	store, err := authority.NewMemoryAssertions(1)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Add(t.Context(), assertion); err != nil {
		t.Fatal(err)
	}
	if err := store.Add(t.Context(), xmlDoc(t, xmlBytes(t, assertion))); !errors.Is(err, authority.ErrDenied) {
		t.Fatal("URI reassigned")
	}
	server := httptest.NewTLSServer(authority.URIHandler{
		Authenticate: func(r *http.Request) (string, error) {
			if r.TLS == nil || r.Header.Get("Authorization") != "Bearer local-fixture" {
				return "", authority.ErrDenied
			}
			return "requester", nil
		},
		Lookup: func(ctx context.Context, peer, id string) (*document.Document, error) {
			if peer != "requester" {
				return nil, authority.ErrDenied
			}
			return store.Get(ctx, id)
		},
	})
	defer server.Close()
	endpoint := server.URL + "/assertions"
	descriptor, err := metadata.Build(t.Context(), metadata.EntityDescriptor{EntityID: issuer, ValidUntil: at.Add(time.Hour), AttributeAuthority: &metadata.RoleDescriptor{Endpoints: map[string][]metadata.Endpoint{
		metadata.AttributeService:          {{Binding: metadata.SOAP, Location: server.URL + "/soap"}},
		metadata.AssertionIDRequestService: {{Binding: metadata.URI, Location: endpoint}},
	}}}, at, metadata.Options{})
	if err != nil {
		t.Fatal(err)
	}
	md := write(t, filepath.Join(f.work, "metadata.xml"), xmlBytes(t, descriptor))
	trust := write(t, filepath.Join(f.work, "server.der"), server.Certificate().Raw)
	output := filepath.Join(f.work, "assertion.xml")
	compileJava(t, f)
	command(t, f, true, nil, "javac", "-cp", f.work, "-d", f.work, filepath.Join(f.root, "tests", "interop", "testdata", "AssertionURIOracle.java"))
	proof := filepath.Join(f.work, "presenter.sig")
	java(t, f, "AssertionURIOracle", md, endpoint, trust, output, presenter.private, proof, recipient)
	if !bytes.Equal(read(t, output), xmlBytes(t, assertion)) {
		t.Fatal("changed assertion bytes")
	}
	report := java(t, f, "CoreOracle", "verify", key.public, output, "0")
	if !bytes.Contains(report, []byte(`"core":true`)) {
		t.Fatalf("independent signature validation failed: %s", report)
	}

	result, err := protocol.VerifyAuthorityAssertion(t.Context(), xmlDoc(t, read(t, output)), []crypto.PublicKey{key.signer.Public()}, protocol.AssertionOptions{Issuer: issuer, At: at})
	if err != nil {
		t.Fatal(err)
	}
	// The JDK peer signs the exact assertion it received, using the presenter
	// credential independently pinned by this test, distinct from the issuer.
	digest := sha256.Sum256(read(t, output))
	verify := func(key crypto.PublicKey) error {
		pub, ok := key.(*rsa.PublicKey)
		if !ok {
			return protocol.ErrConditions
		}
		return rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], read(t, proof))
	}
	if err := verify(presenter.signer.Public()); err != nil {
		t.Fatal(err)
	}
	opt := protocol.AuthorityConfirmation{Method: protocol.HolderOfKey, At: at, Recipient: recipient, PresenterKey: presenter.signer.Public(), NamedKeys: map[string]crypto.PublicKey{"Snow Dog": presenter.signer.Public()}}
	if err := result.ConfirmSubject(t.Context(), opt); err != nil {
		t.Fatal(err)
	}
	opt.NamedKeys["Snow Dog"] = key.signer.Public()
	if err := result.ConfirmSubject(t.Context(), opt); err == nil {
		t.Fatal("unrelated HoK accepted")
	}
	opt = protocol.AuthorityConfirmation{Method: protocol.SenderVouches, At: at, Recipient: recipient, Vouch: func(context.Context, *protocol.VerifiedAuthorityAssertion) error {
		return verify(presenter.signer.Public())
	}}
	if err := result.ConfirmSubject(t.Context(), opt); err != nil {
		t.Fatal(err)
	}
	opt.Vouch = func(context.Context, *protocol.VerifiedAuthorityAssertion) error { return verify(key.signer.Public()) }
	if err := result.ConfirmSubject(t.Context(), opt); err == nil {
		t.Fatal("unrelated sender accepted")
	}
}
