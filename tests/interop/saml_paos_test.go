//go:build interop

package interop_test

import (
	"crypto"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/skarm/xmlsec/saml/binding"
	"github.com/skarm/xmlsec/saml/ecp"
	"github.com/skarm/xmlsec/saml/metadata"
	"github.com/skarm/xmlsec/saml/protocol"
)

func TestPAOSJava(t *testing.T) {
	selected(t, "portable")
	f := newInteropFixture(t)
	compileJava(t, f)
	dir := filepath.Join(f.root, "tests", "interop", "testdata")
	command(t, f, true, nil, "javac", "-cp", f.work, "-d", f.work, filepath.Join(dir, "AssertionURIOracle.java"), filepath.Join(dir, "PAOSOracle.java"))
	sp, idp := generateKey(t, t.TempDir(), nameRSASHA256), generateKey(t, t.TempDir(), nameRSASHA256)
	at := time.Now().UTC().Truncate(time.Second)
	mux := http.NewServeMux()
	srv := httptest.NewTLSServer(mux)
	defer srv.Close()
	sso, acs := srv.URL+"/soap", srv.URL+"/acs"
	const spID = "urn:example:sp"
	const idpID = "urn:example:idp"
	const messageID = "paos-correlation"
	relay := "state+<&>"
	ep := metadata.Endpoint{Location: acs, Binding: metadata.PAOS, Indexed: true}
	md, err := metadata.Build(t.Context(), metadata.EntityDescriptor{EntityID: spID, ValidUntil: at.Add(time.Hour), SP: &metadata.RoleDescriptor{Endpoints: map[string][]metadata.Endpoint{metadata.AssertionConsumerService: {ep}}}}, at, metadata.Options{})
	if err != nil {
		t.Fatal(err)
	}
	mdPath := write(t, filepath.Join(f.work, "sp.xml"), xmlBytes(t, md))
	peer, err := metadata.Build(t.Context(), metadata.EntityDescriptor{EntityID: idpID, ValidUntil: at.Add(time.Hour), IDP: &metadata.RoleDescriptor{Endpoints: map[string][]metadata.Endpoint{metadata.SingleSignOnService: {{Location: sso, Binding: metadata.SOAP}}}}}, at, metadata.Options{})
	if err != nil {
		t.Fatal(err)
	}
	peerPath := write(t, filepath.Join(f.work, "idp.xml"), xmlBytes(t, peer))
	challenge, err := ecp.Challenge(t.Context(), protocol.AuthnRequest{ID: "_ecp", Issuer: spID, Destination: sso, ACS: acs, IssueInstant: at}, protocol.SigningKey{Key: sp.signer}, &relay, messageID)
	if err != nil {
		t.Fatal(err)
	}
	mux.HandleFunc("/resource", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("ETag", "prior")
		w.Header().Set("Last-Modified", at.Format(http.TimeFormat))
		if err := ecp.WriteChallenge(r.Context(), w, r, challenge); err != nil {
			t.Error(err)
		}
	})
	mux.HandleFunc("/soap", func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		m, err := binding.ReadSOAPRequest(ctx, r, binding.SOAPOptions{})
		if err != nil || len(m.Headers()) != 0 {
			t.Errorf("forwarded challenge headers or invalid SOAP: %v", err)
			return
		}
		d, err := m.Payload(ctx)
		if err != nil {
			t.Error(err)
			return
		}
		req, err := protocol.VerifyAuthnRequest(ctx, d, []crypto.PublicKey{sp.signer.Public()}, protocol.RequestOptions{Issuer: spID, Destination: sso, At: at, ResponseBinding: metadata.PAOS, ACS: []metadata.Endpoint{ep}})
		if err != nil {
			t.Error(err)
			return
		}
		response, err := protocol.SignResponse(ctx, protocol.Response{ID: "_response", Issuer: idpID, Audience: spID, Destination: req.ACS(), InResponseTo: "_ecp", IssueInstant: at, SOAPContext: true, Assertion: protocol.AssertionData{ID: "_assertion", NameID: "reader", NameIDFormat: protocol.NameIDPersistent, NotBefore: at, NotOnOrAfter: at.Add(time.Minute), AuthnInstant: at, AuthnContext: "urn:test:password"}}, protocol.SigningKey{Key: idp.signer})
		if err != nil {
			t.Error(err)
			return
		}
		env, err := ecp.Response(ctx, response, req.ACS())
		if err != nil {
			t.Error(err)
			return
		}
		if err := ecp.WriteIDPResponse(ctx, w, env); err != nil {
			t.Error(err)
		}
	})
	mux.HandleFunc("/acs", func(w http.ResponseWriter, r *http.Request) {
		d, state, err := ecp.ReadResponse(r.Context(), r, messageID, binding.SOAPOptions{})
		if err != nil || state == nil || *state != relay {
			t.Errorf("PAOS return: %v", err)
			return
		}
		assertion, err := protocol.VerifyResponse(r.Context(), d, []crypto.PublicKey{idp.signer.Public()}, protocol.ResponseOptions{Issuer: idpID, Audience: spID, Destination: acs, ExpectedRequestID: "_ecp", At: at})
		if err != nil || assertion.NameID() != "reader" {
			t.Errorf("PAOS response: %v", err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	trust := write(t, filepath.Join(t.TempDir(), "trust.der"), srv.Certificate().Raw)
	java(t, f, "PAOSOracle", srv.URL, trust, sp.public, idp.public, mdPath, peerPath)
}
