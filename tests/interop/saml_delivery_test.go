//go:build interop

package interop_test

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/skarm/xmlsec/saml/binding"
	"github.com/skarm/xmlsec/saml/protocol"
)

func TestBindingDeliveryJava(t *testing.T) {
	selected(t, "portable")
	f := newInteropFixture(t)
	compileJava(t, f)
	dir := filepath.Join(f.root, "tests", "interop", "testdata")
	command(t, f, true, nil, "javac", "-cp", f.work, "-d", f.work, filepath.Join(dir, "AssertionURIOracle.java"), filepath.Join(dir, "DeliveryOracle.java"))
	signer := generateKey(t, t.TempDir(), nameRSASHA256)
	key := protocol.SigningKey{Key: signer.signer}
	at := time.Now().UTC().Truncate(time.Second)
	const idp = "https://idp.test/entity"
	const sp = "https://sp.test/entity"
	const sso = "https://idp.test/sso?tenant=a%2Bb&lang=en"
	const acs = "https://sp.test/acs?tenant=a%2Bb&lang=en"
	relay := `"><script>&+=é`
	request, err := protocol.SignAuthnRequest(t.Context(), protocol.AuthnRequest{ID: "_request", IssueInstant: at, Issuer: sp, Destination: sso, ACS: acs}, key)
	if err != nil {
		t.Fatal(err)
	}
	denial, err := protocol.SignStatusResponse(t.Context(), protocol.StatusResponse{MessageHeader: protocol.MessageHeader{ID: "_error", Issuer: idp, Destination: acs, IssueInstant: at}, Kind: "Response", InResponseTo: "_request", Status: protocol.Status{Code: protocol.Responder, Subcodes: []string{"urn:oasis:names:tc:SAML:2.0:status:RequestDenied"}}}, key)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		d, p, target := request, binding.Request, sso
		if r.URL.Query().Get("response") == "true" {
			d, p, target = denial, binding.Response, acs
		}
		var sendErr error
		if r.URL.Path == "/redirect" {
			sendErr = binding.WriteRedirect(r.Context(), w, target, d, p, &relay, signer.signer, binding.Options{})
		} else {
			sendErr = binding.WritePOSTResponse(r.Context(), w, target, d, p, &relay, binding.POSTLimits{})
		}
		if sendErr != nil {
			t.Error(sendErr)
		}
	}))
	defer server.Close()
	trust := write(t, filepath.Join(t.TempDir(), "trust.der"), server.Certificate().Raw)
	java(t, f, "DeliveryOracle", server.URL, trust, signer.public, sso, acs, relay)
}
