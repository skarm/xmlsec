//go:build interop

package interop_test

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"mime"
	"net/http"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/skarm/xmlsec/saml/binding"
	"github.com/skarm/xmlsec/saml/ecp"
	"github.com/skarm/xmlsec/saml/metadata"
	"github.com/skarm/xmlsec/saml/proof"
	"github.com/skarm/xmlsec/saml/sp"
)

type hokPeer struct {
	Issuer, Audience, ACS, Endpoint, Proof, NameID             string
	Roots, IDPCert, SPCert, SPKey, PresenterCert, PresenterKey string
}

func validHoKPeer(c hokPeer) bool {
	for _, addr := range []string{c.Endpoint, c.ACS} {
		u, err := url.Parse(addr)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" || u.RawQuery != "" {
			return false
		}
	}
	return c.NameID != "" && c.Issuer != "" && c.Audience != "" && c.Issuer != c.Audience && (c.Proof == "cs01-compat" || c.Proof == "enveloped")
}

func TestHoKPeerPolicy(t *testing.T) {
	cfg := hokPeer{Issuer: "idp", Audience: "sp", NameID: "alice", Proof: "enveloped", ACS: "https://sp.test/acs", Endpoint: "https://idp.test/sso"}
	if !validHoKPeer(cfg) {
		t.Fatal("valid configuration rejected")
	}
	for _, endpoint := range []string{"http://idp.test", "https://user@idp.test", "https://idp.test/?secret", "https://idp.test/#fragment", "/relative"} {
		bad := cfg
		bad.Endpoint = endpoint
		if validHoKPeer(bad) {
			t.Fatal("unsafe endpoint accepted")
		}
	}
	cfg.Proof = "auto"
	if validHoKPeer(cfg) {
		t.Fatal("automatic profile selection accepted")
	}
}

func hokFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal("cannot read HoK configuration or credential file")
	}
	return data
}

func hokIdentity(t *testing.T, certFile, keyFile string) (*x509.Certificate, crypto.Signer) {
	t.Helper()
	data := hokFile(t, certFile)
	block, rest := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		t.Fatal("expected one certificate pin")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	now := time.Now()
	if err != nil || now.Before(cert.NotBefore) || now.After(cert.NotAfter) || cert.KeyUsage != 0 && cert.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		t.Fatal("invalid signing certificate pin")
	}
	if keyFile == "" {
		return cert, nil
	}
	pair, err := tls.X509KeyPair(data, hokFile(t, keyFile))
	if err != nil {
		t.Fatal("invalid signing key pair")
	}
	signer, ok := pair.PrivateKey.(crypto.Signer)
	if !ok {
		t.Fatal("unsupported private key")
	}
	return cert, signer
}

func postHoK(t *testing.T, c *http.Client, endpoint string, data []byte, expected int) []byte {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, endpoint, bytes.NewReader(data))
	if err != nil {
		t.Fatal("invalid IdP request")
	}
	req.Header.Set("Content-Type", "text/xml;charset=UTF-8")
	req.Header.Set("SoapAction", `"http://www.oasis-open.org/committees/security"`)
	req.Header.Set("Cache-Control", "no-cache, no-store")
	res, err := c.Do(req)
	if err != nil {
		t.Fatal("IdP HTTPS request failed")
	}
	defer res.Body.Close()
	if res.StatusCode != expected {
		t.Fatalf("IdP status %d, want %d", res.StatusCode, expected)
	}
	if expected != http.StatusOK {
		return nil
	}
	typ, _, err := mime.ParseMediaType(res.Header.Get("Content-Type"))
	if err != nil || typ != "text/xml" || len(res.Header.Values("Content-Type")) != 1 {
		t.Fatal("expected SOAP 1.1 response")
	}
	raw, err := readAuthorityHTTPBody(res.Body, authorityHTTPBodyBytes)
	if err != nil {
		t.Fatal("invalid or oversized SOAP body")
	}
	return raw
}

func exerciseHoKPeer(t *testing.T, path string, loopback bool) {
	t.Helper()
	ctx := t.Context()
	var cfg hokPeer
	dec := json.NewDecoder(bytes.NewReader(hokFile(t, path)))
	dec.DisallowUnknownFields()
	if dec.Decode(&cfg) != nil || dec.Decode(new(any)) != io.EOF || !validHoKPeer(cfg) {
		t.Fatal("invalid HoK peer configuration")
	}
	idp, _ := hokIdentity(t, cfg.IDPCert, "")
	provider, signer := hokIdentity(t, cfg.SPCert, cfg.SPKey)
	presenter, key := hokIdentity(t, cfg.PresenterCert, cfg.PresenterKey)
	if signer == nil || key == nil || bytes.Equal(provider.RawSubjectPublicKeyInfo, presenter.RawSubjectPublicKeyInfo) || bytes.Equal(idp.RawSubjectPublicKeyInfo, provider.RawSubjectPublicKeyInfo) || bytes.Equal(idp.RawSubjectPublicKeyInfo, presenter.RawSubjectPublicKeyInfo) {
		t.Fatal("expected distinct IdP, SP and presenter keys")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(hokFile(t, cfg.Roots)) {
		t.Fatal("invalid HTTPS trust roots")
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}, DisableCompression: true}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	service, _, _ := newHoKPeerSP(t, cfg.Issuer, cfg.Audience, cfg.ACS, cfg.Endpoint, idp.Raw, provider.Raw, signer, nil)
	browser := make([]byte, 32)
	rand.Read(browser)
	out, err := service.Begin(ctx, sp.BeginOptions{IDP: cfg.Issuer, Binding: metadata.PAOS, HolderOfKey: true, At: time.Now().UTC(), BrowserBinding: browser})
	if err != nil {
		t.Fatal("cannot begin PAOS exchange")
	}
	doc, err := out.PAOS()
	if err != nil {
		t.Fatal("cannot build PAOS challenge")
	}
	x, err := ecp.ParseHoKChallenge(ctx, xmlBytes(t, doc), cfg.ACS, presenter.Raw, nil, binding.SOAPOptions{})
	if err != nil || x.Endpoint() != cfg.ACS {
		t.Fatal("unexpected PAOS challenge or ACS")
	}
	signing := proof.Signing{Key: key, Certificate: presenter.Raw}
	send, other := x.ToIDPEnvelopedXML, x.ToIDPCS01CompatXML
	finish, verify, reject := x.FinishEnvelopedXML, ecp.VerifyEnvelopedXML, ecp.VerifyCS01CompatXML
	if cfg.Proof == "cs01-compat" {
		send, other = other, send
		finish, verify, reject = x.FinishCS01CompatXML, reject, verify
	}
	if loopback {
		wrong, err := other(ctx, signing, nil)
		if err != nil {
			t.Fatal("cannot prepare wrong-profile control")
		}
		postHoK(t, client, cfg.Endpoint, xmlBytes(t, wrong), http.StatusForbidden)
	}
	request, err := send(ctx, signing, nil)
	if err != nil {
		t.Fatal("cannot sign IdP request")
	}
	response := postHoK(t, client, cfg.Endpoint, xmlBytes(t, request), http.StatusOK)
	opts := sp.ConsumeOptions{At: time.Now().UTC(), BrowserBinding: browser}
	if loopback {
		// A fresh presenter signature cannot authenticate a changed IdP assertion.
		rerouted := bytes.Replace(response, []byte(`AssertionConsumerServiceURL="`+cfg.ACS+`"`), []byte(`AssertionConsumerServiceURL="https://other.test/acs"`), 1)
		if _, err := finish(ctx, rerouted, signing, binding.SOAPOptions{}); bytes.Equal(response, rerouted) || err == nil {
			t.Fatal("wrong ACS control failed")
		}
		changed := bytes.Replace(response, []byte(">alice<"), []byte(">mallory<"), 1)
		altered, err := finish(ctx, changed, signing, binding.SOAPOptions{})
		if bytes.Equal(response, changed) || err != nil {
			t.Fatal("cannot create altered assertion control")
		}
		signed, err := verify(ctx, xmlBytes(t, altered), proof.Options{})
		if err != nil {
			t.Fatal("altered assertion lacks valid outer proof")
		}
		if _, err := service.ConsumeECP(ctx, signed, opts); err == nil {
			t.Fatal("altered signed assertion accepted")
		}
	}
	returned, err := finish(ctx, response, signing, binding.SOAPOptions{})
	if err != nil {
		t.Fatal("IdP confirmation or ACS check failed")
	}
	raw, err := returned.XML(ctx)
	if err != nil {
		t.Fatal("cannot serialize return proof")
	}
	p, err := verify(ctx, raw, proof.Options{})
	if err != nil {
		t.Fatal("invalid return proof")
	}
	if _, err := reject(ctx, raw, proof.Options{}); err == nil {
		t.Fatal("cross-profile return accepted")
	}
	wrong := bytes.Clone(browser)
	wrong[0] ^= 1
	if _, err := service.ConsumeECP(ctx, p, sp.ConsumeOptions{At: time.Now().UTC(), BrowserBinding: wrong}); err == nil {
		t.Fatal("wrong session accepted")
	}
	assertion, err := service.ConsumeECP(ctx, p, opts)
	if err != nil || assertion.NameID() != cfg.NameID || !bytes.Equal(assertion.HolderOfKeyCertificate(), presenter.Raw) {
		t.Fatal("signed SAML response or account binding failed")
	}
	if _, err := service.ConsumeECP(ctx, p, opts); err == nil {
		t.Fatal("replayed response accepted")
	}
}
