//go:build interop

package interop_test

import (
	"bytes"
	"crypto"
	"crypto/rsa"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/skarm/xmlsec/saml/idp"
	"github.com/skarm/xmlsec/saml/metadata"
	"github.com/skarm/xmlsec/saml/protocol"
	"github.com/skarm/xmlsec/saml/replay"
	"github.com/skarm/xmlsec/saml/sp"
	"github.com/skarm/xmlsec/saml/state"
)

func TestWebSSOBrowserJava(t *testing.T) {
	selected(t, "portable")
	f := newInteropFixture(t)
	compileJava(t, f)
	dir := filepath.Join(f.root, "tests", "interop", "testdata")
	command(t, f, true, nil, "javac", "-cp", f.work, "-d", f.work, filepath.Join(dir, "AssertionURIOracle.java"), filepath.Join(dir, "DeliveryOracle.java"), filepath.Join(dir, "BrowserOracle.java"))
	sk, ik := generateKey(t, t.TempDir(), nameRSASHA256), generateKey(t, t.TempDir(), nameRSASHA256)
	ek := generateKey(t, t.TempDir(), nameRSASHA256)
	at := time.Now().UTC().Truncate(time.Second)
	mux := http.NewServeMux()
	srv := httptest.NewTLSServer(mux)
	defer srv.Close()
	const spID = "urn:test:sp"
	const idpID = "urn:test:idp"
	const contextClass = "urn:test:password"
	sso, acs := srv.URL+"/login", srv.URL+"/acs"
	var aggregate bytes.Buffer
	aggregate.WriteString(`<md:EntitiesDescriptor xmlns:md="` + metadata.Namespace + `">`)
	for _, spec := range []metadata.EntityDescriptor{
		{EntityID: spID, ValidUntil: at.Add(time.Hour), SP: &metadata.RoleDescriptor{AuthnRequestsSigned: true, WantAssertionsSigned: true, NameIDFormats: []string{protocol.NameIDPersistent}, Keys: []metadata.KeyDescriptor{{Use: "signing", KeyValue: sk.signer.Public()}, {Use: "encryption", KeyValue: ek.signer.Public()}}, Endpoints: map[string][]metadata.Endpoint{metadata.AssertionConsumerService: {{Binding: metadata.HTTPPost, Location: acs, Indexed: true}}}}},
		{EntityID: idpID, ValidUntil: at.Add(time.Hour), IDP: &metadata.RoleDescriptor{WantAuthnRequestsSigned: true, NameIDFormats: []string{protocol.NameIDPersistent}, Keys: []metadata.KeyDescriptor{{Use: "signing", KeyValue: ik.signer.Public()}}, Endpoints: map[string][]metadata.Endpoint{metadata.SingleSignOnService: {{Binding: metadata.HTTPRedirect, Location: sso}}}}},
	} {
		doc, err := metadata.Build(t.Context(), spec, at, metadata.Options{})
		if err != nil {
			t.Fatal(err)
		}
		aggregate.Write(xmlBytes(t, doc))
	}
	aggregate.WriteString(`</md:EntitiesDescriptor>`)
	partners, err := metadata.ParseTrusted(t.Context(), aggregate.Bytes(), at, metadata.Options{})
	if err != nil {
		t.Fatal(err)
	}
	requests, err := state.NewMemoryStore(state.Config{})
	if err != nil {
		t.Fatal(err)
	}
	sr, err := replay.NewMemoryStore(replay.Config{})
	if err != nil {
		t.Fatal(err)
	}
	ir, err := replay.NewMemoryStore(replay.Config{})
	if err != nil {
		t.Fatal(err)
	}
	service, err := sp.NewServiceProvider(sp.Config{EntityID: spID, Metadata: partners, Signing: protocol.SigningKey{Key: sk.signer}, Requests: requests, Replay: sr, Decryption: &protocol.DecryptionOptions{Keys: []crypto.Decrypter{ek.signer.(*rsa.PrivateKey)}}})
	if err != nil {
		t.Fatal(err)
	}
	identity, err := idp.NewIdentityProvider(idp.Config{EntityID: idpID, Metadata: partners, Signing: protocol.SigningKey{Key: ik.signer}, Replay: ir, AssertionLifetime: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	secure, err := idp.NewIdentityProvider(idp.Config{EntityID: idpID, Metadata: partners, Signing: protocol.SigningKey{Key: ik.signer}, Replay: ir, AssertionLifetime: time.Minute, Encryption: &protocol.EncryptionOptions{Targets: protocol.EncryptNameID}})
	if err != nil {
		t.Fatal(err)
	}
	const session = "fixture-session-0123456789-abcdef"
	mux.HandleFunc("/resource", func(w http.ResponseWriter, r *http.Request) {
		format := protocol.NameIDPersistent
		if r.Header.Get("X-Fixture-Encrypted") == "yes" {
			format = protocol.NameIDEncrypted
		}
		out, err := service.Begin(r.Context(), sp.BeginOptions{IDP: idpID, Binding: metadata.HTTPRedirect, BrowserBinding: []byte(session), At: at, NameIDFormat: format, RequestedContexts: []string{contextClass}, ForceAuthn: true, AllowCreateNameID: true})
		if err != nil {
			t.Error(err)
			return
		}
		target, err := out.RedirectURL()
		if err != nil {
			t.Error(err)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "browser", Value: session, Path: "/acs", Secure: true, HttpOnly: true, SameSite: http.SameSiteNoneMode})
		w.Header().Set("Cache-Control", "no-cache, no-store")
		w.Header().Set("Pragma", "no-cache")
		w.Header().Set("Location", target)
		w.WriteHeader(http.StatusSeeOther)
	})
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Fixture-Authentication") == "unsigned" {
			if req, err := identity.AcceptRedirect(r.Context(), r.URL.RawQuery, spID, sso, at); req != nil || err == nil {
				t.Error("unsigned request accepted")
				return
			}
			refusal, err := identity.RejectUnsigned(r.Context(), []byte(r.URL.RawQuery), metadata.HTTPRedirect, spID, sso, at)
			if err != nil {
				t.Error(err)
				return
			}
			if err := refusal.WritePOSTResponse(r.Context(), w); err != nil {
				t.Error(err)
			}
			return
		}
		provider := identity
		if r.Header.Get("X-Fixture-Encrypted") == "yes" {
			provider = secure
		}
		req, err := provider.AcceptRedirect(r.Context(), r.URL.RawQuery, spID, sso, at)
		if err != nil {
			t.Error(err)
			return
		}
		var issued *idp.Issued
		if r.Header.Get("X-Fixture-Authentication") == "authenticated" {
			issued, err = provider.Issue(r.Context(), req, idp.Authentication{NameID: "reader", NameIDFormat: protocol.NameIDPersistent, AuthnInstant: at, AuthnContext: contextClass, FreshAuthentication: true, InteractionUsed: true, CreatedNameID: true, SessionIndex: "_session"}, at)
		} else {
			issued, err = provider.Reject(r.Context(), req, protocol.Status{Code: protocol.Responder, Subcodes: []string{"urn:oasis:names:tc:SAML:2.0:status:AuthnFailed"}}, at)
		}
		if err != nil {
			t.Error(err)
			return
		}
		if err := issued.WritePOSTResponse(r.Context(), w); err != nil {
			t.Error(err)
		}
	})
	mux.HandleFunc("/acs", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Error("wrong HTTP method")
			return
		}
		cookie, err := r.Cookie("browser")
		if err != nil {
			t.Error(err)
			return
		}
		data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 2<<20))
		if err != nil {
			t.Error(err)
			return
		}
		assertion, err := service.ConsumePOST(r.Context(), data, sp.ConsumeOptions{At: at, BrowserBinding: []byte(cookie.Value)})
		var status *protocol.StatusError
		switch {
		case errors.Is(err, sp.ErrCorrelation):
			w.WriteHeader(http.StatusUnauthorized)
		case errors.Is(err, replay.ErrReplay):
			w.WriteHeader(http.StatusConflict)
		case errors.As(err, &status) && (status.Code == protocol.Responder || status.Code == protocol.Requester):
			_, _ = io.WriteString(w, "denied")
		case err != nil:
			t.Error(err)
		case assertion.NameID() == "reader" && assertion.NameIDFormat() == protocol.NameIDPersistent && assertion.SessionIndex() == "_session" && assertion.ResponseAuthenticated():
			_, _ = io.WriteString(w, "granted")
		default:
			t.Error("wrong grant")
		}
	})
	trust := write(t, filepath.Join(t.TempDir(), "trust.der"), srv.Certificate().Raw)
	md := write(t, filepath.Join(f.work, "metadata.xml"), aggregate.Bytes())
	java(t, f, "BrowserOracle", srv.URL, trust, md)
}
