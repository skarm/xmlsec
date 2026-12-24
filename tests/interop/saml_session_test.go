//go:build interop

package interop_test

import (
	"context"
	"crypto"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/saml/binding"
	"github.com/skarm/xmlsec/saml/metadata"
	"github.com/skarm/xmlsec/saml/protocol"
	"github.com/skarm/xmlsec/saml/session"
)

func TestSessionControlsJDK(t *testing.T) {
	selected(t, "portable")
	f := newInteropFixture(t)
	compileJava(t, f)
	dir := filepath.Join(f.root, "tests", "interop", "testdata")
	command(t, f, true, nil, "javac", "-cp", f.work, "-d", f.work, filepath.Join(dir, "AssertionURIOracle.java"), filepath.Join(dir, "SessionControls.java"))
	sender, receiver := generateKey(t, t.TempDir(), nameRSASHA256), generateKey(t, t.TempDir(), nameRSASHA256)
	at := time.Now().UTC().Truncate(time.Second)
	const sp, idp = "https://sp.test/entity", "https://idp.test/entity"
	for _, transport := range []string{metadata.SOAP, metadata.HTTPRedirect} {
		for _, role := range []metadata.RoleType{metadata.ServiceProvider, metadata.IdentityProvider} {
			t.Run(string(role)+"/"+transport, func(t *testing.T) {
				self, peer := sp, idp
				if role == metadata.IdentityProvider {
					self, peer = idp, sp
				}
				store, err := session.NewMemoryStore(session.Config{EntityID: self, Role: role, Capacity: 100})
				if err != nil {
					t.Fatal(err)
				}
				name := protocol.NameIdentifier{Value: "alice", NameQualifier: idp, SPNameQualifier: sp, SPProvidedID: "old", Format: protocol.NameIDPersistent}
				if err := store.Register(t.Context(), session.Relationship{Principal: "account", Peer: peer, NameID: name, ExpiresAt: at.Add(time.Hour)}, at); err != nil {
					t.Fatal(err)
				}
				if err := store.Add(t.Context(), session.Session{ID: "local", Index: "index", AuthoritySession: "group", Principal: "account", Peer: peer, NameID: name, ExpiresAt: at.Add(time.Hour)}, at); err != nil {
					t.Fatal(err)
				}
				withdrawn := name
				withdrawn.Value, withdrawn.SPProvidedID = "bob", "bob-alias"
				if err := store.Register(t.Context(), session.Relationship{Principal: "bob", Peer: peer, NameID: withdrawn, ExpiresAt: at.Add(time.Hour)}, at); err != nil {
					t.Fatal(err)
				}
				if err := store.Add(t.Context(), session.Session{ID: "preserved", Index: "bob", AuthoritySession: "bob-group", Principal: "bob", Peer: peer, NameID: withdrawn, ExpiresAt: at.Add(time.Hour)}, at); err != nil {
					t.Fatal(err)
				}
				// An unreachable second participant must result in signed PartialLogout.
				if role == metadata.IdentityProvider {
					other := name
					other.SPNameQualifier = "https://other.test/entity"
					if err := store.Register(t.Context(), session.Relationship{Principal: "account", Peer: other.SPNameQualifier, NameID: other, ExpiresAt: at.Add(time.Hour)}, at); err != nil {
						t.Fatal(err)
					}
					if err := store.Add(t.Context(), session.Session{ID: "other", Index: "second", AuthoritySession: "group", Principal: "account", Peer: other.SPNameQualifier, NameID: other, ExpiresAt: at.Add(time.Hour)}, at); err != nil {
						t.Fatal(err)
					}
				}
				server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					endpoint := "https://" + r.Host + r.URL.Path
					service := session.Service{EntityID: self, Endpoint: endpoint, Role: role, Store: store, Signing: protocol.SigningKey{Key: receiver.signer}}
					opts := protocol.ExchangeOptions{Issuer: peer, Destination: endpoint, At: at, Binding: transport}
					if err := serveControl(w, r, service, opts, peer+"/return", sender.cert.PublicKey); err != nil {
						if !errors.Is(err, session.ErrReplay) {
							t.Error(err)
						}
						http.Error(w, "rejected", http.StatusBadRequest)
					}
				}))
				defer server.Close()
				endpoints := map[string][]metadata.Endpoint{
					metadata.ManageNameIDService: {{Binding: transport, Location: server.URL + "/manage"}},
					metadata.SingleLogoutService: {{Binding: transport, Location: server.URL + "/logout"}},
				}
				desc := &metadata.RoleDescriptor{Endpoints: endpoints, Keys: []metadata.KeyDescriptor{{Use: "signing", CertificateDER: receiver.cert.Raw}}}
				spec := metadata.EntityDescriptor{EntityID: self, ValidUntil: at.Add(time.Hour)}
				if role == metadata.ServiceProvider {
					spec.SP = desc
					endpoints[metadata.AssertionConsumerService] = []metadata.Endpoint{{Binding: metadata.HTTPPost, Location: server.URL + "/acs", Indexed: true}}
				} else {
					spec.IDP = desc
					endpoints[metadata.SingleSignOnService] = []metadata.Endpoint{{Binding: metadata.HTTPPost, Location: server.URL + "/sso"}}
				}
				doc, err := metadata.Build(t.Context(), spec, at, metadata.Options{})
				if err != nil {
					t.Fatal(err)
				}
				published := write(t, filepath.Join(t.TempDir(), "metadata.xml"), xmlBytes(t, doc))
				trust := write(t, filepath.Join(t.TempDir(), "trust.der"), server.Certificate().Raw)
				java(t, f, "SessionControls", published, trust, transport, at.Format(time.RFC3339), peer, sender.private, sender.method, receiver.public, self)
				if _, found := store.Lookup(t.Context(), "bob", peer, at); found || !store.Active(t.Context(), "preserved", at) {
					t.Fatal("termination must remove the binding and preserve the session")
				}
				reused := withdrawn
				reused.SPProvidedID = "another-alias"
				if err := store.Register(t.Context(), session.Relationship{Principal: "other", Peer: peer, NameID: reused, ExpiresAt: at.Add(time.Hour)}, at); !errors.Is(err, session.ErrState) {
					t.Fatal("reassigned terminated name", err)
				}
				rel, ok := store.Lookup(t.Context(), "account", peer, at)
				if !ok || store.Active(t.Context(), "local", at) || store.Active(t.Context(), "other", at) {
					t.Fatal("logout did not end session")
				}
				if role == metadata.ServiceProvider {
					name.Value = "new"
				} else {
					name.SPProvidedID = "new"
				}
				if rel.NameID != name {
					t.Fatal("wrong name change", rel.NameID)
				}
			})
		}
	}
}

func serveControl(w http.ResponseWriter, r *http.Request, s session.Service, o protocol.ExchangeOptions, reply string, key crypto.PublicKey) error {
	ctx := r.Context()
	var in *document.Document
	var err error
	if o.Binding == metadata.SOAP {
		m, err := binding.ReadSOAPRequest(ctx, r, binding.SOAPOptions{})
		if err != nil {
			return err
		}
		in, err = m.Payload(ctx)
		if err != nil {
			return err
		}
	}
	out, relay, err := applyControl(ctx, s, o, reply, []crypto.PublicKey{key}, r.URL.RawQuery, in, r.URL.Path == "/manage")
	if err != nil {
		return err
	}
	if o.Binding == metadata.SOAP {
		envelope, err := protocol.SignSOAP(ctx, out, s.Signing)
		if err != nil {
			return err
		}
		return binding.WriteSOAPResponse(ctx, w, envelope)
	}
	query, err := binding.SignRedirect(ctx, out, binding.Response, relay, s.Signing.Key, binding.Options{})
	if err != nil {
		return err
	}
	w.Header().Set("Location", reply+"?"+query)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusFound)
	return nil
}

func applyControl(ctx context.Context, s session.Service, o protocol.ExchangeOptions, reply string, keys []crypto.PublicKey, query string, in *document.Document, manage bool) (*document.Document, *string, error) {
	var relay *string
	var err error
	if manage {
		var req *protocol.VerifiedManageNameIDRequest
		if in == nil {
			req, relay, err = protocol.VerifyRedirectManageNameIDRequest(ctx, query, keys, o, binding.Options{})
		} else {
			req, err = protocol.VerifyManageNameIDRequest(ctx, in, keys, o)
		}
		if err != nil {
			return nil, nil, err
		}
		doc, err := s.Manage(ctx, req, reply, o.At)
		return doc, relay, err
	}
	var req *protocol.VerifiedLogoutRequest
	if in == nil {
		req, relay, err = protocol.VerifyRedirectLogoutRequest(ctx, query, keys, o, binding.Options{})
	} else {
		req, err = protocol.VerifyLogoutRequest(ctx, in, keys, o)
	}
	if err != nil {
		return nil, nil, err
	}
	doc, _, err := s.Logout(ctx, req, reply, o.At)
	return doc, relay, err
}
