//go:build interop

package interop_test

import (
	"crypto"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/saml/artifact"
	"github.com/skarm/xmlsec/saml/binding"
	"github.com/skarm/xmlsec/saml/metadata"
	"github.com/skarm/xmlsec/saml/protocol"
)

func TestArtifactResolutionJava(t *testing.T) {
	selected(t, "portable")
	f := newInteropFixture(t)
	compileJava(t, f)
	dir := filepath.Join(f.root, "tests", "interop", "testdata")
	command(t, f, true, nil, "javac", "-cp", f.work, "-d", f.work, filepath.Join(dir, "AssertionURIOracle.java"), filepath.Join(dir, "ArtifactResolutionOracle.java"))
	signer, requester := generateKey(t, t.TempDir(), nameRSASHA256), generateKey(t, t.TempDir(), nameRSASHA256)
	at := time.Now().UTC().Truncate(time.Second)
	const idp = "https://idp.test/entity"
	const sp = "https://sp.test/entity"
	const recipient = "https://recipient.test/sso"
	for _, tc := range []struct{ issuer, peer string }{{idp, sp}, {sp, idp}} {
		t.Run(tc.issuer, func(t *testing.T) {
			store, err := artifact.NewMemoryStore(1)
			if err != nil {
				t.Fatal(err)
			}
			key := protocol.SigningKey{Key: signer.signer}
			issuer := artifact.Issuer{EntityID: tc.issuer, EndpointIndex: 258, Store: store, ReturnEndpoint: recipient, Signing: key, SourceID: &[20]byte{81}}
			mux := http.NewServeMux()
			server := httptest.NewTLSServer(mux)
			defer server.Close()
			issuer.Endpoint = server.URL + "/ars"
			mux.HandleFunc("/status", func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("ETag", "prior")
				w.Header().Set("Last-Modified", at.Format(http.TimeFormat))
				_, err := binding.ReadSOAPRequest(r.Context(), r, binding.SOAPOptions{})
				if err != nil {
					var fault *binding.SOAPFault
					if !errors.As(err, &fault) {
						t.Error(err)
						return
					}
					envelope, err := binding.FaultSOAP(r.Context(), *fault)
					if err != nil {
						t.Error(err)
						return
					}
					if err := binding.WriteSOAPResponse(r.Context(), w, envelope); err != nil {
						t.Error(err)
					}
					return
				}
				denial, err := protocol.SignStatusResponse(r.Context(), protocol.StatusResponse{MessageHeader: protocol.MessageHeader{Issuer: tc.issuer, Destination: recipient, IssueInstant: at}, Kind: protocol.LogoutResponse, InResponseTo: "_status", Status: protocol.Status{Code: protocol.Responder, Subcodes: []string{"urn:oasis:names:tc:SAML:2.0:status:RequestDenied"}}}, key)
				if err != nil {
					t.Error(err)
					return
				}
				envelope, err := protocol.SignSOAP(r.Context(), denial, key)
				if err != nil {
					t.Error(err)
					return
				}
				if err := binding.WriteSOAPResponse(r.Context(), w, envelope); err != nil {
					t.Error(err)
				}
			})
			mux.HandleFunc("/ars", func(w http.ResponseWriter, r *http.Request) {
				m, err := binding.ReadSOAPRequest(r.Context(), r, binding.SOAPOptions{})
				if err != nil {
					t.Error(err)
					return
				}
				d, err := m.Payload(r.Context())
				if err != nil {
					t.Error(err)
					return
				}
				verified, err := protocol.VerifyArtifactResolve(r.Context(), d, []crypto.PublicKey{requester.signer.Public()}, protocol.ExchangeOptions{Issuer: tc.peer, Destination: issuer.Endpoint, At: at, Binding: metadata.SOAP})
				if err != nil {
					t.Error(err)
					return
				}
				reply, err := issuer.Respond(r.Context(), verified, at)
				if err != nil {
					t.Error(err)
					return
				}
				envelope, err := protocol.SignSOAP(r.Context(), reply, key)
				if err != nil {
					t.Error(err)
					return
				}
				if err := binding.WriteSOAPResponse(r.Context(), w, envelope); err != nil {
					t.Error(err)
				}
			})
			role := &metadata.RoleDescriptor{Endpoints: map[string][]metadata.Endpoint{metadata.ArtifactResolutionService: {{Binding: metadata.SOAP, Location: issuer.Endpoint, Indexed: true, Index: issuer.EndpointIndex}}}}
			spec := metadata.EntityDescriptor{EntityID: tc.issuer, ValidUntil: at.Add(time.Hour)}
			if tc.issuer == sp {
				role.Endpoints[metadata.AssertionConsumerService] = []metadata.Endpoint{{Binding: metadata.HTTPArtifact, Location: "https://sp.test/acs", Indexed: true}}
				spec.SP = role
			} else {
				role.Endpoints[metadata.SingleSignOnService] = []metadata.Endpoint{{Binding: metadata.HTTPArtifact, Location: "https://idp.test/sso"}}
				spec.IDP = role
			}
			md, err := metadata.Build(t.Context(), spec, at, metadata.Options{})
			if err != nil {
				t.Fatal(err)
			}
			var message *document.Document
			kind := "AuthnRequest"
			if tc.issuer == sp {
				message, err = protocol.SignAuthnRequest(t.Context(), protocol.AuthnRequest{ID: "_nested", Issuer: sp, Destination: recipient, IssueInstant: at, ACS: "https://sp.test/acs", ResponseBinding: metadata.HTTPArtifact, SOAPContext: true}, key)
			} else {
				kind = "Response"
				message, err = protocol.SignResponse(t.Context(), protocol.Response{ID: "_nested", Issuer: idp, Destination: recipient, Audience: sp, IssueInstant: at, InResponseTo: "_authn", SOAPContext: true, Assertion: protocol.AssertionData{ID: "_assertion", NameID: "reader", NotBefore: at, NotOnOrAfter: at.Add(time.Minute), AuthnInstant: at, AuthnContext: "urn:test:password"}}, key)
			}
			if err != nil {
				t.Fatal(err)
			}
			a, err := issuer.Issue(t.Context(), message, tc.peer, at, time.Minute)
			if err != nil {
				t.Fatal(err)
			}
			relay := "state+&,="
			target, err := binding.ArtifactURL(recipient, a, &relay)
			if err != nil {
				t.Fatal(err)
			}
			mux.HandleFunc("/redirect", func(w http.ResponseWriter, _ *http.Request) {
				if err := binding.WriteArtifactRedirect(w, recipient, a, &relay); err != nil {
					t.Error(err)
				}
			})
			mux.HandleFunc("/form", func(w http.ResponseWriter, _ *http.Request) {
				if err := binding.WriteArtifactPOST(w, recipient, a, &relay); err != nil {
					t.Error(err)
				}
			})
			published := write(t, filepath.Join(t.TempDir(), "metadata.xml"), xmlBytes(t, md))
			trust := write(t, filepath.Join(t.TempDir(), "trust.der"), server.Certificate().Raw)
			java(t, f, "ArtifactResolutionOracle", published, issuer.Endpoint, trust, at.Format(time.RFC3339), tc.peer, requester.private, requester.method, signer.public, tc.issuer, recipient, target, kind)
		})
	}
}
