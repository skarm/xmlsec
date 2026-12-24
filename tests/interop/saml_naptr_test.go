//go:build interop

package interop_test

import (
	"context"
	"crypto"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/skarm/xmlsec/saml/metadata"
)

func TestNAPTRResolverJava(t *testing.T) {
	selected(t, "portable")
	f := newInteropFixture(t)
	compileJava(t, f)
	dir := filepath.Join(f.root, "tests", "interop", "testdata")
	command(t, f, true, nil, "javac", "-cp", f.work, "-d", f.work, filepath.Join(dir, "AssertionURIOracle.java"), filepath.Join(dir, "NAPTROracle.java"))
	signer := generateKey(t, t.TempDir(), nameRSASHA256)
	at := time.Now().UTC().Truncate(time.Second)
	const id = "https://login.example.test/group/Reader"
	doc, err := metadata.Build(t.Context(), metadata.EntityDescriptor{EntityID: id, ValidUntil: at.Add(time.Hour), IDP: &metadata.RoleDescriptor{Endpoints: map[string][]metadata.Endpoint{metadata.SingleSignOnService: {{Binding: metadata.HTTPRedirect, Location: "https://login.example.test/sso"}}}}}, at, metadata.Options{})
	if err != nil {
		t.Fatal(err)
	}
	group := append([]byte(`<md:EntitiesDescriptor xmlns:md="`+metadata.Namespace+`" ID="_root">`), xmlBytes(t, doc)...)
	group = append(group, `</md:EntitiesDescriptor>`...)
	signed, err := metadata.Sign(t.Context(), xmlDoc(t, group), signer.signer, signer.cert.Raw, signer.method, at, metadata.Options{})
	if err != nil {
		t.Fatal(err)
	}
	raw := xmlBytes(t, signed)
	mux := http.NewServeMux()
	mux.HandleFunc("/metadata/Reader", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", metadata.MediaType)
		_, _ = w.Write(raw)
	})
	srv := httptest.NewTLSServer(mux)
	defer srv.Close()
	path := filepath.Join(dir, "naptr.tsv")
	trust := write(t, filepath.Join(f.work, "tls.der"), srv.Certificate().Raw)
	java(t, f, "NAPTROracle", path, id, srv.URL, trust, signer.public)
	zones := map[string][]metadata.NAPTR{}
	for _, line := range strings.Split(strings.TrimSpace(string(read(t, path))), "\n") {
		var rr metadata.NAPTR
		var owner string
		if _, err := fmt.Sscan(strings.ReplaceAll(line, "ORIGIN", srv.URL), &owner, &rr.Order, &rr.Preference, &rr.Flags, &rr.Service, &rr.Regexp, &rr.Replacement); err != nil {
			t.Fatal(err)
		}
		if rr.Flags == "-" {
			rr.Flags, rr.Service, rr.Regexp = "", "", ""
		}
		zones[owner] = append(zones[owner], rr)
	}
	verifier, err := metadata.NewVerifier(metadata.Config{TrustedKeys: []crypto.PublicKey{signer.signer.Public()}})
	if err != nil {
		t.Fatal(err)
	}
	resolver := metadata.NAPTRResolver{EntityID: id, Role: metadata.IdentityProvider, Verifier: verifier, Client: srv.Client(), Locations: []string{srv.URL + "/metadata/Reader"}, Source: func(_ context.Context, name string) ([]metadata.NAPTR, bool, error) {
		// Simulate the output of a trusted DNSSEC validating resolver.
		return zones[name], true, nil
	}}
	entity, err := resolver.Lookup(t.Context(), id, at)
	if err != nil || entity.ID() != id {
		t.Fatal(err)
	}
	resolver.NameID = "Reader@example.test"
	principal, err := resolver.Lookup(t.Context(), id, at)
	if err != nil || principal.ID() != id {
		t.Fatal("NameID-selected metadata", err)
	}
	resolver.NameID = ""
	resolver.Locations = append(resolver.Locations, srv.URL+"/service.wsdl")
	wsdl, grouped, err := resolver.ServiceLocation(t.Context(), "si:foo", true)
	if err != nil || grouped || wsdl != srv.URL+"/service.wsdl" {
		t.Fatal("WSDL service", err)
	}
	resolver.Locations = []string{srv.URL + "/other"}
	if _, err := resolver.Lookup(t.Context(), id, at); err == nil {
		t.Fatal("unapproved publication URL")
	}
}
