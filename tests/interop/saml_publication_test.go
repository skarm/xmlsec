//go:build interop

package interop_test

import (
	"crypto"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/saml/metadata"
)

func TestWellKnownMetadataJava(t *testing.T) {
	selected(t, "portable")
	f := newInteropFixture(t)
	compileJava(t, f)
	dir := filepath.Join(f.root, "tests", "interop", "testdata")
	command(t, f, true, nil, "javac", "-cp", f.work, "-d", f.work, filepath.Join(dir, "AssertionURIOracle.java"), filepath.Join(dir, "PublicationOracle.java"))
	signer := generateKey(t, t.TempDir(), nameRSASHA256)
	at := time.Now().UTC().Truncate(time.Second)
	verifier, err := metadata.NewVerifier(metadata.Config{TrustedKeys: []crypto.PublicKey{signer.signer.Public()}})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	srv := httptest.NewTLSServer(mux)
	defer srv.Close()
	id := srv.URL + "/entity"
	spec := metadata.EntityDescriptor{EntityID: id, ValidUntil: at.Add(time.Hour), CacheDuration: time.Minute, SP: &metadata.RoleDescriptor{Endpoints: map[string][]metadata.Endpoint{metadata.AssertionConsumerService: {{Location: srv.URL + "/acs", Binding: metadata.HTTPPost}}}}}
	var published atomic.Pointer[document.Document]
	mux.HandleFunc("/entity", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/metadata", http.StatusFound) })
	mux.HandleFunc("/metadata", func(w http.ResponseWriter, r *http.Request) {
		if err := verifier.WriteWellKnown(r.Context(), w, id, published.Load(), at); err != nil {
			t.Error(err)
		}
	})
	trust := write(t, filepath.Join(t.TempDir(), "trust.der"), srv.Certificate().Raw)

	resolver := metadata.WellKnownResolver{EntityID: id, Client: srv.Client(), Verifier: verifier, Redirects: []string{srv.URL + "/metadata"}}
	first, next := generateKey(t, t.TempDir(), nameRSASHA256), generateKey(t, t.TempDir(), nameRSASHA256)
	for _, tc := range []struct {
		key              crypto.PublicKey
		path             string
		present, removed []byte
	}{
		{first.signer.Public(), first.public, first.cert.Raw, next.cert.Raw},
		{next.signer.Public(), next.public, next.cert.Raw, first.cert.Raw},
	} {
		spec.SP.Keys = []metadata.KeyDescriptor{{KeyValue: tc.key, Use: "signing"}}
		doc, err := metadata.Build(t.Context(), spec, at, metadata.Options{})
		if err != nil {
			t.Fatal(err)
		}
		signed, err := metadata.Sign(t.Context(), doc, signer.signer, signer.cert.Raw, signer.method, at, metadata.Options{})
		if err != nil {
			t.Fatal(err)
		}

		published.Store(signed)
		java(t, f, "PublicationOracle", id, trust, signer.public, tc.path)
		entity, err := resolver.Lookup(t.Context(), id, at)
		if err != nil {
			t.Fatal(err)
		}
		role, err := entity.Role(metadata.ServiceProvider, at)
		if err != nil {
			t.Fatal(err)
		}
		if !role.MatchesTLSKey(tc.present) || role.MatchesTLSKey(tc.removed) || len(role.SigningKeys()) != 1 || len(role.EncryptionKeys()) != 0 {
			t.Fatal("stale role keys after refresh")
		}
	}
}
