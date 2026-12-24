package metadata_test

import (
	"bytes"
	"crypto"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/saml/metadata"
	"github.com/skarm/xmlsec/xmldsig"
)

func TestWellKnownMetadata(t *testing.T) {
	c := testcert.New(t)
	verifier, err := metadata.NewVerifier(metadata.Config{TrustedKeys: []crypto.PublicKey{c.RootKey.Public()}})
	if err != nil {
		t.Fatal(err)
	}
	at := testcert.Now()
	mux := http.NewServeMux()
	srv := httptest.NewTLSServer(mux)
	defer srv.Close()
	id := srv.URL + "/id"
	spec := metadata.EntityDescriptor{EntityID: id, ValidUntil: at.Add(time.Hour), CacheDuration: time.Minute, IDP: &metadata.RoleDescriptor{Endpoints: map[string][]metadata.Endpoint{metadata.SingleSignOnService: {{Location: srv.URL + "/sso", Binding: metadata.HTTPRedirect}}}}}
	doc, err := metadata.Build(t.Context(), spec, at, metadata.Options{})
	if err != nil {
		t.Fatal(err)
	}
	signed, err := metadata.Sign(t.Context(), doc, c.RootKey, c.Root.Raw, xmldsig.ECDSASHA256, at, metadata.Options{})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := signed.XML(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	var fetches, mode atomic.Int32
	mux.HandleFunc("/id", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/first", http.StatusMovedPermanently)
	})
	mux.HandleFunc("/first", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/second", http.StatusFound) })
	mux.HandleFunc("/second", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/final", http.StatusTemporaryRedirect)
	})
	mux.HandleFunc("/final", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.Header.Get("Accept") != metadata.MediaType {
			t.Error("wrong request")
		}
		fetches.Add(1)
		switch mode.Load() {
		case 1:
			w.Header().Set("Content-Type", "application/xml")
			_, _ = w.Write(raw)
			return
		case 2:
			w.Header().Set("Content-Type", metadata.MediaType)
			_, _ = w.Write(bytes.Replace(raw, []byte("/sso"), []byte("/other"), 1))
			return
		case 3:
			w.Header().Set("Content-Type", metadata.MediaType)
			_, _ = w.Write(bytes.Replace(raw, []byte("/id"), []byte("/another"), 1))
			return
		}
		if err := verifier.WriteWellKnown(r.Context(), w, id, signed, at); err != nil {
			t.Error(err)
		}
	})
	resolver := metadata.WellKnownResolver{EntityID: id, Client: srv.Client(), Verifier: verifier}
	if _, err := resolver.Lookup(t.Context(), id, at); err == nil {
		t.Fatal("unapproved redirect")
	}
	resolver.Redirects = []string{srv.URL + "/first", srv.URL + "/second", srv.URL + "/final"}
	for _, now := range []time.Time{at, at.Add(time.Minute)} {
		e, err := resolver.Lookup(t.Context(), id, now)
		if err != nil || !e.ExpiresAt().Equal(now.Add(time.Minute)) {
			t.Fatal(e, err)
		}
	}
	if fetches.Load() != 2 {
		t.Fatal("stale descriptor")
	}
	if _, err := resolver.Lookup(t.Context(), id, at.Add(time.Hour)); err == nil {
		t.Fatal("stale metadata")
	}
	if _, err := resolver.Lookup(t.Context(), srv.URL+"/other", at); err == nil {
		t.Fatal("arbitrary lookup")
	}
	rec := httptest.NewRecorder()
	if verifier.WriteWellKnown(t.Context(), rec, id, doc, at) == nil || verifier.WriteWellKnown(t.Context(), rec, id+"x", signed, at) == nil || len(rec.Header()) > 0 || rec.Body.Len() > 0 {
		t.Fatal("published unsigned or wrong entity")
	}
	for i, name := range []string{"media", "signature", "identifier"} {
		t.Run(name, func(t *testing.T) {
			mode.Store(int32(i + 1))
			if _, err := resolver.Lookup(t.Context(), id, at); err == nil {
				t.Fatal("accepted invalid descriptor")
			}
		})
	}
}
