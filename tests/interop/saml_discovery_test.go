//go:build interop

package interop_test

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"testing"

	"github.com/skarm/xmlsec/saml/binding"
)

func TestDiscoveryCookieJava(t *testing.T) {
	selected(t, "portable")
	fixture := newInteropFixture(t)
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://login.federation.test/", nil)
	r.Header.Set("Cookie", "_saml_idp=aHR0cHM6Ly9vbmUudGVzdC9pZHA%3D")
	w := httptest.NewRecorder()
	if err := binding.WriteDiscoveryCookie(w, r, "federation.test", "urn:example:two"); err != nil {
		t.Fatal(err)
	}
	wire := w.Header().Get("Set-Cookie")
	source := filepath.Join(fixture.root, "tests", "interop", "testdata", "DiscoveryCookieOracle.java")
	cookie, _ := command(t, fixture, true, nil, "java", source, wire)
	sp := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://sp.federation.test/", nil)
	sp.Header.Set("Cookie", string(cookie))
	ids, err := binding.ReadDiscoveryCookie(sp)
	if err != nil || !slices.Equal(ids, []string{"urn:example:two", "https://one.test/idp"}) {
		t.Fatalf("Java cookie: %v, %v", ids, err)
	}
}
