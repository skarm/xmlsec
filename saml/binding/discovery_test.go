package binding_test

import (
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/skarm/xmlsec/saml/binding"
)

func TestDiscoveryCookie(t *testing.T) {
	t.Parallel()
	if binding.DiscoveryProfile != "urn:oasis:names:tc:SAML:2.0:profiles:SSO:idp-discovery" {
		t.Fatal("incorrect discovery profile")
	}

	const service = "https://login.federation.test/idp"
	const domain = "federation.test"
	const first = "https://one.test/idp"
	const second = "https://two.test/idp"
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, service, nil)
	if ids, err := binding.ReadDiscoveryCookie(r); err != nil || ids != nil {
		t.Fatalf("missing: %v, %v", ids, err)
	}
	for _, id := range []string{first, second, first} {
		w := httptest.NewRecorder()
		if err := binding.WriteDiscoveryCookie(w, r, domain, id); err != nil {
			t.Fatal(err)
		}
		cookie := w.Header().Get("Set-Cookie")
		if !strings.HasSuffix(cookie, "; Path=/; Domain=.federation.test; Secure; HttpOnly") {
			t.Fatalf("cookie scope: %s", cookie)
		}
		pair, _, _ := strings.Cut(cookie, ";")
		r.Header.Set("Cookie", "other=1; "+pair)
	}
	ids, err := binding.ReadDiscoveryCookie(r)
	if err != nil || !slices.Equal(ids, []string{second, first}) {
		t.Fatalf("order: %v, %v", ids, err)
	}
}

func TestDiscoveryCookieLimits(t *testing.T) {
	t.Parallel()
	const service = "https://login.federation.test/idp"
	const domain = "federation.test"
	const id = "https://one.test/idp"
	encoded := base64.StdEncoding.EncodeToString([]byte(id))
	for _, value := range []string{"", "%zz", "AA==", encoded + "%0D", encoded + "%20%20" + encoded, "TR==", strings.Repeat("X", 4097), encoded + "; _saml_idp=" + encoded} {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, service, nil)
		r.Header.Set("Cookie", "_saml_idp="+value)
		if ids, err := binding.ReadDiscoveryCookie(r); ids != nil || !errors.Is(err, binding.ErrBinding) {
			t.Fatalf("malformed cookie: %v, %v", ids, err)
		}
	}
	for _, tc := range []struct{ endpoint, domain, id string }{
		{"http://login.federation.test", domain, id},
		{service, "elsewhere.test", id},
		{service, ".federation.test", id},
		{service, "federation.test\r\nX: bad", id},
		{service, domain, "relative"},
		{service, domain, "urn:" + strings.Repeat("x", 1021)},
		{"https://127.0.0.1", "127.0.0.1", id},
	} {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, tc.endpoint, nil)
		w := httptest.NewRecorder()
		if err := binding.WriteDiscoveryCookie(w, r, tc.domain, tc.id); !errors.Is(err, binding.ErrBinding) || w.Header().Get("Set-Cookie") != "" {
			t.Fatalf("unexpected cookie: %v, %v", w.Header(), err)
		}
	}
}
