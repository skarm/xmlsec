package binding_test

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/skarm/xmlsec/saml/binding"
)

func TestBindingDelivery(t *testing.T) {
	const endpoint = "https://idp.test/sso?tenant=a%2Bb"
	ctx := t.Context()
	k := key(t)
	message := doc(t, strings.Replace(request, " ID=", ` Destination="`+endpoint+`" ID=`, 1))
	relay := `"><script>&+`
	for _, post := range []bool{false, true} {
		send := func(w http.ResponseWriter, target string, p binding.Kind) error {
			if post {
				return binding.WritePOSTResponse(ctx, w, target, message, p, &relay, binding.POSTLimits{})
			}
			return binding.WriteRedirect(ctx, w, target, message, p, &relay, k, options())
		}
		for _, target := range []string{"http://idp.test/sso", endpoint + "&%53AMLRequest=x", endpoint + "&SAMLEncoding=x", endpoint + "#fragment", "https://other.test/sso", endpoint + "%"} {
			w := httptest.NewRecorder()
			if send(w, target, binding.Request) == nil || len(w.Header()) != 0 || w.Body.Len() != 0 {
				t.Fatal("failed preflight", target)
			}
		}
		if send(nil, endpoint, binding.Request) == nil || send(httptest.NewRecorder(), endpoint, binding.Response) == nil {
			t.Fatal("nil writer or wrong message kind")
		}
		w := httptest.NewRecorder()
		w.Header().Set("ETag", "prior")
		w.Header().Set("Last-Modified", "prior")
		if err := send(w, endpoint, binding.Request); err != nil {
			t.Fatal(err)
		}
		if w.Header().Get("Cache-Control") != "no-cache, no-store" || w.Header().Get("Pragma") != "no-cache" || w.Header().Get("ETag") != "" || w.Header().Get("Last-Modified") != "" {
			t.Fatal(w.Header())
		}
		if post {
			if w.Code != http.StatusOK || strings.Contains(w.Body.String(), "<script>") || !strings.Contains(w.Body.String(), "&lt;script&gt;") {
				t.Fatal(w.Body.String())
			}
			continue
		}
		u, err := url.Parse(w.Header().Get("Location"))
		if err != nil || w.Code != http.StatusSeeOther || !strings.HasPrefix(u.String(), endpoint+"&SAMLRequest=") {
			t.Fatal(w.Header(), err)
		}
		got, err := binding.VerifyRedirect(ctx, u.RawQuery, k.Public(), options())
		if err != nil {
			t.Fatal(err)
		}
		if state, ok := got.RelayState(); !ok || state != relay {
			t.Fatal(state)
		}
	}
	w := httptest.NewRecorder()
	if binding.WritePOSTResponse(ctx, w, endpoint, message, binding.Request, nil, binding.POSTLimits{MaxFormBytes: 1}) == nil || len(w.Header()) != 0 || w.Body.Len() != 0 {
		t.Fatal("partial HTML")
	}
}
