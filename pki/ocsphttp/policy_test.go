package ocsphttp_test

import (
	"bytes"
	"context"
	"crypto/fips140"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/pki"
	"github.com/skarm/xmlsec/pki/ocsphttp"
)

func TestResponderPrivateCacheAndConditionalGET(t *testing.T) {
	target, msg, chain := fixture(t, pki.OCSPRequestOptions{})
	wireURL := endpoint + "/" + url.QueryEscape(base64.StdEncoding.EncodeToString(msg.DER()))
	now := testcert.Now()

	for _, tc := range []struct {
		name        string
		header      string
		value       string
		private     bool
		unscheduled bool
	}{
		{name: "Authorization", header: "Authorization", value: "Bearer testing"},
		{name: "Cookie", header: "Cookie", value: "session=testing"},
		{name: "External authentication", private: true},
		{name: "Immediate revalidation", unscheduled: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := responderConfig(chain, func(context.Context, pki.OCSPCertID) (pki.OCSPResponseEntry, error) {
				status := entry(target, pki.OCSPGood, now)
				if tc.unscheduled {
					status.NextUpdate = time.Time{}
				}

				return status, nil
			})
			cfg.PrivateCache = tc.private

			handler, err := ocsphttp.NewResponder(cfg)
			if err != nil {
				t.Fatal(err)
			}

			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, wireURL, nil)
			if tc.header != "" {
				req.Header.Set(tc.header, tc.value)
			}

			req.Header.Set("If-None-Match", "*")

			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)

			want := "max-age=3599, private, no-transform, must-revalidate"
			if tc.unscheduled {
				want = "max-age=0, private, no-transform, must-revalidate"
			}

			if rec.Code != http.StatusNotModified || rec.Header().Get("Cache-Control") != want || rec.Body.Len() != 0 {
				t.Fatalf("private conditional GET = %d, %v, %x", rec.Code, rec.Header(), rec.Body.Bytes())
			}
		})
	}
}

func TestResponderFreshnessBoundaries(t *testing.T) {
	target, msg, chain := fixture(t, pki.OCSPRequestOptions{})
	at := testcert.Now()

	for _, tc := range []struct {
		name    string
		profile pki.OCSPProfile
		delta   time.Duration
		fresh   bool
	}{
		{name: "general before", delta: -time.Nanosecond, fresh: true},
		{name: "general equality"},
		{name: "lightweight equality", profile: pki.OCSPRFC9919, fresh: true},
		{name: "lightweight fraction after", profile: pki.OCSPRFC9919, delta: time.Nanosecond},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.profile == pki.OCSPRFC9919 && tc.fresh && fips140.Enabled() {
				t.Skip("RFC 9919 responder byKey uses SHA-1")
			}

			cfg := responderConfig(chain, func(context.Context, pki.OCSPCertID) (pki.OCSPResponseEntry, error) {
				status := entry(target, pki.OCSPGood, at)
				status.NextUpdate = at
				return status, nil
			})
			cfg.Now, cfg.Profile = func() time.Time { return at.Add(tc.delta) }, tc.profile

			handler, err := ocsphttp.NewResponder(cfg)
			if err != nil {
				t.Fatal(err)
			}

			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, post(t.Context(), msg.DER()))

			got, err := pki.VerifyOCSPBatch(t.Context(), msg, rec.Body.Bytes(), []pki.OCSPTarget{target},
				at.Add(tc.delta), pki.OCSPBatchVerifyOptions{Profile: tc.profile})
			if tc.fresh {
				if err != nil || len(got) != 1 || got[0].Report().Status != pki.OCSPGood {
					t.Fatalf("fresh response = %+v, %v", got, err)
				}
			} else if got != nil || !errors.Is(err, pki.OCSPTryLater) {
				t.Fatalf("stale response = %+v, %v", got, err)
			}
		})
	}
}

func TestClientExpectedResponder(t *testing.T) {
	target, msg, chain := fixture(t, pki.OCSPRequestOptions{})
	now := testcert.Now()
	status := entry(target, pki.OCSPGood, now)
	response := signedResponse(t, msg, chain, status, now, pki.OCSPRFC6960)
	delegated, err := pki.CreateOCSPBatchResponse(t.Context(), msg, []pki.OCSPResponseEntry{status},
		chain.Responder.Raw, chain.ResponderKey, pki.OCSPBatchResponseOptions{ProducedAt: now})
	if err != nil {
		t.Fatal(err)
	}

	pin := bytes.Clone(chain.Responder.Raw)
	calls := 0
	client, err := ocsphttp.NewClient(ocsphttp.ClientConfig{
		Endpoint: endpoint, Now: testcert.Now, ExpectedResponderCertificateDER: pin,
		HTTPClient: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			calls++
			return responseBody(response), nil
		})},
	})
	if err != nil {
		t.Fatal(err)
	}

	clear(pin)

	targets := []pki.OCSPTarget{target}
	if got, err := client.Fetch(t.Context(), msg, targets, now, pki.OCSPBatchVerifyOptions{}); got != nil || err == nil {
		t.Fatalf("unintended but otherwise authorized signer = %+v, %v", got, err)
	}

	response = delegated
	for i := range 2 {
		got, err := client.Fetch(t.Context(), msg, targets, now, pki.OCSPBatchVerifyOptions{})
		if err != nil || got.Cached != (i == 1) || !bytes.Equal(got.Results[0].ResponderDER(), chain.Responder.Raw) {
			t.Fatalf("intended signer = %+v, %v", got, err)
		}
	}

	conflict := pki.OCSPBatchVerifyOptions{ExpectedResponderCertificateDER: chain.Root.Raw}
	if got, err := client.Fetch(t.Context(), msg, targets, now, conflict); got != nil || !errors.Is(err, pki.ErrPolicy) || calls != 2 {
		t.Fatalf("conflicting signer = %+v, %v, %d network calls", got, err, calls)
	}

	invalid := pki.OCSPBatchVerifyOptions{OCSPOptions: pki.OCSPOptions{MaxAge: -time.Second}}
	if got, err := client.Fetch(t.Context(), msg, targets, now, invalid); got != nil || !errors.Is(err, pki.ErrPolicy) || calls != 2 {
		t.Fatalf("invalid local policy = %+v, %v, %d network calls", got, err, calls)
	}
}

func TestClientCacheHTTPFreshnessAndVary(t *testing.T) {
	target, msg, chain := fixture(t, pki.OCSPRequestOptions{})
	now := testcert.Now()
	raw := signedResponse(t, msg, chain, entry(target, pki.OCSPGood, now), now, pki.OCSPRFC6960)

	for _, tc := range []struct {
		name    string
		expires string
		age     string
		control string
		vary    string
		cache   bool
	}{
		{name: "signed freshness fallback", cache: true},
		{name: "expires invalid", expires: "0"},
		{name: "expires past", expires: now.Add(-time.Second).Format(http.TimeFormat)},
		{name: "expires already aged", expires: now.Add(time.Second).Format(http.TimeFormat), age: "1"},
		{name: "max-age takes precedence", expires: "0", control: "max-age=120", cache: true},
		{name: "named vary", vary: "Accept"},
		{name: "wildcard vary", vary: "*"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := newClient(t, roundTripFunc(func(*http.Request) (*http.Response, error) {
				res := responseBody(raw)
				for key, value := range map[string]string{
					"Expires": tc.expires, "Age": tc.age, "Cache-Control": tc.control, "Vary": tc.vary,
				} {
					if value != "" {
						res.Header.Set(key, value)
					}
				}

				res.Header.Set("Date", now.Format(http.TimeFormat))
				return res, nil
			}), pki.OCSPRFC6960, testcert.Now)
			for i := range 2 {
				got, err := client.Fetch(t.Context(), msg, []pki.OCSPTarget{target}, now, pki.OCSPBatchVerifyOptions{})
				if err != nil || got.Cached != (i == 1 && tc.cache) {
					t.Fatalf("fetch %d = %+v, %v", i, got, err)
				}
			}
		})
	}
}

func TestClientUncacheableRefreshDiscardsPrior(t *testing.T) {
	target, msg, chain := fixture(t, pki.OCSPRequestOptions{})
	now := testcert.Now()
	status := entry(target, pki.OCSPGood, now)
	issuer := signedResponse(t, msg, chain, status, now, pki.OCSPRFC6960)
	delegated, err := pki.CreateOCSPBatchResponse(t.Context(), msg, []pki.OCSPResponseEntry{status},
		chain.Responder.Raw, chain.ResponderKey, pki.OCSPBatchResponseOptions{ProducedAt: now})
	if err != nil {
		t.Fatal(err)
	}

	calls := 0
	client := newClient(t, roundTripFunc(func(*http.Request) (*http.Response, error) {
		calls++
		if calls == 2 {
			res := responseBody(delegated)
			res.Header.Set("Cache-Control", "no-store")
			return res, nil
		}

		return responseBody(issuer), nil
	}), pki.OCSPRFC6960, testcert.Now)
	targets := []pki.OCSPTarget{target}

	if got, err := client.Fetch(t.Context(), msg, targets, now, pki.OCSPBatchVerifyOptions{}); err != nil || got.Cached {
		t.Fatalf("issuer response = %+v, %v", got, err)
	}

	pinned := pki.OCSPBatchVerifyOptions{ExpectedResponderCertificateDER: chain.Responder.Raw}
	if got, err := client.Fetch(t.Context(), msg, targets, now, pinned); err != nil || got.Cached {
		t.Fatalf("uncacheable delegated response = %+v, %v", got, err)
	}

	got, err := client.Fetch(t.Context(), msg, targets, now, pki.OCSPBatchVerifyOptions{})
	if err != nil || got.Cached || calls != 3 {
		t.Fatalf("stale cache entry survived refresh: %+v, %v, %d network calls", got, err, calls)
	}
}

func TestNewRequestRejectsLegacyShortNonce(t *testing.T) {
	_, validRequest, _ := fixture(t, pki.OCSPRequestOptions{Nonce: []byte(strings.Repeat("x", 32))})
	short, err := pki.ParseOCSPRequestMessage(requestWithNonce(t, validRequest, []byte{0x01}))
	if err != nil {
		t.Fatalf("legacy inbound request rejected: %v", err)
	}

	if req, err := ocsphttp.NewRequest(t.Context(), endpoint, short, pki.OCSPRFC6960); req != nil || !errors.Is(err, pki.ErrPolicy) {
		t.Fatalf("legacy outbound request = %v, %v", req, err)
	}
}
