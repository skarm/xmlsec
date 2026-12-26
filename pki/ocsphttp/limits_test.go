package ocsphttp_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/pki"
	"github.com/skarm/xmlsec/pki/ocsphttp"
)

func TestResponderLimits(t *testing.T) {
	t.Run("private", func(t *testing.T) { checkResponderLimits(t, false) })
	t.Run("shared", func(t *testing.T) { checkResponderLimits(t, true) })
}

func checkResponderLimits(t *testing.T, shared bool) {
	target, msg, chain := fixture(t, pki.OCSPRequestOptions{})
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	responder, err := ocsphttp.NewResponder(responderConfig(chain, func(ctx context.Context, _ pki.OCSPCertID) (pki.OCSPResponseEntry, error) {
		select {
		case entered <- struct{}{}:
		default:
		}
		select {
		case <-release:
		case <-ctx.Done():
			return pki.OCSPResponseEntry{}, ctx.Err()
		}
		return entry(target, pki.OCSPGood, testcert.Now()), nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	now := testcert.Now()
	limits := ocsphttp.RequestLimits{Window: time.Minute, MaxRequests: 2, MaxPerIP: 1, MaxConcurrent: 1, Now: func() time.Time { return now }}
	if _, err := ocsphttp.LimitResponder(responder, ocsphttp.RequestLimits{}); !errors.Is(err, pki.ErrPolicy) {
		t.Fatal(err)
	}
	handler, err := ocsphttp.LimitResponder(responder, limits)
	if err != nil {
		t.Fatal(err)
	}
	other := handler
	if shared {
		budget, err := ocsphttp.NewRequestBudget(limits)
		if err != nil {
			t.Fatal(err)
		}
		for _, invalid := range []*ocsphttp.RequestBudget{nil, {}} {
			if _, err := invalid.Limit(responder); !errors.Is(err, pki.ErrPolicy) {
				t.Fatal(err)
			}
		}
		for _, invalid := range []*ocsphttp.Responder{nil, {}} {
			if _, err := budget.Limit(invalid); !errors.Is(err, pki.ErrPolicy) {
				t.Fatal(err)
			}
		}
		second, err := ocsphttp.NewResponder(responderConfig(chain, func(context.Context, pki.OCSPCertID) (pki.OCSPResponseEntry, error) {
			return entry(target, pki.OCSPGood, testcert.Now()), nil
		}))
		if err != nil {
			t.Fatal(err)
		}
		handler, err = budget.Limit(responder)
		if err != nil {
			t.Fatal(err)
		}
		other, err = budget.Limit(second)
		if err != nil {
			t.Fatal(err)
		}
	}
	send := func(h *ocsphttp.LimitedResponder, addr string) *httptest.ResponseRecorder {
		req := post(t.Context(), msg.DER())
		req.RemoteAddr = addr
		req.Header.Set("X-Forwarded-For", "192.0.2.90")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	check := func(addr string, want int) {
		t.Helper()
		rec := send(other, addr)
		if rec.Code != want || want != 200 && rec.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s: %d %v want %d", addr, rec.Code, rec.Header(), want)
		}
	}
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- send(handler, "192.0.2.1:1000") }()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("not admitted")
	}
	check("192.0.2.2:3000", http.StatusServiceUnavailable)
	if handler.Stats().InFlight != 1 {
		t.Fatal(handler.Stats())
	}
	close(release)
	if rec := <-done; rec.Code != http.StatusOK {
		t.Fatal(rec.Code)
	}
	now = now.Add(-time.Hour)
	check("[::ffff:192.0.2.1]:2000", http.StatusTooManyRequests)
	check("bad", http.StatusBadRequest)
	check("192.0.2.2:3000", http.StatusOK)
	check("[2001:db8::3]:1234", http.StatusTooManyRequests)
	now = testcert.Now().Add(time.Minute)
	check("192.0.2.1:3000", http.StatusOK)
	want := ocsphttp.RequestStats{Accepted: 3, RateLimited: 2, Busy: 1, InvalidPeer: 1}
	if got := handler.Stats(); got != want || other.Stats() != want {
		t.Fatalf("stats %+v want %+v", got, want)
	}
}
