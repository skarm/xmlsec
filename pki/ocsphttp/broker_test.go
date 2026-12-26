package ocsphttp_test

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"testing"
	"testing/synctest"
	"time"

	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/pki"
	"github.com/skarm/xmlsec/pki/ocsphttp"
)

func brokerResponder(t *testing.T, lookup func(context.Context)) (*ocsphttp.Responder, []byte) {
	t.Helper()
	target, msg, chain := fixture(t, pki.OCSPRequestOptions{})
	r, err := ocsphttp.NewResponder(responderConfig(chain, func(ctx context.Context, _ pki.OCSPCertID) (pki.OCSPResponseEntry, error) {
		lookup(ctx)
		return entry(target, pki.OCSPGood, testcert.Now()), nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	return r, msg.DER()
}

func brokerRequest(ctx context.Context, handler http.Handler, addr string, der []byte) *httptest.ResponseRecorder {
	req := post(ctx, der)
	req.RemoteAddr = addr
	req.Header.Set("X-Forwarded-For", "192.0.2.77")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func TestBrokerProcesses(t *testing.T) {
	const env = "XMLSEC_TEST_BROKER"
	address := os.Getenv(env)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	dial := func(ctx context.Context) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, "tcp", address)
	}

	if address != "" {
		r, der := brokerResponder(t, func(context.Context) { os.Exit(17) })
		h, err := ocsphttp.LimitWithBroker(r, dial, 10*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		brokerRequest(ctx, h, "192.0.2.1:8000", der)
		t.Fatal("child did not reach status source")
	}

	ln, err := new(net.ListenConfig).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	address = ln.Addr().String()
	b, err := ocsphttp.NewRequestBudget(ocsphttp.RequestLimits{
		Window: time.Minute, MaxRequests: 3, MaxConcurrent: 1, MaxPerIP: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	released := make(chan struct{})
	go func() {
		first, err := ln.Accept()
		if err != nil {
			return
		}
		b.ServeAdmission(first, 15*time.Second)
		close(released)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go b.ServeAdmission(c, 15*time.Second)
		}
	}()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestBrokerProcesses$")
	cmd.Env = append(os.Environ(), env+"="+address)
	if out, err := cmd.CombinedOutput(); err == nil || cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != 17 {
		t.Fatalf("child: %v %s", err, out)
	}
	select {
	case <-released:
	case <-ctx.Done():
		t.Fatal("slot not released on worker crash")
	}

	entered := make(chan struct{})
	resume := make(chan struct{})
	r, der := brokerResponder(t, func(ctx context.Context) {
		select {
		case <-entered:
			return
		default:
			close(entered)
		}
		select {
		case <-ctx.Done():
		case <-resume:
		}
	})
	h, err := ocsphttp.LimitWithBroker(r, dial, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	check := func(addr string, want int) {
		t.Helper()
		rec := brokerRequest(ctx, h, addr, der)
		if rec.Code != want || rec.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s: %d %v want %d", addr, rec.Code, rec.Header(), want)
		}
	}
	check("[::ffff:192.0.2.1]:9000", http.StatusTooManyRequests)
	check("bad", http.StatusBadRequest)
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- brokerRequest(ctx, h, "192.0.2.2:3000", der) }()
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal("not admitted")
	}
	check("192.0.2.3:3001", http.StatusServiceUnavailable)
	close(resume)
	if rec := <-done; rec.Code != http.StatusOK || rec.Body.Len() == 0 {
		t.Fatalf("response: %v", rec)
	}
	if rec := brokerRequest(ctx, h, "192.0.2.3:3001", der); rec.Code != http.StatusOK {
		t.Fatal(rec.Code)
	}
	check("192.0.2.4:3001", http.StatusTooManyRequests)
	if got := b.Stats(); got != (ocsphttp.RequestStats{Accepted: 3, RateLimited: 2, Busy: 1}) {
		t.Fatalf("stats: %+v", got)
	}
	ln.Close()
	check("192.0.2.3:3001", http.StatusServiceUnavailable)
}

func TestBrokerDisconnect(t *testing.T) {
	b, err := ocsphttp.NewRequestBudget(ocsphttp.RequestLimits{
		Window: time.Minute, MaxRequests: 10, MaxConcurrent: 1, MaxPerIP: 10,
	})
	if err != nil {
		t.Fatal(err)
	}
	entered := make(chan struct{})
	r, der := brokerResponder(t, func(ctx context.Context) {
		close(entered)
		<-ctx.Done()
	})
	client, server := net.Pipe()
	go b.ServeAdmission(server, 10*time.Second)
	dial := func(context.Context) (net.Conn, error) { return client, nil }
	h, err := ocsphttp.LimitWithBroker(r, dial, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- brokerRequest(t.Context(), h, "192.0.2.1:8000", der) }()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("worker never started")
	}
	other, err := b.Limit(r)
	if err != nil {
		t.Fatal(err)
	}
	if rec := brokerRequest(t.Context(), other, "192.0.2.2:9000", der); rec.Code != http.StatusServiceUnavailable {
		t.Fatal(rec.Code)
	}
	server.Close()
	select {
	case rec := <-done:
		if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("unexpected response: %v", rec)
		}
	case <-time.After(time.Second):
		t.Fatal("connection loss did not cancel status lookup")
	}
	if _, err := ocsphttp.LimitWithBroker(r, dial, 0); !errors.Is(err, pki.ErrPolicy) {
		t.Fatal(err)
	}
}

func TestBrokerTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b, err := ocsphttp.NewRequestBudget(ocsphttp.RequestLimits{
			Window: time.Minute, MaxRequests: 10, MaxConcurrent: 1, MaxPerIP: 10,
		})
		if err != nil {
			t.Fatal(err)
		}
		r, der := brokerResponder(t, func(ctx context.Context) { <-ctx.Done() })
		h, err := ocsphttp.LimitWithBroker(r, func(context.Context) (net.Conn, error) {
			client, server := net.Pipe()
			go b.ServeAdmission(server, time.Second)
			return client, nil
		}, 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		rec := brokerRequest(t.Context(), h, "[2001:db8::1]:8000", der)
		synctest.Wait()
		if time.Since(start) != time.Second || rec.Code != http.StatusServiceUnavailable || b.Stats() != (ocsphttp.RequestStats{Accepted: 1}) {
			t.Fatalf("timeout %v response %d stats %+v", time.Since(start), rec.Code, b.Stats())
		}
	})
}

func TestBrokerMissingConfirmation(t *testing.T) {
	r, der := brokerResponder(t, func(context.Context) {})
	h, err := ocsphttp.LimitWithBroker(r, func(context.Context) (net.Conn, error) {
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			var frame [17]byte
			if _, err := io.ReadFull(server, frame[:]); err != nil {
				return
			}
			server.Write([]byte{'G'})
			server.Read(frame[:1])
		}()
		return client, nil
	}, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	rec := brokerRequest(t.Context(), h, "192.0.2.1:8000", der)
	if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("ETag") != "" {
		t.Fatalf("unexpected response: %v", rec)
	}
}
