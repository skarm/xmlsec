package ocsphttp_test

import (
	"bytes"
	"context"
	"crypto/fips140"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/pki"
	"github.com/skarm/xmlsec/pki/ocsphttp"
)

func TestStapleRefresher(t *testing.T) {
	if fips140.Enabled() {
		t.Skip("RFC 9919 responder ID requires SHA-1")
	}
	synctest.Test(t, func(t *testing.T) {
		chain := testcert.New(t)
		template := *chain.Leaf
		template.DNSNames = []string{"server.test"}
		template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		leaf := testcert.Issue(t, &template, chain.Root, template.PublicKey, chain.RootKey)
		target := pki.OCSPTarget{CertificateDER: leaf.Raw, IssuerDER: chain.Root.Raw}
		msg := createRequest(t, target, pki.OCSPRequestOptions{})
		roots := x509.NewCertPool()
		roots.AddCert(chain.Root)
		cert := tls.Certificate{Certificate: [][]byte{target.CertificateDER}, PrivateKey: chain.LeafKey}
		at := testcert.Now()
		now := at
		var instant atomic.Int64
		instant.Store(now.Unix())
		clock := func() time.Time { return time.Unix(instant.Load(), 0) }
		sign := func(status pki.OCSPStatus, when time.Time) []byte {
			return signedResponse(t, msg, chain, entry(target, status, when), when, pki.OCSPRFC9919)
		}
		good := sign(pki.OCSPGood, at)
		raw := good
		var calls atomic.Int32
		responses := make(chan []byte, 1)
		responses <- raw
		client := newClient(t, roundTripFunc(func(req *http.Request) (*http.Response, error) {
			calls.Add(1)
			raw := <-responses
			if req.Header.Get("Cache-Control") != "no-cache" {
				t.Error("refresh without revalidation")
			}
			if raw == nil {
				<-req.Context().Done()
				return nil, req.Context().Err()
			}
			if len(raw) == 0 {
				return nil, errors.New("offline")
			}
			resp := responseBody(raw)
			resp.Header.Set("Cache-Control", "max-age=3600")
			return resp, nil
		}), pki.OCSPRFC9919, clock)
		policy := ocsphttp.StaplePolicy{Now: clock}
		policy.Options.MaxAge = 30 * time.Minute
		r, err := ocsphttp.NewStapleRefresher(client, cert, target.IssuerDER, policy, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		server := &tls.Config{GetCertificate: r.GetCertificate}
		check := func(want error) {
			t.Helper()
			instant.Store(now.Unix())
			serverConn, clientConn := net.Pipe()
			defer serverConn.Close()
			defer clientConn.Close()
			done := make(chan error, 1)
			go func() { done <- tls.Server(serverConn, server).HandshakeContext(t.Context()) }()
			conn := tls.Client(clientConn, &tls.Config{RootCAs: roots, Time: clock, ServerName: "server.test"})
			clientErr := conn.HandshakeContext(t.Context())
			clientConn.Close()
			serverErr := <-done
			if !errors.Is(serverErr, want) || (clientErr == nil) != (want == nil) {
				t.Fatalf("client=%v server=%v want=%v", clientErr, serverErr, want)
			}
			if want == nil && !bytes.Equal(conn.ConnectionState().OCSPResponse, raw) {
				t.Fatal("wrong response served")
			}
		}
		check(pki.ErrUnavailable)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- r.Run(ctx) }()
		synctest.Wait()
		if !errors.Is(r.Run(ctx), pki.ErrPolicy) {
			t.Fatal("second Run accepted")
		}
		check(nil)
		time.Sleep(time.Second - time.Nanosecond)
		synctest.Wait()
		if calls.Load() != 1 {
			t.Fatalf("requests before interval: %d", calls.Load())
		}
		advance := func(next []byte, want error) {
			t.Helper()
			before := calls.Load()
			raw = next
			instant.Store(now.Unix())
			responses <- raw
			time.Sleep(time.Second)
			synctest.Wait()
			if calls.Load() != before+1 || !errors.Is(r.LastError(), want) {
				t.Fatalf("calls=%d after %d error=%v want=%v", calls.Load(), before, r.LastError(), want)
			}
			check(want)
		}
		advance(sign(pki.OCSPRevoked, at), pki.ErrRevoked)
		advance(good, pki.ErrUnavailable)
		now = at.Add(time.Minute)
		advance(signedResponse(t, msg, chain, entry(target, pki.OCSPGood, at), now, pki.OCSPRFC9919), pki.ErrUnavailable)
		advance(sign(pki.OCSPGood, now), nil)
		advance(sign(pki.OCSPUnknown, now), pki.ErrUnavailable)
		advance(good, pki.ErrUnavailable)
		now = at.Add(2 * time.Minute)
		fresh := sign(pki.OCSPGood, now)
		advance(fresh, nil)
		tampered := bytes.Clone(fresh)
		tampered[len(tampered)-1] ^= 1
		advance(tampered, pki.ErrEvidence)
		advance(fresh, nil)
		advance([]byte{}, ocsphttp.ErrHTTP)
		advance(good, pki.ErrUnavailable)
		advance(fresh, nil)
		now = at.Add(time.Minute)
		check(pki.ErrUnavailable)
		now = at.Add(2 * time.Minute)
		check(pki.ErrUnavailable)
		advance(fresh, nil)
		// Entries are signed with thisUpdate one minute before issuance.
		now = now.Add(29 * time.Minute)
		check(nil)
		now = now.Add(time.Second)
		check(pki.ErrUnavailable)
		if !errors.Is(r.LastError(), pki.ErrUnavailable) {
			t.Fatalf("expired MaxAge remained published: %v", r.LastError())
		}
		advance(sign(pki.OCSPGood, now), nil)
		now = now.Add(time.Hour)
		check(pki.ErrOCSPExpired)
		advance(fresh, pki.ErrOCSPExpired)
		advance(sign(pki.OCSPGood, now), nil)
		before := calls.Load()
		responses <- nil
		time.Sleep(time.Second)
		synctest.Wait()
		check(nil)
		if calls.Load() != before+1 {
			t.Fatal("expected one in-flight request")
		}
		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
		check(context.Canceled)
	})
}

func TestStapleRefresherConfig(t *testing.T) {
	target, _, _ := fixture(t, pki.OCSPRequestOptions{})
	cert := tls.Certificate{Certificate: [][]byte{target.CertificateDER}}
	client := newClient(t, nil, pki.OCSPRFC9919, nil)
	legacy := newClient(t, nil, pki.OCSPRFC6960, nil)
	for _, tc := range []struct {
		client   *ocsphttp.Client
		interval time.Duration
		opts     pki.OCSPBatchVerifyOptions
	}{
		{legacy, time.Second, pki.OCSPBatchVerifyOptions{}},
		{client, time.Second - time.Nanosecond, pki.OCSPBatchVerifyOptions{}},
		{client, time.Second, pki.OCSPBatchVerifyOptions{RequireNonce: true}},
		{client, time.Second, pki.OCSPBatchVerifyOptions{OCSPOptions: pki.OCSPOptions{ClockSkew: time.Second}}},
	} {
		if _, err := ocsphttp.NewStapleRefresher(tc.client, cert, target.IssuerDER, ocsphttp.StaplePolicy{Options: tc.opts}, tc.interval); !errors.Is(err, pki.ErrPolicy) {
			t.Fatalf("invalid configuration: %v", err)
		}
	}
}
