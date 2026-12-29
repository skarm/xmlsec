package ocsphttp_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/pki"
	"github.com/skarm/xmlsec/pki/ocsphttp"
)

// Each owner has an independent trust root and separate server and client
// certificates. Only the worker certificate is trusted on the private listener.
func brokerTLS(t *testing.T, b *ocsphttp.RequestBudget) ocsphttp.BrokerDial {
	t.Helper()
	c := testcert.New(t)
	server := *c.Leaf
	server.DNSNames = []string{"owner.test"}
	server.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	sc := testcert.Issue(t, &server, c.Root, c.LeafKey.Public(), c.RootKey)
	client := *c.Responder
	client.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	cc := testcert.Issue(t, &client, c.Root, c.ResponderKey.Public(), c.RootKey)
	roots := x509.NewCertPool()
	roots.AddCert(c.Root)

	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Time: testcert.Now, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if !cs.PeerCertificates[0].Equal(cc) {
				return pki.ErrPolicy
			}
			return nil
		},
		Certificates: []tls.Certificate{{Certificate: [][]byte{sc.Raw}, PrivateKey: c.LeafKey}},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			conn, e := l.Accept()
			if e != nil {
				return
			}
			go b.ServeAdmission(conn, 10*time.Second)
		}
	}()
	dialer := &tls.Dialer{Config: &tls.Config{Time: testcert.Now, RootCAs: roots, ServerName: "owner.test", Certificates: []tls.Certificate{{Certificate: [][]byte{cc.Raw}, PrivateKey: c.ResponderKey}}}}
	return func(ctx context.Context) (net.Conn, error) { return dialer.DialContext(ctx, "tcp", l.Addr().String()) }
}

func TestBrokerSetTLS(t *testing.T) {
	limits := ocsphttp.RequestLimits{Window: time.Minute, MaxRequests: 10, MaxPerIP: 1, MaxConcurrent: 1}
	first, err := ocsphttp.NewRequestBudget(limits)
	if err != nil {
		t.Fatal(err)
	}
	second, err := ocsphttp.NewRequestBudget(limits)
	if err != nil {
		t.Fatal(err)
	}
	dials := []ocsphttp.BrokerDial{brokerTLS(t, first), brokerTLS(t, second)}
	var lookups atomic.Int32
	r, der := brokerResponder(t, func(context.Context) { lookups.Add(1) })
	worker := func(dials []ocsphttp.BrokerDial) http.Handler {
		t.Helper()
		h, err := ocsphttp.LimitWithBrokers(r, dials, 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	check := func(h http.Handler, addr string, want int) {
		t.Helper()
		res := brokerRequest(t.Context(), h, addr, der)
		if res.Code != want || want != http.StatusOK && res.Header().Get("Cache-Control") != "no-store" {
			t.Fatal(addr, res.Code, res.Header())
		}
	}
	a, b := worker(dials), worker(dials)
	check(a, "192.0.2.1:8000", http.StatusOK)
	check(b, "[::ffff:192.0.2.1]:9000", http.StatusTooManyRequests)

	// Even after the first node loses all its history the second must
	// reject the address. The first grant is charged, but its slot returns.
	replacement, err := ocsphttp.NewRequestBudget(limits)
	if err != nil {
		t.Fatal(err)
	}
	dials[0] = brokerTLS(t, replacement)
	c := worker(dials)
	check(c, "192.0.2.1:8001", http.StatusTooManyRequests)
	if got := replacement.Stats(); got.Accepted != 1 || got.InFlight != 0 || second.Stats().RateLimited != 1 {
		t.Fatal(got, second.Stats())
	}
	dials[1] = func(context.Context) (net.Conn, error) { return nil, errors.New("offline") }
	check(worker(dials), "192.0.2.2:8000", http.StatusServiceUnavailable)
	check(c, "192.0.2.3:8000", http.StatusOK)
	if lookups.Load() != 2 || replacement.Stats().InFlight != 0 || second.Stats().InFlight != 0 {
		t.Fatal(lookups.Load(), replacement.Stats(), second.Stats())
	}
}

func TestBrokerSetLossBeforeConfirmation(t *testing.T) {
	b, err := ocsphttp.NewRequestBudget(ocsphttp.RequestLimits{Window: time.Minute, MaxRequests: 10, MaxPerIP: 10, MaxConcurrent: 2})
	if err != nil {
		t.Fatal(err)
	}
	a, peer := net.Pipe()
	defer peer.Close()
	r, der := brokerResponder(t, func(ctx context.Context) { _ = peer.Close(); <-ctx.Done() })
	owners := []ocsphttp.BrokerDial{
		func(context.Context) (net.Conn, error) { return a, nil },
		func(context.Context) (net.Conn, error) {
			c, s := net.Pipe()
			go b.ServeAdmission(s, 10*time.Second)
			return c, nil
		},
	}
	for _, invalid := range [][]ocsphttp.BrokerDial{nil, {nil}, {owners[0], nil}} {
		if h, err := ocsphttp.LimitWithBrokers(r, invalid, time.Second); h != nil || !errors.Is(err, pki.ErrPolicy) {
			t.Fatal(h, err)
		}
	}
	h, err := ocsphttp.LimitWithBrokers(r, owners, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	go b.ServeAdmission(peer, 10*time.Second)
	rec := brokerRequest(t.Context(), h, "192.0.2.1:3000", der)
	if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("ETag") != "" || b.Stats().Accepted != 2 {
		t.Fatal(rec, b.Stats())
	}
}
