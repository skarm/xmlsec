package testcert

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"net"
	"sync"
	"testing"
)

// MutualTLS runs a private loopback listener with a fresh CA and two
// dedicated identities. Cleanup waits for all handlers to return.
func MutualTLS(t testing.TB, serve func(*tls.Conn, [32]byte)) (func(context.Context) (*tls.Conn, error), [32]byte) {
	t.Helper()
	c := New(t)
	server, client := *c.Leaf, *c.Responder
	server.DNSNames = []string{"authority.test"}
	server.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	client.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	sc := Issue(t, &server, c.Root, c.LeafKey.Public(), c.RootKey)
	cc := Issue(t, &client, c.Root, c.ResponderKey.Public(), c.RootKey)
	roots := x509.NewCertPool()
	roots.AddCert(c.Root)

	listener, err := new(net.ListenConfig).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	cfg := &tls.Config{Time: Now, MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots, Certificates: []tls.Certificate{{Certificate: [][]byte{sc.Raw}, PrivateKey: c.LeafKey}}}

	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			conn, e := listener.Accept()
			if e != nil {
				return
			}

			wg.Go(func() {
				defer func() { _ = conn.Close() }()

				serve(tls.Server(conn, cfg), sha256.Sum256(cc.Raw))
			})
		}
	})
	t.Cleanup(func() { _ = listener.Close(); wg.Wait() })

	peer := &tls.Config{Time: Now, MinVersion: tls.VersionTLS13, ServerName: "authority.test", RootCAs: roots, Certificates: []tls.Certificate{{Certificate: [][]byte{cc.Raw}, PrivateKey: c.ResponderKey}}}

	return func(ctx context.Context) (*tls.Conn, error) {
		c, err := new(net.Dialer).DialContext(ctx, "tcp", listener.Addr().String())
		if err != nil {
			return nil, err
		}

		return tls.Client(c, peer), nil
	}, sha256.Sum256(sc.Raw)
}
