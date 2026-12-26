package ocsphttp_test

import (
	"bytes"
	"context"
	"crypto/fips140"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/pki"
	"github.com/skarm/xmlsec/pki/ocsphttp"
)

func handshake(t *testing.T, server, client *tls.Config) (tls.ConnectionState, error, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	listener, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	b, err := (&net.Dialer{}).DialContext(ctx, "tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	a, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	done := make(chan error, 1)
	go func() {
		done <- tls.Server(a, server).HandshakeContext(ctx)
	}()
	conn := tls.Client(b, client)
	err = conn.HandshakeContext(ctx)
	b.Close()
	return conn.ConnectionState(), err, <-done
}

func TestStapleHandshake(t *testing.T) {
	if fips140.Enabled() {
		t.Skip("RFC 9919 responder ID requires SHA-1")
	}
	chain := testcert.New(t)
	template := *chain.Leaf
	template.DNSNames = []string{"server.test"}
	template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	leaf := testcert.Issue(t, &template, chain.Root, template.PublicKey, chain.RootKey)
	cert := tls.Certificate{Certificate: [][]byte{leaf.Raw}, PrivateKey: chain.LeafKey}
	target := pki.OCSPTarget{CertificateDER: leaf.Raw, IssuerDER: chain.Root.Raw}
	msg := createRequest(t, target, pki.OCSPRequestOptions{})
	at := testcert.Now()
	sign := func(status pki.OCSPStatus, when time.Time) []byte {
		return signedResponse(t, msg, chain, entry(target, status, when), when, pki.OCSPRFC9919)
	}
	good := sign(pki.OCSPGood, at)
	roots := x509.NewCertPool()
	roots.AddCert(chain.Root)
	policy := ocsphttp.StaplePolicy{Now: testcert.Now}
	client := &tls.Config{ServerName: template.DNSNames[0], RootCAs: roots, Time: testcert.Now, VerifyConnection: policy.VerifyConnection}
	cached := good
	server := &tls.Config{GetCertificate: policy.GetCertificate(cert, chain.Root.Raw, func() []byte { return cached })}
	for _, version := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
		client.MaxVersion = version
		state, err, serverErr := handshake(t, server, client)
		if err != nil || serverErr != nil || state.Version != version || !bytes.Equal(state.OCSPResponse, good) {
			t.Fatalf("TLS %x: client=%v server=%v response=%d", version, err, serverErr, len(state.OCSPResponse))
		}
		state.VerifiedChains = nil
		if !errors.Is(policy.VerifyConnection(state), pki.ErrCertificate) {
			t.Fatal("unverified chain accepted")
		}
	}

	t.Run("resumed", func(t *testing.T) {
		resumed := client.Clone()
		resumed.MaxVersion = tls.VersionTLS12
		resumed.ClientSessionCache = tls.NewLRUClientSessionCache(1)
		clock := at
		resumed.VerifyConnection = ocsphttp.StaplePolicy{Now: func() time.Time { return clock }}.VerifyConnection
		for _, want := range []bool{false, true} {
			state, err, serverErr := handshake(t, server, resumed)
			if err != nil || serverErr != nil || state.DidResume != want {
				t.Fatalf("resume=%t want %t client=%v server=%v", state.DidResume, want, err, serverErr)
			}
		}
		clock = at.Add(2 * time.Hour)
		state, err, _ := handshake(t, server, resumed)
		if !state.DidResume || !errors.Is(err, pki.ErrOCSPExpired) {
			t.Fatalf("expired session: resume=%t error=%v", state.DidResume, err)
		}
	})

	tampered := bytes.Clone(good)
	tampered[len(tampered)-1] ^= 1
	other, otherMsg, otherChain := fixture(t, pki.OCSPRequestOptions{})
	wrong := signedResponse(t, otherMsg, otherChain, entry(other, pki.OCSPGood, at), at, pki.OCSPRFC9919)
	for _, tc := range []struct {
		name string
		raw  []byte
		want error
	}{
		{"missing", nil, pki.ErrUnavailable},
		{"revoked", sign(pki.OCSPRevoked, at), pki.ErrRevoked},
		{"unknown", sign(pki.OCSPUnknown, at), pki.ErrUnavailable},
		{"expired", sign(pki.OCSPGood, at.Add(-2*time.Hour)), pki.ErrOCSPExpired},
		{"future", sign(pki.OCSPGood, at.Add(time.Hour)), pki.ErrUnavailable},
		{"tampered", tampered, pki.ErrEvidence},
		{"wrong", wrong, pki.ErrEvidence},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cached = tc.raw
			_, err, serverErr := handshake(t, server, client)
			if err == nil || serverErr == nil || !errors.Is(serverErr, tc.want) {
				t.Fatalf("server did not stop handshake: %v, %v", serverErr, err)
			}
			// An unmanaged server sends the same data without local validation.
			unchecked := cert
			unchecked.OCSPStaple = tc.raw
			_, err, _ = handshake(t, &tls.Config{Certificates: []tls.Certificate{unchecked}}, client)
			if err == nil || !errors.Is(err, tc.want) {
				t.Fatalf("client verification: %v", err)
			}
		})
	}
}
