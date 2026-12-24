package binding_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/fips140"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/saml/binding"
)

// SAMLConformance 3.5 and 5. No socket, external credentials or process-wide
// TLS changes. Only disposable certificates and synthetic payloads cross the
// in-memory pipe. This fixture exercises a historical implementation contract.
type matrixTransport struct {
	base  *http.Transport
	basic bool
}

func (m matrixTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Host != "authority.invalid" {
		return nil, binding.ErrBinding
	}
	req := r.Clone(r.Context())
	if m.basic {
		req.SetBasicAuth("fixture", "dummy")
	}
	return m.base.RoundTrip(req)
}

type matrixWire struct {
	net.Conn
	hello bytes.Buffer
}

func (w *matrixWire) Write(p []byte) (int, error) {
	if w.hello.Len() < 8192 {
		w.hello.Write(p[:min(len(p), 8192-w.hello.Len())])
	}
	return w.Conn.Write(p)
}

type matrixSample struct {
	serverHello []byte
	request     []byte
	err         error
}

func matrixIdentity(t *testing.T, chain testcert.Chain, server bool) tls.Certificate {
	t.Helper()
	at := testcert.Now()
	template := &x509.Certificate{SerialNumber: big.NewInt(41), NotBefore: at.Add(-time.Hour), NotAfter: at.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	if server {
		template.SerialNumber = big.NewInt(42)
		template.DNSNames = []string{"authority.invalid"}
		template.KeyUsage |= x509.KeyUsageKeyEncipherment
		template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	}
	cert := testcert.Issue(t, template, chain.Root, key.Public(), chain.RootKey)
	return tls.Certificate{Certificate: [][]byte{cert.Raw}, PrivateKey: key, Leaf: cert}
}

func transportSamples(t *testing.T) map[string]matrixSample {
	t.Helper()
	if fips140.Enabled() {
		t.Skip("non-FIPS historical transport profile")
	}
	chain := testcert.New(t)
	server, client := matrixIdentity(t, chain, true), matrixIdentity(t, chain, false)
	pool := x509.NewCertPool()
	pool.AddCert(chain.Root)
	samples := make(map[string]matrixSample)
	for _, mode := range []string{"plain", "basic", "server", "secure-basic", "mutual", "modern"} {
		for _, op := range []string{"soap", "uri"} {
			var sc, cc *tls.Config
			if mode != "plain" && mode != "basic" {
				sc = &tls.Config{Certificates: []tls.Certificate{server}, Time: testcert.Now, ClientCAs: pool}
				cc = &tls.Config{RootCAs: pool, Time: testcert.Now}
				for _, cfg := range []*tls.Config{sc, cc} {
					if mode == "modern" {
						cfg.MinVersion = tls.VersionTLS13
						continue
					}
					cfg.MinVersion = tls.VersionTLS10
					cfg.MaxVersion = tls.VersionTLS10
					cfg.CipherSuites = []uint16{tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA}
				}
				if mode == "mutual" {
					sc.ClientAuth = tls.RequireAndVerifyClientCert
					cc.Certificates = []tls.Certificate{client}
				}
			}
			label := op + "-" + mode
			samples[label] = matrixExchange(t, op, mode == "basic" || mode == "secure-basic", cc, sc)
		}
	}
	return samples
}

func matrixExchange(t *testing.T, op string, basic bool, cc, sc *tls.Config) matrixSample {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	deadline, _ := ctx.Deadline()
	if err := b.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	endpoint := "http://authority.invalid/" + op
	if cc != nil {
		endpoint = "https://authority.invalid/" + op
	}
	transport := &http.Transport{TLSClientConfig: cc, DialContext: func(context.Context, string, string) (net.Conn, error) { return a, nil }}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: matrixTransport{transport, basic}}
	assertion, err := document.Parse(ctx, []byte(`<s:Assertion xmlns:s="urn:oasis:names:tc:SAML:2.0:assertion" ID="_held"/>`), document.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	payload, err := document.Parse(ctx, []byte(`<p:Response xmlns:p="urn:oasis:names:tc:SAML:2.0:protocol" ID="_message"/>`), document.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := binding.WrapSOAP(ctx, payload)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan matrixSample, 1)
	go func() {
		w := &matrixWire{Conn: b}
		request, err := matrixServe(ctx, w, sc, basic, op, envelope, assertion)
		done <- matrixSample{bytes.Clone(w.hello.Bytes()), request, err}
		_ = b.Close()
	}()
	if op == "soap" {
		_, err = (binding.SOAPClient{Client: client, AllowHTTP: cc == nil}).RoundTrip(ctx, endpoint, envelope)
	} else {
		_, err = (binding.URIClient{Client: client, AllowHTTP: cc == nil}).Resolve(ctx, endpoint, "_held")
	}
	sample := <-done
	if err != nil || sample.err != nil {
		t.Fatalf("%s basic=%t tls=%t: %v", op, basic, cc != nil, errors.Join(err, sample.err))
	}
	return sample
}

func matrixServe(ctx context.Context, w *matrixWire, sc *tls.Config, basic bool, op string, envelope, assertion *document.Document) ([]byte, error) {
	var conn net.Conn = w
	if sc != nil {
		secure := tls.Server(w, sc)
		if err := secure.HandshakeContext(ctx); err != nil {
			return nil, err
		}
		state := secure.ConnectionState()
		if state.Version != sc.MinVersion || state.Version == tls.VersionTLS10 && state.CipherSuite != tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA || (len(state.VerifiedChains) > 0) != (sc.ClientAuth == tls.RequireAndVerifyClientCert) {
			return nil, errors.New("unexpected TLS session")
		}
		conn = secure
	}
	var raw bytes.Buffer
	r, err := http.ReadRequest(bufio.NewReader(io.TeeReader(conn, &raw)))
	if err != nil {
		return nil, err
	}
	defer r.Body.Close()
	user, pass, ok := r.BasicAuth()
	if basic != ok || ok && (user != "fixture" || pass != "dummy") {
		return nil, errors.New("wrong initial auth header")
	}
	rec := httptest.NewRecorder()
	switch op {
	case "soap":
		if _, err := binding.ReadSOAPRequest(ctx, r, binding.SOAPOptions{}); err != nil {
			return nil, err
		}
		err = binding.WriteSOAPResponse(ctx, rec, envelope)
	case "uri":
		if id, e := binding.ReadAssertionID(r); e != nil || id != "_held" {
			return nil, fmt.Errorf("unexpected URI: %s", id)
		}
		err = binding.WriteAssertion(ctx, rec, assertion)
	}
	if err != nil {
		return nil, err
	}
	result := rec.Result()
	defer result.Body.Close()
	return raw.Bytes(), result.Write(conn)
}

func TestTransportMatrix(t *testing.T) {
	if len(transportSamples(t)) != 12 {
		t.Fatal("incomplete binding matrix")
	}
}
