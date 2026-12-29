//go:build interop

package interop_test

import (
	"bytes"
	"context"
	"crypto/fips140"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/pki"
	"github.com/skarm/xmlsec/pki/ocsphttp"
)

func TestOCSPHTTPOpenSSL(t *testing.T) {
	selected(t, "portable")

	const (
		statusRoute           = "/ocsp"
		ocspRequestMediaType  = "application/ocsp-request"
		ocspResponseMediaType = "application/ocsp-response"
	)

	if fips140.Enabled() {
		t.Skip("RFC 9919 responder byKey uses SHA-1")
	}

	fixture := newInteropFixture(t)
	openSSL := func(t *testing.T, args ...string) []byte {
		t.Helper()

		output, diagnostics := command(t, fixture, true, nil, "openssl", args...)
		return append(output, diagnostics...)
	}

	now := time.Now().UTC().Truncate(time.Second)
	const endpoint = "https://issuer.example/ocsp"
	chain := ocspHTTPChain(t, now, endpoint, "")
	target := pki.OCSPTarget{CertificateDER: chain.Leaf.Raw, IssuerDER: chain.Root.Raw}

	root := write(t, filepath.Join(fixture.work, "issuer.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: chain.Root.Raw}))
	leaf := write(t, filepath.Join(fixture.work, "leaf.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: chain.Leaf.Raw}))
	advertised := strings.TrimSpace(string(openSSL(t, "x509", "-in", leaf, "-noout", "-ocsp_uri")))
	if got, e := ocsphttp.SelectAIAEndpoint(target.CertificateDER, []string{endpoint}); e != nil || got != advertised || got != endpoint {
		t.Fatal(got, advertised, e)
	}
	if _, e := ocsphttp.SelectAIAEndpoint(target.CertificateDER, []string{endpoint + "/other"}); e == nil {
		t.Fatal("unapproved endpoint")
	}
	key, index := ocspIssuerFiles(t, fixture, chain)
	requestFile := filepath.Join(fixture.work, "openssl-request.der")
	openSSL(t, "ocsp", "-issuer", root, "-sha256", "-cert", leaf, "-no_nonce", "-reqout", requestFile)
	requestDER := read(t, requestFile)
	ours, e := pki.CreateOCSPRequestMessage(t.Context(), []pki.OCSPTarget{target}, pki.OCSPRequestOptions{})
	if e != nil || !bytes.Equal(ours, requestDER) {
		t.Fatalf("request differs from OpenSSL %x %x %v", ours, requestDER, e)
	}
	message, err := pki.ParseOCSPRequestMessage(requestDER)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("OpenSSL request to Go responder", func(t *testing.T) {
		handler := ocspHTTPResponder(t, chain, now, statusRoute)
		server := httptest.NewServer(handler)
		defer server.Close()
		// Form the GET URL from OpenSSL's request and check the returned DER
		// with OpenSSL. Its own HTTP OCSP command covers POST separately.
		encoded := url.QueryEscape(base64.StdEncoding.EncodeToString(requestDER))
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL+statusRoute+"/"+encoded, nil)
		if err != nil {
			t.Fatal(err)
		}

		resp, err := server.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}

		raw, err := io.ReadAll(resp.Body)
		closeErr := resp.Body.Close()
		if err != nil || closeErr != nil || resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != ocspResponseMediaType {
			t.Fatalf("GET wire response = %d, %v, %v, %v", resp.StatusCode, resp.Header, err, closeErr)
		}

		if resp.Header.Get("ETag") == "" || resp.Header.Get("Expires") != now.Add(time.Hour).Format(http.TimeFormat) || resp.Header.Get("Last-Modified") != now.Format(http.TimeFormat) || !strings.Contains(resp.Header.Get("Cache-Control"), "max-age=3599,") {
			t.Fatal(resp.Header)
		}
		reply := write(t, filepath.Join(fixture.work, "go-get-response.der"), raw)
		verify := []string{"-CAfile", root, "-verify_other", root, "-attime", strconv.FormatInt(now.Unix(), 10)}
		out := openSSL(t, append([]string{"ocsp", "-reqin", requestFile, "-respin", reply}, verify...)...)
		if !bytes.Contains(out, []byte("Response verify OK")) {
			t.Fatalf("OpenSSL did not verify the GET response: %s", out)
		}

		out = openSSL(t, append([]string{"ocsp", "-reqin", requestFile, "-url", server.URL + statusRoute}, verify...)...)
		if !bytes.Contains(out, []byte("Response verify OK")) {
			t.Fatalf("OpenSSL did not verify the POST response: %s", out)
		}
	})

	t.Run("Go client to OpenSSL response", func(t *testing.T) {
		reply := filepath.Join(fixture.work, "openssl-response.der")
		openSSL(t, "ocsp", "-reqin", requestFile, "-index", index, "-rsigner", root, "-rkey", key, "-CA", root,
			"-ndays", "1", "-resp_key_id", "-respout", reply)
		raw := read(t, reply)
		verifyLightweightNonce(t, target, raw, func(req []byte) []byte {
			input := write(t, filepath.Join(fixture.work, "nonce.der"), req)
			output := filepath.Join(fixture.work, "nonce-reply.der")
			openSSL(t, "ocsp", "-reqin", input, "-index", index, "-rsigner", root, "-rkey", key, "-CA", root, "-ndays", "1", "-resp_key_id", "-respout", output)
			return read(t, output)
		})
		longRoute := "/" + strings.Repeat("x", 255)
		encoded := url.QueryEscape(base64.StdEncoding.EncodeToString(requestDER))
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodGet && r.URL.EscapedPath() == statusRoute+"/"+encoded:
			case r.Method == http.MethodPost && r.URL.Path == longRoute:
				body, err := io.ReadAll(io.LimitReader(r.Body, 65537))
				if err != nil || !bytes.Equal(body, requestDER) || r.Header.Get("Content-Type") != ocspRequestMediaType {
					http.Error(w, "Unexpected POST entity", http.StatusBadRequest)
					return
				}
			default:
				http.Error(w, "Unexpected request", http.StatusNotFound)
				return
			}

			w.Header().Set("Cache-Control", "public, max-age=172800")
			w.Header().Set("Content-Type", ocspResponseMediaType)
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.Header().Set("Content-Length", strconv.Itoa(len(raw)))
			_, _ = w.Write(raw)
		}))
		defer server.Close()

		for _, path := range []string{statusRoute, longRoute} {
			client, err := ocsphttp.NewClient(ocsphttp.ClientConfig{
				Endpoint: server.URL + path, AllowHTTP: true, HTTPClient: server.Client(), Profile: pki.OCSPRFC9919,
			})
			if err != nil {
				t.Fatal(err)
			}

			result, err := client.Fetch(t.Context(), message, []pki.OCSPTarget{target}, time.Now(), pki.OCSPBatchVerifyOptions{})
			if err != nil || result == nil || result.Results[0].Report().Status != pki.OCSPGood {
				t.Fatalf("Go verification of OpenSSL response = %+v, %v", result, err)
			}
			if path == statusRoute {
				cached, e := client.Fetch(t.Context(), message, []pki.OCSPTarget{target}, time.Now(), pki.OCSPBatchVerifyOptions{})
				if e != nil || !cached.Cached {
					t.Fatal("cache miss", e)
				}
				expired := result.Results[0].Report().NextUpdate.Add(time.Second)
				if stale, e := client.Fetch(t.Context(), message, []pki.OCSPTarget{target}, expired, pki.OCSPBatchVerifyOptions{}); e == nil || stale != nil {
					t.Fatal("HTTP lifetime overrode signed expiry")
				}
			}
		}
	})
}

func verifyLightweightNonce(t *testing.T, target pki.OCSPTarget, plain []byte, sign func([]byte) []byte) {
	t.Helper()
	targets := []pki.OCSPTarget{target}
	req, err := pki.CreateOCSPRequestMessage(t.Context(), targets, pki.OCSPRequestOptions{NonceSize: 32})
	if err != nil {
		t.Fatal(err)
	}
	msg, err := pki.ParseOCSPRequestMessage(req)
	if err != nil {
		t.Fatal(err)
	}
	reply := sign(req)
	verify := func(der []byte, required, want bool) {
		t.Helper()
		got, e := pki.VerifyOCSPBatch(t.Context(), msg, der, targets, time.Now(), pki.OCSPBatchVerifyOptions{Profile: pki.OCSPRFC9919, RequireNonce: required})
		if (e == nil) != want || want && len(got) != 1 {
			t.Fatal("nonce verification", required, want, e)
		}
	}
	verify(reply, true, true)
	verify(plain, false, true)
	verify(plain, true, false)
	other, err := pki.CreateOCSPRequestMessage(t.Context(), targets, pki.OCSPRequestOptions{NonceSize: 32})
	if err != nil {
		t.Fatal(err)
	}
	verify(sign(other), false, false)
}

func ocspHTTPChain(t *testing.T, now time.Time, endpoint, serverName string) testcert.Chain {
	t.Helper()
	chain := testcert.New(t)
	rootTemplate := *chain.Root
	rootTemplate.NotBefore, rootTemplate.NotAfter = now.Add(-time.Hour), now.Add(48*time.Hour)
	chain.Root = testcert.Issue(t, &rootTemplate, &rootTemplate, chain.Root.PublicKey, chain.RootKey)
	leafTemplate := *chain.Leaf
	if serverName != "" {
		leafTemplate.DNSNames = []string{serverName}
		leafTemplate.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	}
	leafTemplate.OCSPServer = []string{endpoint}
	leafTemplate.NotBefore, leafTemplate.NotAfter = now.Add(-time.Hour), now.Add(24*time.Hour)
	chain.Leaf = testcert.Issue(t, &leafTemplate, chain.Root, chain.Leaf.PublicKey, chain.RootKey)
	return chain
}

func ocspHTTPResponder(t *testing.T, chain testcert.Chain, now time.Time, route string) *ocsphttp.Responder {
	t.Helper()
	target := pki.OCSPTarget{CertificateDER: chain.Leaf.Raw, IssuerDER: chain.Root.Raw}
	handler, err := ocsphttp.NewResponder(ocsphttp.ResponderConfig{
		Path: route, Profile: pki.OCSPRFC9919,
		Signer: chain.RootKey, ResponderCertificateDER: chain.Root.Raw,
		StatusSource: func(context.Context, pki.OCSPCertID) (pki.OCSPResponseEntry, error) {
			return pki.OCSPResponseEntry{
				Target: target, Status: pki.OCSPGood,
				ThisUpdate: now.Add(-time.Minute), NextUpdate: now.Add(time.Hour),
			}, nil
		},
		Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	return handler
}

func TestOCSPStapleOpenSSL(t *testing.T) {
	selected(t, "portable")
	if fips140.Enabled() {
		t.Skip("RFC 9919 responder byKey uses SHA-1")
	}
	fixture := newInteropFixture(t)
	now := time.Now().UTC().Truncate(time.Second)
	chain := ocspHTTPChain(t, now, "https://issuer.example/ocsp", "server.example")
	file := func(name string) string { return filepath.Join(fixture.work, name) }
	root := write(t, file("issuer.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: chain.Root.Raw}))
	leaf := write(t, file("leaf.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: chain.Leaf.Raw}))
	limited, err := ocsphttp.LimitResponder(ocspHTTPResponder(t, chain, now, "/ocsp"), ocsphttp.RequestLimits{
		Window: time.Minute, MaxRequests: 10, MaxPerIP: 1, MaxConcurrent: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	responder := httptest.NewServer(limited)
	defer responder.Close()
	reply := file("go-response.der")
	args := []string{"ocsp", "-issuer", root, "-sha256", "-cert", leaf, "-no_nonce", "-url", responder.URL + "/ocsp", "-CAfile", root, "-verify_other", root}
	out, diag := command(t, fixture, true, nil, "openssl", append(args, "-respout", reply)...)
	if !bytes.Contains(out, []byte(leaf+": good")) || !bytes.Contains(diag, []byte("Response verify OK")) {
		t.Fatalf("status: %s %s", out, diag)
	}
	out, diag = command(t, fixture, false, nil, "openssl", args...)
	if !bytes.Contains(append(out, diag...), []byte("429")) || limited.Stats() != (ocsphttp.RequestStats{Accepted: 1, RateLimited: 1}) {
		t.Fatalf("limit: %+v %s %s", limited.Stats(), out, diag)
	}

	if runtime.GOOS == "darwin" || runtime.GOOS == "linux" {
		t.Run("persistent broker restart", func(t *testing.T) {
			checkPersistentOCSP(t, fixture, ocspHTTPResponder(t, chain, now, "/ocsp"), root, leaf)
			checkFailoverOCSP(t, fixture, ocspHTTPResponder(t, chain, now, "/secondary"), root, leaf)
		})
	}

	cert := tls.Certificate{Certificate: [][]byte{chain.Leaf.Raw}, PrivateKey: chain.LeafKey}
	name := chain.Leaf.DNSNames[0]
	policy := ocsphttp.StaplePolicy{}
	t.Run("OpenSSL client", func(t *testing.T) {
		raw := read(t, reply)
		server := httptest.NewUnstartedServer(http.NotFoundHandler())
		server.TLS = &tls.Config{GetCertificate: policy.GetCertificate(cert, chain.Root.Raw, func() []byte { return raw })}
		server.StartTLS()
		defer server.Close()
		stdout, stderr := command(t, fixture, true, nil, "openssl", "s_client", "-connect", server.Listener.Addr().String(), "-servername", name,
			"-verify_hostname", name, "-verify_return_error", "-CAfile", root, "-status")
		transcript := bytes.Join([][]byte{stdout, stderr}, []byte("\n"))
		for _, want := range []string{"Verify return code: 0 (ok)", "OCSP Response Status: successful", "Cert Status: good", "Hash Algorithm: sha256"} {
			if !bytes.Contains(transcript, []byte(want)) {
				t.Fatalf("missing %q: %s", want, transcript)
			}
		}
	})

	t.Run("Go client", func(t *testing.T) {
		key, index := ocspIssuerFiles(t, fixture, chain)
		response := file("openssl.der")
		command(t, fixture, true, nil, "openssl", "ocsp", "-issuer", root, "-sha256", "-cert", leaf, "-no_nonce", "-index", index,
			"-rsigner", root, "-rkey", key, "-CA", root, "-ndays", "1", "-resp_key_id", "-respout", response)
		// Serve OpenSSL's bytes unchanged so only the client validates the response.
		pair := cert
		pair.OCSPStaple = read(t, response)
		server := httptest.NewUnstartedServer(http.NotFoundHandler())
		server.TLS = &tls.Config{Certificates: []tls.Certificate{pair}}
		server.StartTLS()
		defer server.Close()
		roots := x509.NewCertPool()
		roots.AddCert(chain.Root)
		transport := &http.Transport{TLSClientConfig: &tls.Config{ServerName: name, RootCAs: roots, VerifyConnection: policy.VerifyConnection}}
		defer transport.CloseIdleConnections()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := (&http.Client{Transport: transport, Timeout: 5 * time.Second}).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.TLS == nil || !bytes.Equal(resp.TLS.OCSPResponse, pair.OCSPStaple) {
			t.Fatal("missing or changed OpenSSL staple")
		}
	})
}

func ocspIssuerFiles(t *testing.T, fixture *interopFixture, chain testcert.Chain) (string, string) {
	t.Helper()
	rawKey, err := x509.MarshalPKCS8PrivateKey(chain.RootKey)
	if err != nil {
		t.Fatal(err)
	}

	key := write(t, filepath.Join(fixture.work, "issuer.key"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: rawKey}))
	index := write(t, filepath.Join(fixture.work, "index.txt"), []byte(fmt.Sprintf("V\t%s\t\t%02X\tunknown\t/CN=test signer\n",
		chain.Leaf.NotAfter.UTC().Format("060102150405Z"), chain.Leaf.SerialNumber)))
	return key, index
}

func checkPersistentOCSP(t *testing.T, f *interopFixture, r *ocsphttp.Responder, root, leaf string) {
	t.Helper()
	private := func() string {
		path := t.TempDir()
		if err := os.Chmod(path, 0o700); err != nil {
			t.Fatal(err)
		}
		return path
	}
	limits := ocsphttp.RequestLimits{Window: time.Minute, MaxRequests: 10, MaxPerIP: 1, MaxConcurrent: 2}
	const timeout = 6 * time.Second
	dir := private()
	store := ocsphttp.AnchoredBudgetStore{Working: private(), Anchor: private(), ID: [32]byte{1}}
	type start func() (*ocsphttp.PersistentBudget, error)
	for _, steps := range [][2]start{
		{
			func() (*ocsphttp.PersistentBudget, error) {
				return ocsphttp.CreatePersistentBudget(dir, limits, timeout)
			},
			func() (*ocsphttp.PersistentBudget, error) { return ocsphttp.OpenPersistentBudget(dir, limits, timeout) },
		},
		{
			func() (*ocsphttp.PersistentBudget, error) { return store.Create(limits, timeout) },
			func() (*ocsphttp.PersistentBudget, error) {
				store.Working = private()
				return store.Open(limits, timeout)
			},
		},
	} {
		for i, open := range steps {
			b, err := open()
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := b.Close(); err != nil {
					t.Error(err)
				}
			})
			// A fresh front broker cannot undo the second owner's durable rate charge.
			front, err := ocsphttp.NewRequestBudget(limits)
			if err != nil {
				t.Fatal(err)
			}
			dial := func(serve func(net.Conn, time.Duration)) ocsphttp.BrokerDial {
				return func(context.Context) (net.Conn, error) {
					c, s := net.Pipe()
					go serve(s, timeout)
					return c, nil
				}
			}
			handler, err := ocsphttp.LimitWithBrokers(r, []ocsphttp.BrokerDial{dial(front.ServeAdmission), dial(b.ServeAdmission)}, timeout/2)
			if err != nil {
				t.Fatal(err)
			}
			server := httptest.NewServer(handler)
			t.Cleanup(server.Close)
			out, diag := command(t, f, i == 0, nil, "openssl", "ocsp", "-issuer", root, "-sha256", "-cert", leaf, "-no_nonce", "-url", server.URL+"/ocsp", "-CAfile", root, "-verify_other", root)
			server.Close()
			if err := b.Close(); err != nil {
				t.Fatal(err)
			}
			if i == 0 && (!bytes.Contains(out, []byte(leaf+": good")) || !bytes.Contains(diag, []byte("Response verify OK"))) {
				t.Fatalf("first response: %s %s", out, diag)
			}
			if i == 1 && !bytes.Contains(append(out, diag...), []byte("429")) {
				t.Fatalf("expected 429 after restart: %s %s", out, diag)
			}
			if got := front.Stats(); got != (ocsphttp.RequestStats{Accepted: 1}) {
				t.Fatal("front broker", got)
			}
			if got := b.Stats(); got != (ocsphttp.RequestStats{Accepted: 1, RateLimited: uint64(i)}) {
				t.Fatalf("budget after request %d: %+v", i, got)
			}
		}
	}
}

func checkFailoverOCSP(t *testing.T, f *interopFixture, r *ocsphttp.Responder, root, leaf string) {
	t.Helper()
	b, err := ocsphttp.NewRequestBudget(ocsphttp.RequestLimits{Window: time.Minute, MaxRequests: 1, MaxPerIP: 1, MaxConcurrent: 1})
	if err != nil {
		t.Fatal(err)
	}
	offline := func(context.Context) (net.Conn, error) { return nil, net.ErrClosed }
	dial := func(context.Context) (net.Conn, error) {
		c, s := net.Pipe()
		go b.ServeAdmission(s, 10*time.Second)
		return c, nil
	}
	pool, err := ocsphttp.NewBrokerPool(r, [][]ocsphttp.BrokerDial{{offline, dial}}, time.Second, 4*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	h := httptest.NewServer(pool)
	defer h.Close()
	for i := range 2 {
		out, diag := command(t, f, i == 0, nil, "openssl", "ocsp", "-issuer", root, "-sha256", "-cert", leaf, "-no_nonce", "-url", h.URL+"/secondary", "-CAfile", root, "-verify_other", root)
		if i == 0 && (!bytes.Contains(out, []byte(leaf+": good")) || !bytes.Contains(diag, []byte("Response verify OK"))) {
			t.Fatal(string(out), string(diag))
		}
		if i == 1 && !bytes.Contains(append(out, diag...), []byte("429")) {
			t.Fatal("route change did not preserve charge")
		}
		if err := pool.ReplaceRoutes(pool.Generation(), [][]ocsphttp.BrokerDial{{dial}}); err != nil {
			t.Fatal(err)
		}
	}
}
