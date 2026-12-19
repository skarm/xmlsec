//go:build interop

package interop_test

import (
	"bytes"
	"context"
	"crypto/fips140"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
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
	chain := testcert.New(t)
	rootTemplate := *chain.Root
	rootTemplate.NotBefore, rootTemplate.NotAfter = now.Add(-time.Hour), now.Add(48*time.Hour)
	chain.Root = testcert.Issue(t, &rootTemplate, &rootTemplate, chain.Root.PublicKey, chain.RootKey)
	leafTemplate := *chain.Leaf
	const endpoint = "https://issuer.example/ocsp"
	leafTemplate.OCSPServer = []string{endpoint}
	leafTemplate.NotBefore, leafTemplate.NotAfter = now.Add(-time.Hour), now.Add(24*time.Hour)
	chain.Leaf = testcert.Issue(t, &leafTemplate, chain.Root, chain.Leaf.PublicKey, chain.RootKey)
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
	rawKey, err := x509.MarshalPKCS8PrivateKey(chain.RootKey)
	if err != nil {
		t.Fatal(err)
	}

	key := write(t, filepath.Join(fixture.work, "issuer.key"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: rawKey}))
	index := write(t, filepath.Join(fixture.work, "index.txt"), []byte(fmt.Sprintf("V\t%s\t\t%02X\tunknown\t/CN=test signer\n",
		chain.Leaf.NotAfter.UTC().Format("060102150405Z"), chain.Leaf.SerialNumber)))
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
		handler, err := ocsphttp.NewResponder(ocsphttp.ResponderConfig{
			Path: statusRoute, Profile: pki.OCSPRFC9919,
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
