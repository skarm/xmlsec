package ocsphttp_test

import (
	"bytes"
	"context"
	"crypto/fips140"
	"encoding/asn1"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/skarm/xmlsec/internal/der"
	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/pki"
	"github.com/skarm/xmlsec/pki/ocsphttp"
)

const (
	requestType  = "application/ocsp-request"
	responseType = "application/ocsp-response"
	endpoint     = "https://ocsp.example.test/revocation"
	route        = "/revocation"
)

func TestNewRequestTransportProfile(t *testing.T) {
	target, msg, chain := fixture(t, pki.OCSPRequestOptions{})
	decoded := base64.StdEncoding.EncodeToString(msg.DER())
	encoded := url.QueryEscape(decoded)
	const base = "https://ocsp.example.test/p%2Fath"
	const query = "?source=a%2Bb"
	for _, profile := range []pki.OCSPProfile{pki.OCSPRFC6960, pki.OCSPRFC9919} {
		for _, size := range []int{254, 255, 256} {
			t.Run(fmt.Sprintf("%d_%d", profile, size), func(t *testing.T) {
				padding := strings.Repeat("x", size-len(base)-len(query)-len(encoded)-1)
				responder := base + padding + query
				req, err := ocsphttp.NewRequest(t.Context(), responder, msg, profile)
				if err != nil {
					t.Fatal(err)
				}

				if size < 255 || profile == pki.OCSPRFC9919 && size == 255 {
					want := base + padding + "/" + encoded + query
					if req.Method != http.MethodGet || req.URL.String() != want || req.Body != http.NoBody {
						t.Fatalf("GET = %s %s, body %T, want %s", req.Method, req.URL, req.Body, want)
					}

					return
				}

				body, err := io.ReadAll(req.Body)
				if err != nil || req.Method != http.MethodPost || req.URL.String() != responder ||
					req.Header.Get("Content-Type") != requestType || req.ContentLength != int64(len(body)) || !bytes.Equal(body, msg.DER()) {
					t.Fatalf("POST = %s %s, body len %d, headers %v, error %v", req.Method, req.URL, len(body), req.Header, err)
				}
			})
		}
	}

	for _, invalid := range []string{"//host/", "https://user@host/", "https://host/#", "https://host/a%5Cb", "https://host/?x=%QR"} {
		if req, err := ocsphttp.NewRequest(t.Context(), invalid, msg, pki.OCSPRFC6960); req != nil || !errors.Is(err, ocsphttp.ErrEndpoint) {
			t.Errorf("endpoint %q = %v, %v", invalid, req, err)
		}
	}

	if got, err := ocsphttp.SelectAIAEndpoint(target.CertificateDER, []string{endpoint}); got != "" || !errors.Is(err, ocsphttp.ErrEndpoint) {
		t.Fatalf("certificate without AIA = %q, %v", got, err)
	}

	template := *chain.Leaf
	template.OCSPServer = []string{"http://untrusted.example.test/ocsp", endpoint}
	withAIA := testcert.Issue(t, &template, chain.Root, chain.Leaf.PublicKey, chain.RootKey)
	if got, err := ocsphttp.SelectAIAEndpoint(withAIA.Raw, []string{endpoint}); got != endpoint || err != nil {
		t.Fatalf("allowlisted certificate AIA = %q, %v", got, err)
	}
}

func TestResponderHTTPTransport(t *testing.T) {
	target, msg, chain := fixture(t, pki.OCSPRequestOptions{})
	at := testcert.Now()
	calls := 0
	config := responderConfig(chain, func(_ context.Context, id pki.OCSPCertID) (pki.OCSPResponseEntry, error) {
		calls++
		want := msg.CertIDs()[0]
		if id.Hash != want.Hash || !bytes.Equal(id.IssuerNameHash, want.IssuerNameHash) ||
			!bytes.Equal(id.IssuerKeyHash, want.IssuerKeyHash) || id.SerialNumber.Cmp(want.SerialNumber) != 0 {
			t.Fatalf("status source received wrong CertID: %+v", id)
		}

		return entry(target, pki.OCSPGood, at), nil
	})
	config.MaxRequestBytes = len(msg.DER())
	handler, err := ocsphttp.NewResponder(config)
	if err != nil {
		t.Fatal(err)
	}

	wireURL := endpoint + "/" + url.QueryEscape(base64.StdEncoding.EncodeToString(msg.DER()))
	for _, req := range []*http.Request{
		httptest.NewRequestWithContext(t.Context(), http.MethodGet, wireURL, nil),
		post(t.Context(), msg.DER()),
	} {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		headers := rec.Header()
		if rec.Code != http.StatusOK || headers.Get("Content-Type") != responseType ||
			headers.Get("Content-Length") != strconv.Itoa(rec.Body.Len()) || headers.Get("Date") != at.Format(http.TimeFormat) ||
			headers.Get("Last-Modified") != at.Format(http.TimeFormat) || headers.Get("Expires") != at.Add(time.Hour).Format(http.TimeFormat) {
			t.Fatalf("status=%d headers=%v", rec.Code, headers)
		}

		wantScope := "private"
		if req.Method == http.MethodGet {
			wantScope = "public"
		}

		wantCache := "max-age=3599, " + wantScope + ", no-transform, must-revalidate"
		if headers.Get("Cache-Control") != wantCache || len(headers.Get("ETag")) != 66 || headers.Get("Content-Location") != "" {
			t.Fatalf("cache headers=%v, Cache-Control want %q", headers, wantCache)
		}

		assertStatus(t, msg, target, rec.Body.Bytes(), at, pki.OCSPGood)
	}

	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, wireURL, nil)
	req.Header.Set("If-None-Match", "*")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotModified || rec.Body.Len() != 0 || rec.Header().Get("ETag") == "" || rec.Header().Get("Content-Type") != "" {
		t.Fatalf("conditional GET: %d %v %x", rec.Code, rec.Header(), rec.Body.Bytes())
	}

	for _, tc := range []struct {
		req    *http.Request
		status int
	}{
		{httptest.NewRequestWithContext(t.Context(), http.MethodGet, endpoint+"-other/foo", nil), http.StatusNotFound},
		{httptest.NewRequestWithContext(t.Context(), http.MethodGet, endpoint+"/Q%0AQ==", nil), http.StatusBadRequest},
		{httptest.NewRequestWithContext(t.Context(), http.MethodGet, endpoint+"/____", nil), http.StatusBadRequest},
		{httptest.NewRequestWithContext(t.Context(), http.MethodGet, endpoint+"/QQ==/other", nil), http.StatusBadRequest},
		{httptest.NewRequestWithContext(t.Context(), http.MethodGet, wireURL, strings.NewReader("body")), http.StatusBadRequest},
		{httptest.NewRequestWithContext(t.Context(), http.MethodDelete, endpoint, nil), http.StatusMethodNotAllowed},
		{httptest.NewRequestWithContext(t.Context(), http.MethodPost, endpoint, bytes.NewReader(msg.DER())), http.StatusUnsupportedMediaType},
		{post(t.Context(), append(msg.DER(), 0)), http.StatusRequestEntityTooLarge},
	} {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, tc.req)
		if rec.Code != tc.status || rec.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("%s %s: %d %v, want %d", tc.req.Method, tc.req.URL, rec.Code, rec.Header(), tc.status)
		}
	}

	if calls != 3 {
		t.Fatalf("status source calls = %d, want 3", calls)
	}
}

func TestResponderProtocolStatuses(t *testing.T) {
	target, msg, chain := fixture(t, pki.OCSPRequestOptions{Nonce: bytes.Repeat([]byte{7}, 32)})
	at := testcert.Now()
	signed := createRequest(t, target, pki.OCSPRequestOptions{Signer: chain.LeafKey, SignerCertificateDER: chain.Leaf.Raw})

	for _, tc := range []struct {
		name       string
		der        []byte
		lookup     error
		authorize  ocsphttp.RequestAuthorizer
		require    bool
		want       pki.OCSPResponseError
		wantLookup int
	}{
		{name: "invalid DER", der: []byte{0x30, 0x00}, want: pki.OCSPMalformedRequest},
		{name: "oversized nonce", der: requestWithNonce(t, msg, make([]byte, 129)), want: pki.OCSPMalformedRequest},
		{name: "invalid nonce length", der: requestWithNonce(t, msg, nil), want: pki.OCSPMalformedRequest},
		{name: "no record", der: msg.DER(), lookup: pki.OCSPUnauthorized, want: pki.OCSPUnauthorized, wantLookup: 1},
		{name: "source outage", der: msg.DER(), lookup: pki.OCSPTryLater, want: pki.OCSPTryLater, wantLookup: 1},
		{name: "source failure", der: msg.DER(), lookup: io.ErrUnexpectedEOF, want: pki.OCSPInternalError, wantLookup: 1},
		{name: "no signature", der: msg.DER(), authorize: requesterCertificate(chain.Leaf.Raw), require: true, want: pki.OCSPSigRequired},
		{name: "unconfigured signature", der: signed.DER(), want: pki.OCSPUnauthorized},
		{name: "wrong signer", der: signed.DER(), authorize: requesterCertificate(chain.Root.Raw), want: pki.OCSPUnauthorized},
		{name: "authorized signer", der: signed.DER(), authorize: requesterCertificate(chain.Leaf.Raw), require: true, wantLookup: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lookups := 0
			cfg := responderConfig(chain, func(context.Context, pki.OCSPCertID) (pki.OCSPResponseEntry, error) {
				lookups++
				return entry(target, pki.OCSPUnknown, at), tc.lookup
			})
			cfg.AuthorizeRequester, cfg.RequireSignature = tc.authorize, tc.require

			handler, err := ocsphttp.NewResponder(cfg)
			if err != nil {
				t.Fatal(err)
			}

			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, post(t.Context(), tc.der))
			if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != responseType || lookups != tc.wantLookup {
				t.Fatalf("HTTP %d, headers %v, %d status lookups", rec.Code, rec.Header(), lookups)
			}

			if tc.want == 0 {
				assertStatus(t, signed, target, rec.Body.Bytes(), at, pki.OCSPUnknown)
				return
			}

			want := []byte{0x30, 0x03, 0x0a, 0x01, byte(tc.want)}
			if !bytes.Equal(want, rec.Body.Bytes()) || rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("ETag") != "" {
				t.Fatalf("response %x, headers %v, want unsigned status DER %x", rec.Body.Bytes(), rec.Header(), want)
			}
		})
	}
}

func TestClientAuthenticatedCache(t *testing.T) {
	for _, status := range []pki.OCSPStatus{pki.OCSPGood, pki.OCSPRevoked, pki.OCSPUnknown} {
		t.Run(string(status), func(t *testing.T) {
			target, msg, chain := fixture(t, pki.OCSPRequestOptions{Nonce: bytes.Repeat([]byte{6}, 32)})
			now := testcert.Now()
			response := signedResponse(t, msg, chain, entry(target, status, now), now, pki.OCSPRFC6960)
			calls := 0
			transport := roundTripFunc(func(*http.Request) (*http.Response, error) {
				calls++
				res := responseBody(response)
				res.Header.Set("Cache-Control", "max-age=200000")
				res.Header.Set("Expires", now.Add(time.Hour*200).Format(http.TimeFormat))
				return res, nil
			})
			client := newClient(t, transport, pki.OCSPRFC6960, func() time.Time { return now })
			for i := range 2 {
				got, err := client.Fetch(t.Context(), msg, []pki.OCSPTarget{target}, now, pki.OCSPBatchVerifyOptions{})
				if err != nil || got.Cached != (i == 1) || got.Results[0].Report().Status != status || !got.Metadata.HasMaxAge {
					t.Fatalf("fetch %d = %+v, %v", i, got, err)
				}
			}

			now = now.Add(time.Hour + time.Second)
			if got, err := client.Fetch(t.Context(), msg, []pki.OCSPTarget{target}, now, pki.OCSPBatchVerifyOptions{}); got != nil || err == nil || calls != 2 {
				t.Fatalf("expired signed freshness = %+v, %v, %d calls", got, err, calls)
			}
		})
	}

	t.Run("cache directives and age", func(t *testing.T) {
		target, msg, chain := fixture(t, pki.OCSPRequestOptions{})
		now := testcert.Now()
		raw := signedResponse(t, msg, chain, entry(target, pki.OCSPGood, now), now, pki.OCSPRFC6960)
		calls := 0
		client := newClient(t, roundTripFunc(func(*http.Request) (*http.Response, error) {
			calls++
			res := responseBody(raw)
			res.Header.Set("Cache-Control", "max-age=10")
			res.Header.Set("Age", "9")
			if calls > 1 {
				res.Header.Set("Cache-Control", "no-store")
			}

			return res, nil
		}), pki.OCSPRFC6960, func() time.Time { return now })

		for i := range 4 {
			if i == 2 {
				now = now.Add(time.Second)
			}

			got, err := client.Fetch(t.Context(), msg, []pki.OCSPTarget{target}, now, pki.OCSPBatchVerifyOptions{})
			if err != nil || got.Cached != (i == 1) {
				t.Fatalf("fetch %d = %+v, %v", i, got, err)
			}
		}
	})
}

func TestClientStaleProxyRetry(t *testing.T) {
	if fips140.Enabled() {
		t.Skip("RFC 9919 responder byKey uses SHA-1")
	}

	target, msg, chain := fixture(t, pki.OCSPRequestOptions{})
	now := testcert.Now()
	old := now.Add(-2 * time.Hour)
	const profile = pki.OCSPRFC9919
	stale := signedResponse(t, msg, chain, entry(target, pki.OCSPGood, old), old, profile)
	fresh := signedResponse(t, msg, chain, entry(target, pki.OCSPRevoked, now), now, profile)
	bad := bytes.Clone(stale)
	bad[len(bad)-1] ^= 1

	for _, tc := range []struct {
		name  string
		wires [][]byte
		ok    bool
		err   error
	}{
		{name: "fresh retry", wires: [][]byte{stale, fresh}, ok: true},
		{name: "bounded retry", wires: [][]byte{stale, stale}, err: pki.ErrOCSPExpired},
		{name: "bad signature is not stale proof", wires: [][]byte{bad}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			client := newClient(t, roundTripFunc(func(req *http.Request) (*http.Response, error) {
				if calls >= len(tc.wires) {
					t.Fatal("unexpected extra request")
				}

				if bypass := req.Header.Get("Cache-Control"); (calls == 1) != (bypass == "no-cache") {
					t.Fatalf("request %d bypass = %q", calls, bypass)
				}

				raw := tc.wires[calls]
				calls++
				return responseBody(raw), nil
			}), profile, func() time.Time { return now })
			got, err := client.Fetch(t.Context(), msg, []pki.OCSPTarget{target}, now, pki.OCSPBatchVerifyOptions{})
			if tc.ok {
				if err != nil || got == nil || got.Results[0].Report().Status != pki.OCSPRevoked {
					t.Fatalf("proxy retry = %+v, %v", got, err)
				}
			} else if got != nil || err == nil || tc.err != nil && !errors.Is(err, tc.err) {
				t.Fatalf("unexpected result %+v, error %v, want %v", got, err, tc.err)
			}

			if calls != len(tc.wires) {
				t.Fatalf("requests = %d, want %d", calls, len(tc.wires))
			}
		})
	}
}

func TestClientHTTPFailures(t *testing.T) {
	target, msg, _ := fixture(t, pki.OCSPRequestOptions{})
	now := testcert.Now()
	for _, tc := range []struct {
		name string
		edit func(*http.Response)
		want error
	}{
		{"redirect", func(r *http.Response) {
			r.StatusCode = http.StatusFound
			r.Header.Set("Location", "https://other.example.test/ocsp")
		}, ocsphttp.ErrHTTP},
		{"wrong media type", func(r *http.Response) { r.Header.Set("Content-Type", "text/plain") }, ocsphttp.ErrHTTP},
		{"wrong encoding", func(r *http.Response) { r.Header.Set("Content-Encoding", "gzip") }, ocsphttp.ErrHTTP},
		{"size limit", func(r *http.Response) { r.ContentLength = 1 << 20 }, pki.ErrLimit},
		{"length mismatch", func(r *http.Response) { r.ContentLength++ }, ocsphttp.ErrHTTP},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			body := &countedCloser{Reader: bytes.NewReader([]byte{0x30, 0x00})}
			client, err := ocsphttp.NewClient(ocsphttp.ClientConfig{
				Endpoint: endpoint, MaxResponseBytes: 32, HTTPClient: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
					calls++
					res := responseBody([]byte{0x30, 0x00})
					res.Body = body
					tc.edit(res)
					return res, nil
				})},
			})
			if err != nil {
				t.Fatal(err)
			}

			got, err := client.Fetch(t.Context(), msg, []pki.OCSPTarget{target}, now, pki.OCSPBatchVerifyOptions{})
			if got != nil || !errors.Is(err, tc.want) || calls != 1 || body.closed != 1 {
				t.Fatalf("response = %+v, error = %v, calls=%d, close=%d", got, err, calls, body.closed)
			}
		})
	}

	client := newClient(t, roundTripFunc(func(*http.Request) (*http.Response, error) {
		t.Fatal("invalid input reached the transport")
		return nil, nil
	}), pki.OCSPRFC6960, func() time.Time { return now })
	unrelated, _, _ := fixture(t, pki.OCSPRequestOptions{})
	if got, err := client.Fetch(t.Context(), msg, []pki.OCSPTarget{unrelated}, now, pki.OCSPBatchVerifyOptions{}); got != nil || err == nil {
		t.Fatalf("unrelated target = %+v, %v", got, err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if got, err := client.Fetch(ctx, msg, []pki.OCSPTarget{target}, now, pki.OCSPBatchVerifyOptions{}); got != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled fetch = %+v, %v", got, err)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

type countedCloser struct {
	io.Reader
	closed int
}

func (b *countedCloser) Close() error {
	b.closed++
	return nil
}

func fixture(t *testing.T, options pki.OCSPRequestOptions) (pki.OCSPTarget, *pki.OCSPRequestMessage, testcert.Chain) {
	t.Helper()
	chain := testcert.New(t)
	target := pki.OCSPTarget{CertificateDER: chain.Leaf.Raw, IssuerDER: chain.Root.Raw}
	return target, createRequest(t, target, options), chain
}

func createRequest(t *testing.T, target pki.OCSPTarget, options pki.OCSPRequestOptions) *pki.OCSPRequestMessage {
	t.Helper()
	raw, err := pki.CreateOCSPRequestMessage(t.Context(), []pki.OCSPTarget{target}, options)
	if err != nil {
		t.Fatal(err)
	}

	msg, err := pki.ParseOCSPRequestMessage(raw)
	if err != nil {
		t.Fatal(err)
	}

	return msg
}

func responderConfig(chain testcert.Chain, source ocsphttp.StatusSource) ocsphttp.ResponderConfig {
	return ocsphttp.ResponderConfig{Path: route, Signer: chain.RootKey, ResponderCertificateDER: chain.Root.Raw, StatusSource: source, Now: testcert.Now}
}

func requesterCertificate(cert []byte) ocsphttp.RequestAuthorizer {
	return func(context.Context, *pki.OCSPRequestMessage) ([]byte, error) { return cert, nil }
}

func post(ctx context.Context, body []byte) *http.Request {
	req := httptest.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	req.Header.Set("Content-Type", requestType)
	return req
}

func entry(target pki.OCSPTarget, status pki.OCSPStatus, now time.Time) pki.OCSPResponseEntry {
	entry := pki.OCSPResponseEntry{Target: target, Status: status, ThisUpdate: now.Add(-time.Minute), NextUpdate: now.Add(time.Hour)}
	if status == pki.OCSPRevoked {
		entry.RevokedAt = now.Add(-time.Hour)
		entry.RevocationReason = 1
	}

	return entry
}

func assertStatus(t *testing.T, request *pki.OCSPRequestMessage, target pki.OCSPTarget, raw []byte, at time.Time, want pki.OCSPStatus) {
	t.Helper()
	got, err := pki.VerifyOCSPBatch(t.Context(), request, raw, []pki.OCSPTarget{target}, at, pki.OCSPBatchVerifyOptions{})
	if err != nil || len(got) != 1 || got[0].Report().Status != want {
		t.Fatalf("response status = %+v, %v, want %s", got, err, want)
	}
}

func requestWithNonce(t *testing.T, msg *pki.OCSPRequestMessage, value []byte) []byte {
	t.Helper()
	var wire struct {
		TBS struct {
			List asn1.RawValue
			Exts asn1.RawValue
		}
	}
	if rest, err := asn1.Unmarshal(msg.DER(), &wire); err != nil || len(rest) != 0 {
		t.Fatalf("decode request: %v", err)
	}

	nonceOID := asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 2}
	nonce := der.Seq(der.OID(nonceOID), der.Octets(der.Octets(value)))
	return der.Seq(der.Seq(wire.TBS.List.FullBytes, der.Ctx(2, der.Seq(nonce))))
}

func signedResponse(t *testing.T, request *pki.OCSPRequestMessage, chain testcert.Chain, entry pki.OCSPResponseEntry, at time.Time, profile pki.OCSPProfile) []byte {
	t.Helper()
	raw, err := pki.CreateOCSPBatchResponse(t.Context(), request, []pki.OCSPResponseEntry{entry},
		chain.Root.Raw, chain.RootKey, pki.OCSPBatchResponseOptions{Profile: profile, ProducedAt: at})
	if err != nil {
		t.Fatal(err)
	}

	return raw
}

func responseBody(raw []byte) *http.Response {
	return &http.Response{
		StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {responseType}},
		Body: io.NopCloser(bytes.NewReader(raw)), ContentLength: int64(len(raw)),
	}
}

func newClient(t *testing.T, transport http.RoundTripper, profile pki.OCSPProfile, now func() time.Time) *ocsphttp.Client {
	t.Helper()
	client, err := ocsphttp.NewClient(ocsphttp.ClientConfig{Endpoint: endpoint, HTTPClient: &http.Client{Transport: transport}, Profile: profile, Now: now})
	if err != nil {
		t.Fatal(err)
	}

	return client
}
