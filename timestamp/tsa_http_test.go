package timestamp_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/pki"
	"github.com/skarm/xmlsec/timestamp"
)

const (
	testTSAQueryType = "application/timestamp-query"
	testTSAReplyType = "application/timestamp-reply"
)

func TestTSAHTTPPOST(t *testing.T) {
	chain := testcert.New(t)
	request, err := timestamp.CreateRequest(t.Context(), []byte("TSA HTTP"), timestamp.RequestOptions{})
	if err != nil {
		t.Fatal(err)
	}
	query := request.DER()
	c := testTSAConfig(chain)
	c.MaxRequestBytes = len(query)
	service, err := timestamp.NewTSA(c)
	if err != nil {
		t.Fatal(err)
	}

	handler := http.NewServeMux()
	handler.Handle("/tsa", service)
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/tsa", bytes.NewReader(query))
	r.Header.Set("Content-Type", testTSAQueryType)
	record := httptest.NewRecorder()
	handler.ServeHTTP(record, r)
	checkTimestampHTTPHeaders(t, record)

	evidence := pki.Evidence{CRLs: [][]byte{testcert.CRL(t, chain)}}
	result, err := verifier(t, chain).VerifyResponse(t.Context(), record.Body.Bytes(), request, testcert.Now(), evidence)
	if err != nil || result.Info().SerialNumber().Int64() != 1 {
		t.Fatal("HTTP reply did not contain a verified timestamp", err)
	}

	r = httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/tsa", bytes.NewReader([]byte{0x30, 0x80}))
	r.Header.Set("Content-Type", testTSAQueryType)
	record = httptest.NewRecorder()
	handler.ServeHTTP(record, r)
	checkTimestampHTTPHeaders(t, record)
	checkTSARejection(t, record.Body.Bytes(), 5)
}

func TestTSAHTTPFramingFailures(t *testing.T) {
	request, err := timestamp.CreateRequest(t.Context(), []byte("query"), timestamp.RequestOptions{})
	if err != nil {
		t.Fatal(err)
	}

	body := request.DER()
	config := testTSAConfig(testcert.New(t))
	config.MaxRequestBytes = len(body)
	config.NextSerial = func(context.Context) (*big.Int, error) {
		t.Fatal("allocated serial on invalid HTTP request")
		return nil, nil
	}
	service, err := timestamp.NewTSA(config)
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name   string
		change func(*http.Request)
		code   int
	}{
		{"GET", func(r *http.Request) { r.Method = http.MethodGet }, http.StatusMethodNotAllowed},
		{"HEAD", func(r *http.Request) { r.Method = http.MethodHead }, http.StatusMethodNotAllowed},
		{"missing media type", func(r *http.Request) { r.Header.Del("Content-Type") }, http.StatusUnsupportedMediaType},
		{"wrong media type", func(r *http.Request) { r.Header.Set("Content-Type", testTSAReplyType) }, http.StatusUnsupportedMediaType},
		{"duplicate media type", func(r *http.Request) { r.Header.Add("Content-Type", testTSAQueryType) }, http.StatusUnsupportedMediaType},
		{"encoded body", func(r *http.Request) { r.Header.Set("Content-Encoding", "gzip") }, http.StatusUnsupportedMediaType},
		{"stacked identity", func(r *http.Request) { r.Header.Set("Content-Encoding", "identity, identity") }, http.StatusUnsupportedMediaType},
		{"known oversize body", func(r *http.Request) { r.ContentLength = int64(len(body) + 1) }, http.StatusRequestEntityTooLarge},
		{"unknown oversize body", func(r *http.Request) {
			r.ContentLength = -1
			r.Body = io.NopCloser(io.MultiReader(bytes.NewReader(body), bytes.NewReader([]byte{0xff})))
		}, http.StatusRequestEntityTooLarge},
		{"shorter than declared", func(r *http.Request) { r.Body = io.NopCloser(bytes.NewReader(body[:len(body)-1])) }, http.StatusBadRequest},
		{"truncated transfer", func(r *http.Request) { r.Body = io.NopCloser(failingReader{errors.New("transfer failed")}) }, http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/tsa", bytes.NewReader(body))
			r.Header.Set("Content-Type", testTSAQueryType)
			tc.change(r)
			record := httptest.NewRecorder()
			service.ServeHTTP(record, r)
			if record.Code != tc.code || record.Header().Get("Content-Type") == testTSAReplyType || record.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("HTTP result = %d, %v, want status %d and an HTTP error", record.Code, record.Header(), tc.code)
			}
			if tc.code == http.StatusMethodNotAllowed && record.Header().Get("Allow") != http.MethodPost {
				t.Fatalf("Allow = %q, want POST", record.Header().Get("Allow"))
			}
		})
	}
}

func TestTSAHTTPCancellationStopsBeforeReadingOrSigning(t *testing.T) {
	config := testTSAConfig(testcert.New(t))
	config.NextSerial = func(context.Context) (*big.Int, error) {
		t.Fatal("allocated serial on canceled HTTP request")
		return nil, nil
	}
	service, err := timestamp.NewTSA(config)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	r := httptest.NewRequestWithContext(ctx, http.MethodPost, "/tsa", panicReader{})
	r.Header.Set("Content-Type", testTSAQueryType)
	record := httptest.NewRecorder()
	service.ServeHTTP(record, r)
	if record.Body.Len() != 0 || record.Header().Get("Content-Type") != "" {
		t.Fatal("handler wrote a response to canceled HTTP request")
	}
}

func checkTimestampHTTPHeaders(t testing.TB, record *httptest.ResponseRecorder) {
	t.Helper()
	h := record.Header()
	if record.Code != http.StatusOK || h.Get("Content-Type") != testTSAReplyType || h.Get("Content-Length") != strconv.Itoa(record.Body.Len()) ||
		h.Get("Cache-Control") != "no-store" || h.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("timestamp HTTP reply = %d, %v, %d bytes", record.Code, h, record.Body.Len())
	}
}
