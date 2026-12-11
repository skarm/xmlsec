package collect_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/skarm/xmlsec/evidence"
	"github.com/skarm/xmlsec/evidence/collect"
)

func TestEvidenceCollectorSuccessAndConcurrentCalls(t *testing.T) {
	request := []byte("OCSP request binding")
	server := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		data, err := io.ReadAll(req.Body)
		if req.Method != http.MethodPost || req.URL.Path != "/first" || err != nil || !bytes.Equal(data, request) || req.Header.Get("Content-Type") != "application/ocsp-request" {
			t.Error(req.Method, req.URL.Path, data, err, req.Header)
		}
		_, _ = io.WriteString(w, "opaque")
	}))
	c := evidenceCollector(t, server.Client().Transport, collect.Limits{MaxResources: 1, MaxTotalBytes: 6}, nil)
	var workers sync.WaitGroup
	for range 8 {
		workers.Go(func() {
			items, err := c.Collect(t.Context(), []collect.Request{{Kind: evidence.OCSP, URI: "https://evidence.test/first", Method: http.MethodPost, Body: request}})
			if err != nil || len(items) != 1 {
				t.Error(items, err)
				return
			}
			p := items[0].Provenance()
			if string(items[0].Bytes()) != "opaque" || p.URI != "https://evidence.test/first" || p.RequestSHA256 != sha256.Sum256(request) || !p.RetrievedAt.Equal(time.Unix(42, 0)) || len(p.Redirects) != 0 {
				t.Error("incorrect observation", p)
			}
		})
	}
	workers.Wait()
}

func TestEvidenceCollectorPrevalidatesAllRequests(t *testing.T) {
	calls := 0
	c := evidenceCollector(t, transportFunc(func(req *http.Request) (*http.Response, error) {
		calls++
		return evidenceResponse(req, http.StatusOK, io.NopCloser(strings.NewReader("opaque"))), nil
	}), collect.Limits{MaxRequestBytes: 4}, nil)
	first := collect.Request{Kind: evidence.CRL, URI: "https://evidence.test/first"}
	for _, bad := range []collect.Request{
		{Kind: evidence.CRL, URI: "https://attacker.test/"},
		{Kind: "unknown", URI: first.URI},
		{Kind: evidence.CRL, URI: first.URI, Method: http.MethodPost, Body: []byte("x")},
		{Kind: evidence.OCSP, URI: first.URI, Method: http.MethodPost},
		{Kind: evidence.OCSP, URI: first.URI, Method: http.MethodPost, Body: []byte("large")},
		{Kind: evidence.CRL, URI: first.URI, Method: http.MethodGet, Body: []byte("x")},
		{Kind: evidence.CRL, URI: first.URI, Method: http.MethodPut},
	} {
		items, err := c.Collect(t.Context(), []collect.Request{first, bad})
		if items != nil || err == nil || calls != 0 {
			t.Fatal(items, err, calls)
		}
	}
}

func TestEvidenceCollectorRedirectPolicy(t *testing.T) {
	for _, tc := range []struct {
		name      string
		target    string
		method    string
		status    int
		resources int
		redirects int
		hook      func(*http.Request, []*http.Request) error
		want      error
	}{
		{name: "default-deny", target: "https://evidence.test/final", status: 302, resources: 2, want: evidence.ErrLimit},
		{name: "exact-allowlist", target: "https://attacker.test/final", status: 302, resources: 2, redirects: 1, want: evidence.ErrPolicy},
		{name: "request-budget", target: "https://evidence.test/final", status: 302, resources: 1, redirects: 1, want: evidence.ErrLimit},
		{name: "explicit", target: "https://evidence.test/final", status: 302, resources: 2, redirects: 1},
		{name: "post-preserved", target: "https://evidence.test/final", method: http.MethodPost, status: 307, resources: 2, redirects: 1},
		{name: "post-rewritten", target: "https://evidence.test/final", method: http.MethodPost, status: 302, resources: 2, redirects: 1, want: evidence.ErrPolicy},
		{name: "caller-deny", target: "https://evidence.test/final", status: 302, resources: 2, redirects: 1, hook: func(*http.Request, []*http.Request) error { return fs.ErrPermission }, want: fs.ErrPermission},
		{name: "caller-rewrites-target", target: "https://evidence.test/final", status: 302, resources: 2, redirects: 1, hook: func(req *http.Request, _ []*http.Request) error {
			req.URL, _ = url.Parse("https://attacker.test/")
			return nil
		}, want: evidence.ErrPolicy},
		{name: "caller-removes-target", target: "https://evidence.test/final", status: 302, resources: 2, redirects: 1, hook: func(req *http.Request, _ []*http.Request) error {
			req.URL = nil
			return nil
		}, want: evidence.ErrPolicy},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls, closed := 0, 0
			c := evidenceCollector(t, transportFunc(func(req *http.Request) (*http.Response, error) {
				calls++
				if calls == 1 {
					response := evidenceResponse(req, tc.status, &callbackBody{read: func([]byte) (int, error) { return 0, io.EOF }, close: func() error { closed++; return nil }})
					response.Header.Set("Location", tc.target)
					return response, nil
				}
				return evidenceResponse(req, http.StatusOK, io.NopCloser(strings.NewReader("opaque"))), nil
			}), collect.Limits{MaxResources: tc.resources, MaxRedirects: tc.redirects}, tc.hook)
			request := collect.Request{Kind: evidence.OCSP, URI: "https://evidence.test/first", Method: tc.method}
			if tc.method == http.MethodPost {
				request.Body = []byte("request")
			}
			items, err := c.Collect(t.Context(), []collect.Request{request})
			if tc.want != nil {
				if items != nil || !errors.Is(err, tc.want) || calls != 1 || closed != 1 {
					t.Fatal(items, err, calls, closed)
				}
			} else if err != nil || len(items) != 1 || !slices.Equal(items[0].Provenance().Redirects, []string{tc.target}) || calls != 2 || closed != 1 {
				t.Fatal(items, err, calls, closed)
			}
		})
	}
}

func TestEvidenceCollectorFailureLifecycle(t *testing.T) {
	readErr, closeErr := errors.New("reader failed"), errors.New("close failed")
	for _, tc := range []struct {
		name     string
		data     string
		status   int
		perBody  int
		total    int
		readErr  error
		closeErr error
		want     error
		cancel   bool
	}{
		{name: "body-limit", data: "12345", status: 200, perBody: 4, want: evidence.ErrLimit},
		{name: "aggregate-limit", data: "123", status: 200, total: 5, want: evidence.ErrLimit},
		{name: "empty", status: 200, want: evidence.ErrResource},
		{name: "status", data: "ignored", status: 404, want: evidence.ErrResource},
		{name: "read", status: 200, readErr: readErr, want: readErr},
		{name: "close", data: "123", status: 200, closeErr: closeErr, want: closeErr},
		{name: "last-read-cancel", data: "123", status: 200, cancel: true, closeErr: closeErr, want: context.Canceled},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			calls, closed := 0, 0
			c := evidenceCollector(t, transportFunc(func(req *http.Request) (*http.Response, error) {
				calls++
				reader := strings.NewReader(tc.data)
				body := &callbackBody{read: func(p []byte) (int, error) {
					if tc.cancel {
						cancel()
					}
					if tc.readErr != nil {
						return 0, tc.readErr
					}
					return reader.Read(p)
				}, close: func() error { closed++; return tc.closeErr }}
				return evidenceResponse(req, tc.status, body), nil
			}), collect.Limits{MaxBytes: tc.perBody, MaxTotalBytes: tc.total}, nil)
			requests := []collect.Request{{Kind: evidence.CRL, URI: "https://evidence.test/first"}}
			if tc.name == "aggregate-limit" {
				requests = append(requests, requests[0])
			}
			items, err := c.Collect(ctx, requests)
			if items != nil || !errors.Is(err, tc.want) || closed != calls || tc.closeErr != nil && !errors.Is(err, tc.closeErr) {
				t.Fatal(items, err, calls, closed)
			}
		})
	}
}

func TestEvidenceCollectorCancellationAndConfiguration(t *testing.T) {
	calls := 0
	c := evidenceCollector(t, transportFunc(func(req *http.Request) (*http.Response, error) {
		calls++
		<-req.Context().Done()
		return nil, req.Context().Err()
	}), collect.Limits{Timeout: time.Millisecond}, nil)
	request := []collect.Request{{Kind: evidence.CRL, URI: "https://evidence.test/first"}}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if items, err := c.Collect(ctx, request); items != nil || !errors.Is(err, context.Canceled) || calls != 0 {
		t.Fatal(items, err, calls)
	}
	if items, err := c.Collect(t.Context(), request); items != nil || !errors.Is(err, context.DeadlineExceeded) || calls != 1 {
		t.Fatal(items, err, calls)
	}
	for _, uri := range []string{"relative", "http://evidence.test/", "https://user@evidence.test/", "https://evidence.test/#fragment", "ftp://evidence.test/", "https://evidence.test/\\file", "https://evidence.test/\nfile"} {
		if collector, err := collect.NewHTTP(collect.Config{Client: &http.Client{}, AllowedURIs: []string{uri}}); collector != nil || !errors.Is(err, evidence.ErrInput) {
			t.Fatal(uri, collector, err)
		}
	}
	if collector, err := collect.NewHTTP(collect.Config{Client: &http.Client{}, AllowedURIs: []string{"http://evidence.test/"}, AllowHTTP: true}); collector == nil || err != nil {
		t.Fatal(collector, err)
	}
}

func TestEvidenceCollectorPreservesRedirectCloseError(t *testing.T) {
	closeErr := errors.New("redirect close failed")
	calls, closed := 0, 0
	collector := evidenceCollector(t, transportFunc(func(request *http.Request) (*http.Response, error) {
		calls++
		body := &callbackBody{read: func([]byte) (int, error) { return 0, io.EOF }, close: func() error { closed++; return closeErr }}
		response := evidenceResponse(request, http.StatusFound, body)
		response.Header.Set("Location", "https://evidence.test/final")
		return response, nil
	}), collect.Limits{MaxResources: 2, MaxRedirects: 1}, nil)
	observations, err := collector.Collect(t.Context(), []collect.Request{{Kind: evidence.CRL, URI: "https://evidence.test/first"}})
	if observations != nil || !errors.Is(err, closeErr) || !errors.Is(err, evidence.ErrResource) || calls != 1 || closed != 1 {
		t.Fatal(observations, err, calls, closed)
	}
}

func TestEvidenceCollectorClosesTransportErrorResponse(t *testing.T) {
	transportErr, closeErr := errors.New("transport failed"), errors.New("error body close failed")
	closed := 0
	collector := evidenceCollector(t, transportFunc(func(request *http.Request) (*http.Response, error) {
		body := &callbackBody{read: func([]byte) (int, error) { t.Fatal("failed transport body read"); return 0, io.EOF }, close: func() error { closed++; return closeErr }}
		return evidenceResponse(request, http.StatusOK, body), transportErr
	}), collect.Limits{}, nil)
	observations, err := collector.Collect(t.Context(), []collect.Request{{Kind: evidence.CRL, URI: "https://evidence.test/first"}})
	if observations != nil || !errors.Is(err, transportErr) || !errors.Is(err, closeErr) || closed != 1 {
		t.Fatal(observations, err, closed)
	}
}

func TestEvidenceCollectorPreservesRedirectReadFailures(t *testing.T) {
	readErr := errors.New("redirect body read failed")
	for _, name := range []string{"error", "joined-eof", "no-progress", "invalid-count"} {
		t.Run(name, func(t *testing.T) {
			calls, closed, reads := 0, 0, 0
			want := readErr
			switch name {
			case "no-progress":
				want = io.ErrNoProgress
			case "invalid-count":
				want = io.ErrShortBuffer
			}
			collector := evidenceCollector(t, transportFunc(func(request *http.Request) (*http.Response, error) {
				calls++
				body := &callbackBody{read: func(dst []byte) (int, error) {
					reads++
					switch name {
					case "error":
						return 0, readErr
					case "joined-eof":
						return 0, errors.Join(io.EOF, readErr)
					case "invalid-count":
						return len(dst) + 1, nil
					default:
						return 0, nil
					}
				}, close: func() error { closed++; return nil }}
				response := evidenceResponse(request, http.StatusFound, body)
				response.Header.Set("Location", "https://evidence.test/final")
				return response, nil
			}), collect.Limits{MaxResources: 2, MaxRedirects: 1}, nil)
			observations, err := collector.Collect(t.Context(), []collect.Request{{Kind: evidence.CRL, URI: "https://evidence.test/first"}})
			if observations != nil || !errors.Is(err, want) || calls != 1 || closed != 1 || reads < 1 || reads > 100 {
				t.Fatal(observations, err, calls, closed, reads)
			}
		})
	}
}

func BenchmarkEvidenceCollect(b *testing.B) {
	for _, size := range []int{256, 16 << 10, 1 << 20} {
		b.Run(strconv.Itoa(size), func(b *testing.B) {
			raw := bytes.Repeat([]byte("a"), size)
			digest := sha256.Sum256(raw)
			c := evidenceCollector(b, transportFunc(func(req *http.Request) (*http.Response, error) {
				return evidenceResponse(req, http.StatusOK, io.NopCloser(bytes.NewReader(raw))), nil
			}), collect.Limits{}, nil)
			requests := []collect.Request{{Kind: evidence.CRL, URI: "https://evidence.test/first"}}
			b.ReportAllocs()
			b.SetBytes(int64(size))
			for b.Loop() {
				items, err := c.Collect(b.Context(), requests)
				if err != nil || len(items) != 1 || items[0].Size() != size || items[0].DigestSHA256() != digest {
					b.Fatal(err)
				}
			}
		})
	}
}

func TestEvidenceCollectTo(t *testing.T) {
	for _, failClose := range []bool{false, true} {
		t.Run(strconv.FormatBool(failClose), func(t *testing.T) {
			parent := t.TempDir()
			store, err := evidence.NewStore(parent, 32)
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			calls, closed := 0, 0
			late := errors.New("body close")
			collector := evidenceCollector(t, transportFunc(func(req *http.Request) (*http.Response, error) {
				calls++
				return evidenceResponse(req, http.StatusOK, &callbackBody{read: strings.NewReader("opaque").Read, close: func() error {
					closed++
					if failClose && closed == 2 {
						return late
					}
					return nil
				}}), nil
			}), collect.Limits{MaxBytes: 8, MaxTotalBytes: 16}, nil)
			items, err := collector.CollectTo(t.Context(), store, []collect.Request{{Kind: evidence.CRL, URI: "https://evidence.test/first"}, {Kind: evidence.CRL, URI: "https://evidence.test/first"}})
			if calls != 2 || closed != 2 {
				t.Fatal(calls, closed)
			}
			if failClose {
				if items != nil || !errors.Is(err, late) {
					t.Fatal(items, err)
				}
				// Rollback must release both stored resources and the failed final one.
				item, err := store.PutReader(t.Context(), evidence.CRL, strings.NewReader(strings.Repeat("x", 32)), evidence.Provenance{}, 32)
				if err != nil {
					t.Fatal(err)
				}
				if err := item.Close(); err != nil {
					t.Fatal(err)
				}
			} else {
				if err != nil || len(items) != 2 {
					t.Fatal(items, err)
				}
				for _, item := range items {
					reader, err := item.Open(t.Context())
					if err != nil {
						t.Fatal(err)
					}
					got, err := io.ReadAll(reader)
					err = errors.Join(err, reader.Close(), item.Close())
					if err != nil || string(got) != "opaque" {
						t.Fatal(string(got), err)
					}
				}
			}
		})
	}
}

func evidenceCollector(t testing.TB, transport http.RoundTripper, limits collect.Limits, hook func(*http.Request, []*http.Request) error) *collect.HTTP {
	t.Helper()
	c, err := collect.NewHTTP(collect.Config{Client: &http.Client{Transport: transport, CheckRedirect: hook}, AllowedURIs: []string{"https://evidence.test/first", "https://evidence.test/final"}, Limits: limits, Now: func() time.Time { return time.Unix(42, 0) }})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func evidenceResponse(req *http.Request, status int, body io.ReadCloser) *http.Response {
	return &http.Response{StatusCode: status, Header: make(http.Header), Body: body, Request: req}
}

type callbackBody struct {
	read  func([]byte) (int, error)
	close func() error
}

func (r *callbackBody) Read(p []byte) (int, error) { return r.read(p) }

func (r *callbackBody) Close() error { return r.close() }
