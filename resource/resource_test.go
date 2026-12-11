package resource_test

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/skarm/xmlsec/resource"
)

const fsBaseURI = "embed:/"

func TestResolversRejectEmptyFragments(t *testing.T) {
	for _, kind := range []string{"filesystem", "HTTP"} {
		t.Run(kind, func(t *testing.T) {
			calls := 0
			var resolver resource.Resolver
			var base string

			if kind == "filesystem" {
				base = fsBaseURI
				adapter, err := resource.NewFSResolver(resource.FSConfig{BaseURI: base, FS: openFunc(func(name string) (fs.File, error) {
					calls++
					if name != "file#" {
						t.Errorf("unexpected resource: %q", name)
					}

					return &testFile{}, nil
				})})
				if err != nil {
					t.Fatal(err)
				}

				resolver = adapter
			} else {
				base = "https://resource.test/"
				adapter, err := resource.NewHTTPResolver(resource.HTTPConfig{AllowedOrigins: []string{"https://resource.test"}, Client: &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
					calls++
					if req.URL.Path != "/file#" {
						t.Errorf("unexpected resource: %q", req.URL.Path)
					}

					return testResponse(req, http.StatusOK, io.NopCloser(strings.NewReader(""))), nil
				})}})
				if err != nil {
					t.Fatal(err)
				}

				resolver = adapter
			}

			for _, suffix := range []string{"#", "#fragment"} {
				stream, err := resolver.Resolve(t.Context(), base+"file"+suffix)
				if stream != nil {
					_ = stream.Close()
				}

				if stream != nil || !errors.Is(err, resource.ErrPolicy) || calls != 0 {
					t.Fatalf("fragment %q opened a resource: %v, calls=%d", suffix, err, calls)
				}
			}

			// An encoded '#' belongs to the path and is not a fragment delimiter.
			stream, err := resolver.Resolve(t.Context(), base+"file%23")
			if err != nil || stream == nil || calls != 1 {
				t.Fatalf("encoded path rejected: %v, calls=%d", err, calls)
			}

			if err := stream.Close(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestResolverConfigurationRejectsEmptyFragments(t *testing.T) {
	filesystem := openFunc(func(string) (fs.File, error) { t.Fatal("unexpected filesystem access"); return nil, fs.ErrNotExist })
	if adapter, err := resource.NewFSResolver(resource.FSConfig{BaseURI: fsBaseURI + "#", FS: filesystem}); adapter != nil || !errors.Is(err, resource.ErrInput) {
		t.Fatalf("fragment-bearing base accepted: %v", err)
	}

	if adapter, err := resource.NewHTTPResolver(resource.HTTPConfig{AllowedOrigins: []string{"https://resource.test#"}, Client: &http.Client{}}); adapter != nil || !errors.Is(err, resource.ErrInput) {
		t.Fatalf("fragment-bearing origin accepted: %v", err)
	}
}

func TestHTTPResolverRequiresOriginHostname(t *testing.T) {
	for _, origin := range []string{"https://:8443", "http://:8080"} {
		resolver, err := resource.NewHTTPResolver(resource.HTTPConfig{
			Client: &http.Client{}, AllowedOrigins: []string{origin},
		})
		if resolver != nil || !errors.Is(err, resource.ErrInput) {
			t.Errorf("origin %q: got resolver %v and error %v, want ErrInput", origin, resolver, err)
		}
	}
	for _, origin := range []string{"https://resource.test:8443", "http://[::1]:8080"} {
		if _, err := resource.NewHTTPResolver(resource.HTTPConfig{
			Client: &http.Client{}, AllowedOrigins: []string{origin},
		}); err != nil {
			t.Errorf("origin %q: %v", origin, err)
		}
	}
}

func TestHTTPResolverRechecksCallerRedirectChanges(t *testing.T) {
	calls, closed := 0, 0
	resolver, err := resource.NewHTTPResolver(resource.HTTPConfig{
		AllowedOrigins: []string{"https://resource.test"},
		Client: &http.Client{
			CheckRedirect: func(req *http.Request, _ []*http.Request) error {
				req.URL, _ = url.Parse("https://attacker.test/changed")
				return nil
			},
			Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				calls++
				if calls > 1 {
					return testResponse(req, http.StatusOK, io.NopCloser(strings.NewReader("opaque"))), nil
				}
				response := testResponse(req, http.StatusFound, &callbackBody{read: func([]byte) (int, error) { return 0, io.EOF }, close: func() error { closed++; return nil }})
				response.Header.Set("Location", "https://resource.test/final")
				return response, nil
			}),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	stream, err := resolver.Resolve(t.Context(), "https://resource.test/initial")
	if stream != nil || !errors.Is(err, resource.ErrPolicy) || calls != 1 || closed != 1 {
		t.Fatal(stream, err, calls, closed)
	}
}

func TestFSResolverRejectsNilFiles(t *testing.T) {
	var typedNil *testFile
	for _, file := range []fs.File{nil, typedNil} {
		resolver, err := resource.NewFSResolver(resource.FSConfig{BaseURI: fsBaseURI, FS: openFunc(func(string) (fs.File, error) { return file, nil })})
		if err != nil {
			t.Fatal(err)
		}

		stream, err := resolver.Resolve(t.Context(), "embed:/file")
		if stream != nil || !errors.Is(err, resource.ErrResource) {
			t.Fatal(stream, err)
		}
	}
}

func TestFSResolverClosesFileReturnedWithError(t *testing.T) {
	openErr, closeErr := errors.New("open failed"), errors.New("close failed")
	file := &testFile{closeErr: closeErr}

	resolver, err := resource.NewFSResolver(resource.FSConfig{BaseURI: fsBaseURI, FS: openFunc(func(string) (fs.File, error) { return file, openErr })})
	if err != nil {
		t.Fatal(err)
	}

	stream, err := resolver.Resolve(t.Context(), "embed:/file")
	if stream != nil || !errors.Is(err, resource.ErrResource) || !errors.Is(err, openErr) || !errors.Is(err, closeErr) || file.closes != 1 {
		t.Fatal(stream, err, file.closes)
	}
}

func TestFSResolverClosesAfterCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	closeErr := errors.New("close failed")
	file := &testFile{closeErr: closeErr}

	resolver, err := resource.NewFSResolver(resource.FSConfig{BaseURI: fsBaseURI, FS: openFunc(func(string) (fs.File, error) { cancel(); return file, nil })})
	if err != nil {
		t.Fatal(err)
	}

	stream, err := resolver.Resolve(ctx, "embed:/file")
	if stream != nil || !errors.Is(err, context.Canceled) || !errors.Is(err, closeErr) || file.closes != 1 {
		t.Fatal(stream, err, file.closes)
	}
}

func TestHTTPStatusFailureClosesBodyAndPreservesCloseError(t *testing.T) {
	closeErr := errors.New("close failed")
	file := &testFile{closeErr: closeErr}

	resolver, err := resource.NewHTTPResolver(resource.HTTPConfig{AllowedOrigins: []string{"https://resource.test"}, Client: &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusNotFound, Body: file, Header: make(http.Header), Request: req}, nil
	})}})
	if err != nil {
		t.Fatal(err)
	}

	stream, err := resolver.Resolve(t.Context(), "https://resource.test/missing")
	if stream != nil || !errors.Is(err, resource.ErrResource) || !errors.Is(err, closeErr) || file.closes != 1 {
		t.Fatal(stream, err, file.closes)
	}
}

func TestHTTPResolverClosesResponseReturnedWithTransportError(t *testing.T) {
	transportErr, closeErr := errors.New("transport failed"), errors.New("close failed")
	file := &testFile{closeErr: closeErr}
	resolver, err := resource.NewHTTPResolver(resource.HTTPConfig{
		AllowedOrigins: []string{"https://resource.test"},
		Client: &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			return testResponse(req, http.StatusOK, file), transportErr
		})},
	})
	if err != nil {
		t.Fatal(err)
	}

	stream, err := resolver.Resolve(t.Context(), "https://resource.test/value")
	if stream != nil || !errors.Is(err, resource.ErrResource) || !errors.Is(err, transportErr) || !errors.Is(err, closeErr) || file.closes != 1 {
		t.Fatal(stream, err, file.closes)
	}
}

func TestHTTPResolverRejectsTypedNilResponseBody(t *testing.T) {
	var body *testFile
	resolver, err := resource.NewHTTPResolver(resource.HTTPConfig{
		AllowedOrigins: []string{"https://resource.test"},
		Client: &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			return testResponse(req, http.StatusOK, body), nil
		})},
	})
	if err != nil {
		t.Fatal(err)
	}
	stream, err := resolver.Resolve(t.Context(), "https://resource.test/value")
	if stream != nil || !errors.Is(err, resource.ErrResource) {
		t.Fatal("unusable body accepted", stream, err)
	}
}

func TestFSResolverRejectsTypedNilFilesystem(t *testing.T) {
	var filesystem openFunc
	if resolver, err := resource.NewFSResolver(resource.FSConfig{BaseURI: fsBaseURI, FS: filesystem}); resolver != nil || !errors.Is(err, resource.ErrInput) {
		t.Fatal(resolver, err)
	}
}

func TestHTTPResolverCancellationAtOpenAndFinalRead(t *testing.T) {
	for _, duringOpen := range []bool{false, true} {
		t.Run(strconv.FormatBool(duringOpen), func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()

			closes := 0
			body := &callbackBody{read: func(p []byte) (int, error) {
				cancel()
				return copy(p, "complete"), io.EOF
			}, close: func() error { closes++; return nil }}

			resolver, err := resource.NewHTTPResolver(resource.HTTPConfig{AllowedOrigins: []string{"https://resource.test"}, Client: &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				if duringOpen {
					cancel()
				}

				return &http.Response{StatusCode: http.StatusOK, Body: body, Header: make(http.Header), Request: req}, nil
			})}})
			if err != nil {
				t.Fatal(err)
			}

			reader, err := resolver.Resolve(ctx, "https://resource.test/value")
			if duringOpen {
				if reader != nil || !errors.Is(err, context.Canceled) || closes != 1 {
					t.Fatal(reader, err, closes)
				}

				return
			}

			if err != nil {
				t.Fatal(err)
			}

			data, err := io.ReadAll(reader)

			closeErr := reader.Close()
			if string(data) != "complete" || !errors.Is(err, context.Canceled) || closeErr != nil || closes != 1 {
				t.Fatal(string(data), err, closeErr, closes)
			}
		})
	}
}

func TestHTTPResolverCookieJarConfiguration(t *testing.T) {
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}

	var absent *cookiejar.Jar
	for _, tc := range []struct {
		name string
		jar  http.CookieJar
		want error
	}{
		{name: "typed nil", jar: absent, want: resource.ErrInput},
		{name: "plain nil"},
		{name: "initialized", jar: jar},
	} {
		t.Run(tc.name, func(t *testing.T) {
			adapter, err := resource.NewHTTPResolver(resource.HTTPConfig{
				Client:         &http.Client{Jar: tc.jar},
				AllowedOrigins: []string{"https://evidence.test"},
			})
			if !errors.Is(err, tc.want) || (adapter == nil) != (tc.want != nil) {
				t.Fatalf("adapter = %v, error = %v; want error %v", adapter, err, tc.want)
			}
		})
	}
}

type openFunc func(string) (fs.File, error)

func (f openFunc) Open(name string) (fs.File, error) { return f(name) }

type testFile struct {
	closes   int
	closeErr error
}

func (f *testFile) Read([]byte) (int, error) { panic("unexpected read") }

func (f *testFile) Stat() (fs.FileInfo, error) { panic("unexpected stat") }

func (f *testFile) Close() error { f.closes++; return f.closeErr }

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

type callbackBody struct {
	read  func([]byte) (int, error)
	close func() error
}

func (r *callbackBody) Read(p []byte) (int, error) { return r.read(p) }

func (r *callbackBody) Close() error { return r.close() }

func TestHTTPResolverRejectsMalformedQueryEscapes(t *testing.T) {
	calls := 0
	wantQuery := "x=%23%2f%25+value;other=yes"
	resolver, err := resource.NewHTTPResolver(resource.HTTPConfig{
		AllowedOrigins: []string{"https://resource.test"},
		Client: &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			calls++
			if req.URL.RawQuery != wantQuery {
				t.Errorf("query changed: %q", req.URL.RawQuery)
			}

			return testResponse(req, http.StatusOK, io.NopCloser(strings.NewReader("body"))), nil
		})},
	})
	if err != nil {
		t.Fatal(err)
	}

	for _, query := range []string{"x=%zz", "x=%", "x=%0"} {
		stream, err := resolver.Resolve(t.Context(), "https://resource.test/file?"+query)
		if stream != nil {
			_ = stream.Close()
		}

		if stream != nil || !errors.Is(err, resource.ErrPolicy) || calls != 0 {
			t.Errorf("malformed query %q: stream=%v, err=%v, calls=%d", query, stream, err, calls)
		}
	}

	calls = 0
	stream, err := resolver.Resolve(t.Context(), "https://resource.test/file?"+wantQuery)
	if err != nil || stream == nil || calls != 1 {
		t.Fatalf("valid encoded query rejected: %v, calls=%d", err, calls)
	}

	if err := stream.Close(); err != nil {
		t.Fatal(err)
	}
}

func testResponse(req *http.Request, status int, body io.ReadCloser) *http.Response {
	return &http.Response{StatusCode: status, Header: make(http.Header), Body: body, Request: req}
}
