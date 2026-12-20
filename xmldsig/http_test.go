package xmldsig_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/skarm/xmlsec/xmldsig"
)

const (
	httpOriginal    = "https://example.test/entry/main"
	httpDestination = "https://example.test/data/manifest.xml"
	httpPayload     = "https://example.test/data/payload"
	httpType        = "application/xml; charset=UTF-8"
)

func TestHTTPManifest(t *testing.T) {
	const content = "this is the payload"
	manifest := `<ds:Manifest xmlns:ds="` + xmldsig.Namespace + `" Id="leaf">` + externalManifestReference("payload", "", []byte(content)) + `</ds:Manifest>`
	var opened, closed int
	media := httpType
	resolver, err := xmldsig.NewHTTPResolver(xmldsig.HTTPConfig{AllowedURIs: []string{httpOriginal, httpDestination, httpPayload}, MaxRedirects: 1, Fetch: func(_ context.Context, uri string) (*http.Response, error) {
		opened++
		var body string
		response := &http.Response{StatusCode: 200, Header: make(http.Header)}
		switch uri {
		case httpOriginal:
			response.StatusCode = 302
			response.Header.Set("Location", "../data/manifest.xml")
			body = "redirect body is never digested"
		case httpDestination:
			response.Header.Set("Content-Type", media)
			body = manifest
		case httpPayload:
			body = content
		default:
			t.Fatal(uri)
		}
		response.Body = &countClose{Reader: strings.NewReader(body), n: &closed}
		return response, nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	opts := xmldsig.SignatureOptions{ExpectedURIs: []string{httpOriginal}, Manifests: xmldsig.ManifestPolicy{Mode: xmldsig.ManifestRecursive, AllowExternal: true}, External: &xmldsig.ExternalReferences{BaseURI: "https://example.test/sig", AllowedURIs: []string{httpOriginal, httpPayload}, Resolver: resolver}}
	d := graphDoc(t, `<message/>`)
	draft, s, err := xmldsig.BuildTemplate(t.Context(), d, d.Root(), xmldsig.SignatureTemplate{SignatureMethod: xmldsig.ECDSASHA256, References: []xmldsig.ReferenceTemplate{{URI: httpOriginal, Type: xmldsig.ManifestType}}})
	if err != nil {
		t.Fatal(err)
	}
	key := graphKey(t)
	signed, err := xmldsig.SignTemplate(t.Context(), draft, s, key, xmldsig.TemplateSignOptions{Validation: opts})
	if err != nil {
		t.Fatal(err)
	}
	verify := func() (*xmldsig.SignatureResult, error) {
		return xmldsig.VerifySignature(t.Context(), signed, xmldsig.Signatures(signed)[0], key.Public(), opts)
	}
	result, err := verify()
	if err != nil {
		t.Fatal(err)
	}
	ref := result.References()[0]
	m, ok := ref.HTTPMetadata()
	if !ok || ref.ResourceURI() != httpOriginal || m.FinalURI != httpDestination || m.StatusCode != 200 || m.ContentType != httpType || m.Charset != "UTF-8" || !slices.Equal(m.Redirects, []xmldsig.HTTPRedirect{{URI: httpOriginal, Location: httpDestination, StatusCode: 302}}) {
		t.Fatal(m)
	}
	if result.Manifests()[0].ResourceURI() != httpDestination || result.Manifests()[0].References()[0].ResourceURI() != httpPayload {
		t.Fatal("retrieval base")
	}
	m.Redirects[0].URI = "changed"
	if _, err := ref.WriteDigestInput(t.Context(), io.Discard); err != nil {
		t.Fatal(err)
	}
	media = "text/xml"
	if _, err := ref.WriteDigestInput(t.Context(), io.Discard); !errors.Is(err, xmldsig.ErrReference) {
		t.Fatal(err)
	}
	opts.External.Limits = xmldsig.ResourceLimits{MaxResourceBytes: 5}
	if got, err := verify(); got != nil || !errors.Is(err, xmldsig.ErrPolicy) {
		t.Fatal(got, err)
	}
	if opened == 0 || opened != closed {
		t.Fatal(opened, closed)
	}
}

func TestHTTPPolicy(t *testing.T) {
	const downgrade = "http://example.test/plain"
	for _, tc := range []struct {
		code, limit     int
		location, media string
		calls           int
	}{
		{301, 0, httpDestination, "", 1},
		{302, 1, httpOriginal, "", 1},
		{303, 1, downgrade, "", 1},
		{307, 1, "//other.test/x", "", 1},
		{308, 1, httpDestination + "#part", "", 1},
		{307, 1, httpDestination, "", 2},
		{302, 1, "", "", 1},
		{305, 1, httpDestination, "", 1},
		{206, 1, "", "", 1},
		{404, 1, "", "", 1},
		{200, 1, "", "application/xml; bad", 1},
	} {
		var opened, closed int
		resolver, err := xmldsig.NewHTTPResolver(xmldsig.HTTPConfig{AllowedURIs: []string{httpOriginal, httpDestination, downgrade}, MaxRedirects: tc.limit, Fetch: func(_ context.Context, _ string) (*http.Response, error) {
			opened++
			header := make(http.Header)
			if tc.location != "" {
				header.Set("Location", tc.location)
			}
			if tc.media != "" {
				header.Set("Content-Type", tc.media)
			}
			return &http.Response{StatusCode: tc.code, Header: header, Body: &countClose{Reader: strings.NewReader("x"), n: &closed}}, nil
		}})
		if err != nil {
			t.Fatal(err)
		}
		if got, err := resolver.Resolve(t.Context(), httpOriginal); got != nil || err == nil || opened != tc.calls || closed != opened {
			t.Fatal(tc, got, err, opened, closed)
		}
	}
}

type redirectTransport func(*http.Request) (*http.Response, error)

func (f redirectTransport) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

// TestHTTPRedirectNetHTTP compares the redirect trace with the standard
// library's client using a deterministic transport without network access.
func TestHTTPRedirectNetHTTP(t *testing.T) {
	for _, code := range []int{301, 302, 303, 307, 308} {
		var trace []string
		fetch := func(_ context.Context, uri string) (*http.Response, error) {
			trace = append(trace, uri)
			h := make(http.Header)
			status := 200
			if uri == httpOriginal {
				h.Set("Location", "../data/manifest.xml")
				status = code
			} else if uri != httpDestination {
				return nil, errors.New("unexpected redirect target: " + uri)
			}
			return &http.Response{StatusCode: status, Header: h, Body: http.NoBody}, nil
		}
		client := http.Client{Transport: redirectTransport(func(req *http.Request) (*http.Response, error) { return fetch(req.Context(), req.URL.String()) })}
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, httpOriginal, nil)
		if err != nil {
			t.Fatal(err)
		}
		response, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		if err := response.Body.Close(); err != nil {
			t.Fatal(err)
		}
		want := trace
		trace = nil
		resolver, err := xmldsig.NewHTTPResolver(xmldsig.HTTPConfig{Fetch: fetch, AllowedURIs: []string{httpOriginal, httpDestination}, MaxRedirects: 1})
		if err != nil {
			t.Fatal(err)
		}
		body, err := resolver.Resolve(t.Context(), httpOriginal)
		if err != nil {
			t.Fatal(code, err)
		}
		if err := body.Close(); err != nil {
			t.Fatal(err)
		}
		if len(want) != 2 || !slices.Equal(want, trace) {
			t.Fatal(want, trace)
		}
	}
}

func TestHTTPFetchBoundary(t *testing.T) {
	var calls, closed int
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, httpDestination, nil)
	if err != nil {
		t.Fatal(err)
	}
	cfg := xmldsig.HTTPConfig{AllowedURIs: []string{httpOriginal}, Fetch: func(_ context.Context, _ string) (*http.Response, error) {
		calls++
		response := &http.Response{StatusCode: 200, Body: &countClose{Reader: strings.NewReader("x"), n: &closed}}
		switch calls {
		case 1:
			response.Request = req
		case 2:
			return response, io.ErrUnexpectedEOF
		case 3:
			cancel()
		}
		return response, nil
	}}
	for _, uri := range []string{"", "relative", "file:///test", "https://u@example.test/foo", httpOriginal + "#fragment"} {
		invalid := cfg
		invalid.AllowedURIs = []string{uri}
		if got, err := xmldsig.NewHTTPResolver(invalid); got != nil || !errors.Is(err, xmldsig.ErrPolicy) {
			t.Fatal(uri, got, err)
		}
	}
	resolver, err := xmldsig.NewHTTPResolver(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cfg.AllowedURIs[0] = httpDestination
	if got, err := resolver.Resolve(ctx, httpDestination); got != nil || !errors.Is(err, xmldsig.ErrPolicy) || calls != 0 {
		t.Fatal(got, err, calls)
	}
	for _, expected := range []error{xmldsig.ErrPolicy, io.ErrUnexpectedEOF, context.Canceled, context.Canceled} {
		if got, err := resolver.Resolve(ctx, httpOriginal); got != nil || !errors.Is(err, expected) {
			t.Fatal(got, err, expected)
		}
	}
	if calls != 3 || closed != 3 {
		t.Fatal(calls, closed)
	}
}
