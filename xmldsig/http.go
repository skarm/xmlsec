package xmldsig

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/nilcheck"
	"github.com/skarm/xmlsec/internal/uriref"
)

// HTTPConfig authorizes single-hop HTTP retrieval for external references.
// No client, transport, proxy, cookie or redirect policy is installed implicitly.
type HTTPConfig struct {
	// Fetch must issue a single GET for the exact URI, without following
	// redirects. It must honor context cancellation and enforce transport,
	// credential and header limits. The resolver owns any returned body.
	Fetch func(context.Context, string) (*http.Response, error)
	// AllowedURIs lists exact absolute HTTP(S) URIs, including redirect targets.
	// ExternalReferences.AllowedURIs separately controls signed references.
	AllowedURIs []string
	// MaxRedirects permits up to ten redirects. Zero disables redirects.
	MaxRedirects int
}

// HTTPRedirect records one authorized hop.
type HTTPRedirect struct {
	// URI identifies the response carrying the redirect.
	URI string
	// StatusCode is the HTTP redirection status.
	StatusCode int
	// Location is the resolved destination URI.
	Location string
}

// HTTPMetadata describes transport context, which the reference digest does
// not authenticate. ContentType retains the final MIME parameters verbatim.
type HTTPMetadata struct {
	// FinalURI is the retrieval base after authorized redirects.
	FinalURI string
	// StatusCode is the final HTTP response status.
	StatusCode int
	// ContentType retains the final response's Content-Type, if present.
	ContentType string
	// Charset is the parsed charset parameter, if specified.
	Charset string
	// Redirects lists hops in retrieval order.
	Redirects []HTTPRedirect
}

// HTTPResolver is an explicit application-backed [Resolver]. Like other
// resolvers it relies on the consuming XMLDSig operation to bound body bytes.
type HTTPResolver struct {
	fetch   func(context.Context, string) (*http.Response, error)
	allowed map[string]*url.URL
	limit   int
}

const maxHTTPFieldBytes = 8192

// NewHTTPResolver snapshots a bounded URI allowlist. It rejects credentials,
// fragments and non-HTTP schemes. The callback must support concurrent use.
func NewHTTPResolver(config HTTPConfig) (*HTTPResolver, error) {
	if config.Fetch == nil || config.MaxRedirects < 0 || config.MaxRedirects > 10 || len(config.AllowedURIs) == 0 || len(config.AllowedURIs) > maximumAllowedURIs {
		return nil, ErrPolicy
	}

	r := &HTTPResolver{fetch: config.Fetch, limit: config.MaxRedirects, allowed: make(map[string]*url.URL, len(config.AllowedURIs))}
	for _, uri := range config.AllowedURIs {
		if len(uri) > maxHTTPFieldBytes {
			return nil, ErrPolicy
		}

		u, err := uriref.Base(uri)
		if err != nil || u == nil || u.User != nil || u.Hostname() == "" || (u.Scheme != lexicon.SchemeHTTP && u.Scheme != lexicon.SchemeHTTPS) || r.allowed[uri] != nil {
			return nil, ErrPolicy
		}

		r.allowed[uri] = u
	}

	return r, nil
}

type httpEntity struct {
	io.ReadCloser
	ctx      context.Context
	metadata HTTPMetadata
}

func (e *httpEntity) Read(p []byte) (int, error) {
	if err := e.ctx.Err(); err != nil {
		return 0, err
	}

	return e.ReadCloser.Read(p)
}

func (e *httpEntity) MediaType() string { return e.metadata.ContentType }

// HTTPMetadata returns an owned snapshot for successful HTTP references.
// ResourceURI continues to identify the originally authorized resolver request.
func (r ReferenceResult) HTTPMetadata() (HTTPMetadata, bool) {
	if r.external == nil || r.external.http == nil {
		return HTTPMetadata{}, false
	}

	m := *r.external.http
	m.Redirects = slices.Clone(m.Redirects)

	return m, true
}

// Resolve follows authorized redirects and exposes only a 200 entity body.
// Use Proxy (305), HTTPS downgrades and fragment selection are unsupported.
func (r *HTTPResolver) Resolve(ctx context.Context, uri string) (io.ReadCloser, error) {
	if ctx == nil || r == nil || r.allowed[uri] == nil {
		return nil, ErrPolicy
	}

	var metadata HTTPMetadata

	seen := make(map[string]bool)

	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		if seen[uri] {
			return nil, fmt.Errorf("%w: HTTP redirect cycle", ErrPolicy)
		}

		seen[uri] = true

		response, err := r.fetch(ctx, uri)
		if err != nil || ctx.Err() != nil {
			return nil, errors.Join(err, ctx.Err(), closeHTTPBody(response))
		}

		if response == nil {
			return nil, ErrReference
		}

		// A callback backed by an auto-following client may have skipped the
		// allowlist. Reject evidence of a different request before using bytes.
		if req := response.Request; req != nil && (req.Response != nil || req.Method != http.MethodGet || req.URL == nil || req.URL.String() != uri) {
			return nil, errors.Join(ErrPolicy, closeHTTPBody(response))
		}

		if response.StatusCode == http.StatusOK {
			return finalHTTPBody(ctx, response, uri, metadata)
		}

		next, err := r.redirect(response, uri, len(metadata.Redirects))
		if err = errors.Join(err, closeHTTPBody(response)); err != nil {
			return nil, err
		}

		metadata.Redirects = append(metadata.Redirects, HTTPRedirect{URI: uri, StatusCode: response.StatusCode, Location: next})
		uri = next
	}
}

func closeHTTPBody(response *http.Response) error {
	if response == nil || nilcheck.IsNil(response.Body) {
		return nil
	}

	return response.Body.Close()
}

func (r *HTTPResolver) redirect(response *http.Response, uri string, count int) (string, error) {
	switch response.StatusCode {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther, http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
	default:
		return "", fmt.Errorf("%w: HTTP status %d", ErrReference, response.StatusCode)
	}

	values := response.Header.Values("Location")
	if count >= r.limit || len(values) != 1 || values[0] == "" || len(values[0]) > maxHTTPFieldBytes {
		return "", ErrPolicy
	}

	base := r.allowed[uri]

	target, err := uriref.Resolve(values[0], base, uri, nil)
	if err != nil || r.allowed[target] == nil || base.Scheme == lexicon.SchemeHTTPS && r.allowed[target].Scheme != lexicon.SchemeHTTPS {
		return "", ErrPolicy
	}

	return target, nil
}

func finalHTTPBody(ctx context.Context, response *http.Response, uri string, m HTTPMetadata) (io.ReadCloser, error) {
	if nilcheck.IsNil(response.Body) {
		return nil, ErrReference
	}

	m.FinalURI = uri
	m.StatusCode = response.StatusCode

	types := response.Header.Values("Content-Type")
	if len(types) > 1 {
		return nil, errors.Join(ErrReference, closeHTTPBody(response))
	}

	if len(types) == 1 {
		m.ContentType = types[0]
		if len(m.ContentType) > maxHTTPFieldBytes {
			return nil, errors.Join(ErrPolicy, closeHTTPBody(response))
		}

		media, params, err := mime.ParseMediaType(m.ContentType)
		if err != nil || !strings.Contains(media, "/") {
			return nil, errors.Join(ErrReference, err, closeHTTPBody(response))
		}

		m.Charset = params["charset"]
	}

	return &httpEntity{ReadCloser: response.Body, ctx: ctx, metadata: m}, nil
}

func (s *referenceSource) recordHTTP(reader io.ReadCloser) error {
	entity, ok := reader.(*httpEntity)
	if s.rawDigest == nil {
		if ok {
			m := entity.metadata
			s.http = &m
		}

		return nil
	}

	if (s.http != nil) != ok {
		return ErrReference
	}

	if ok {
		m := entity.metadata
		if m.FinalURI != s.http.FinalURI || m.ContentType != s.http.ContentType || !slices.Equal(m.Redirects, s.http.Redirects) {
			return fmt.Errorf("%w: HTTP metadata changed during replay", ErrReference)
		}
	}

	return nil
}

func (s *referenceSource) transportFingerprint() ([]byte, error) {
	if s.http == nil {
		return s.rawDigest, nil
	}

	h := sha256.New()
	h.Write(s.rawDigest)

	if err := json.NewEncoder(h).Encode(s.http); err != nil {
		return nil, err
	}

	return h.Sum(nil), nil
}

func (r ReferenceResult) retrievalURI(fallback string) string {
	if r.external != nil && r.external.http != nil {
		return r.external.http.FinalURI
	}

	return fallback
}
