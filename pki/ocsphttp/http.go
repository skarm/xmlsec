// Package ocsphttp implements explicit OCSP request and response transport.
// StaplePolicy integrates TLS status requests and LimitResponder meters HTTP traffic.
// Certificate trust, endpoint selection, HTTP transport policy and responder
// status records belong to the application. Importing it performs no I/O.
package ocsphttp

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"mime"
	"net/http"
	"net/url"
	"strings"

	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/pki"
)

const (
	ocspResponseMediaType = "application/ocsp-response"
	getURLLimit           = 255
	maximumURLBytes       = 8192
	maximumRequest        = 64 << 10
	maximumResponse       = 8 << 20
)

var (
	// ErrEndpoint reports an invalid or unauthorized responder URL.
	ErrEndpoint = errors.New("ocsphttp: invalid or unauthorized endpoint")
	// ErrHTTP reports a transport, framing, or HTTP status failure.
	ErrHTTP = errors.New("ocsphttp: HTTP exchange failed")
)

// NewRequest builds a bounded RFC 6960 Appendix A request. The RFC 9919
// profile uses GET when the complete escaped URL is at most 255 bytes. The
// generic profile uses GET below 255 bytes and POST for longer requests.
// The endpoint must already be authorized by the application.
func NewRequest(ctx context.Context, endpoint string, msg *pki.OCSPRequestMessage, profile pki.OCSPProfile) (*http.Request, error) {
	u, err := endpointURL(endpoint)
	if err != nil {
		return nil, err
	}

	if ctx == nil || msg == nil {
		return nil, pki.ErrPolicy
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	if err := pki.ValidateOCSPClientRequestProfile(profile, msg); err != nil {
		return nil, err
	}

	return newRequest(ctx, u, msg.DER(), profile)
}

func newRequest(ctx context.Context, endpoint *url.URL, raw []byte, profile pki.OCSPProfile) (*http.Request, error) {
	if len(raw) == 0 || len(raw) > maximumRequest {
		return nil, pki.ErrLimit
	}

	method, target := http.MethodPost, endpoint.String()

	if base64.StdEncoding.EncodedLen(len(raw)) < getURLLimit {
		encoded := base64.StdEncoding.EncodeToString(raw)
		escaped := strings.NewReplacer("+", "%2B", "/", "%2F", "=", "%3D").Replace(encoded)
		getURL := *endpoint
		getURL.RawPath = appendSegment(endpoint.EscapedPath(), escaped)
		getURL.Path, _ = url.PathUnescape(getURL.RawPath)
		candidate := getURL.String()

		if len(candidate) < getURLLimit || profile == pki.OCSPRFC9919 && len(candidate) == getURLLimit {
			method, target = http.MethodGet, candidate
		}
	}

	body := bytes.NewReader(nil)
	if method == http.MethodPost {
		body = bytes.NewReader(raw)
	}

	req, err := http.NewRequestWithContext(ctx, method, target, body)
	if err != nil {
		return nil, errors.Join(ErrEndpoint, err)
	}

	if method == http.MethodPost {
		req.Header.Set(lexicon.HeaderContentType, lexicon.MediaTypeOCSPRequest)
	}

	req.Header.Set(lexicon.HeaderAccept, ocspResponseMediaType)
	req.Header.Set("Accept-Encoding", "identity")

	return req, nil
}

func appendSegment(base, segment string) string {
	return strings.TrimSuffix(base, "/") + "/" + segment
}

func endpointURL(raw string) (*url.URL, error) {
	if len(raw) > maximumURLBytes || strings.ContainsAny(raw, " \\#") {
		return nil, ErrEndpoint
	}

	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil || u.Opaque != "" ||
		u.Scheme != "https" && u.Scheme != "http" || strings.ContainsRune(u.Path, '\\') || u.String() != raw {
		return nil, ErrEndpoint
	}

	if _, err := url.QueryUnescape(u.RawQuery); err != nil {
		return nil, ErrEndpoint
	}

	return u, nil
}

// SelectAIAEndpoint returns the first OCSP AIA URL on a caller-authenticated
// certificate that exactly matches the application allowlist. It performs no
// lookup or network access. The caller separately controls use of plain HTTP.
func SelectAIAEndpoint(certificateDER []byte, allowedEndpoints []string) (string, error) {
	const (
		maxEndpoints        = 256
		maxCertificateBytes = 1 << 20
	)
	if len(certificateDER) == 0 || len(certificateDER) > maxCertificateBytes || len(allowedEndpoints) == 0 || len(allowedEndpoints) > maxEndpoints {
		return "", ErrEndpoint
	}

	cert, err := x509.ParseCertificate(certificateDER)
	if err != nil {
		return "", errors.Join(pki.ErrCertificate, err)
	}

	allowed := make(map[string]struct{}, len(allowedEndpoints))
	for _, raw := range allowedEndpoints {
		if _, err := endpointURL(raw); err != nil {
			return "", err
		}

		allowed[raw] = struct{}{}
	}

	for _, endpoint := range cert.OCSPServer {
		if _, ok := allowed[endpoint]; ok {
			return endpoint, nil
		}
	}

	return "", ErrEndpoint
}

func hasMediaType(header http.Header, want string) bool {
	values := header.Values(lexicon.HeaderContentType)
	if len(values) != 1 {
		return false
	}

	mediaType, params, err := mime.ParseMediaType(values[0])

	return err == nil && mediaType == want && len(params) == 0
}
