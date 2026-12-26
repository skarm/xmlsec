package ocsphttp

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/nilcheck"
	"github.com/skarm/xmlsec/internal/streamio"
	"github.com/skarm/xmlsec/pki"
)

const maximumResponderCertificateBytes = 1 << 20

// StatusSource looks up a complete CertID in the application's authoritative
// records. Return pki.OCSPUnauthorized when no authoritative record exists or
// pki.OCSPTryLater for a temporary outage. A signed unknown assertion requires
// an explicit OCSPUnknown entry. Returned certificate bytes must remain stable.
type StatusSource func(context.Context, pki.OCSPCertID) (pki.OCSPResponseEntry, error)

// RequestAuthorizer selects the application-authorized signing certificate for
// a signed request. The responder additionally verifies the signature and its
// identity binding against that certificate. Embedded certificates are hints.
type RequestAuthorizer func(context.Context, *pki.OCSPRequestMessage) ([]byte, error)

// ResponderConfig defines a single OCSP HTTP route with application-owned
// authorization, status and signing. Hooks and the signer must support
// concurrent use. The application owns the HTTP listener and its timeouts.
type ResponderConfig struct {
	Signer             crypto.Signer
	StatusSource       StatusSource
	AuthorizeRequester RequestAuthorizer
	// Now supplies the response clock. Nil uses time.Now.
	Now func() time.Time
	// Path is the decoded POST route. Empty selects "/".
	// GET appends one escaped request segment to this route.
	Path                    string
	ResponderCertificateDER []byte
	ResponderCRLs           [][]byte
	Hash                    crypto.Hash
	// MaxRequestBytes defaults to 64 KiB, also the maximum.
	MaxRequestBytes  int
	Profile          pki.OCSPProfile
	RequireSignature bool
	RSAPSS           bool
	OmitNonce        bool
	// PrivateCache disables shared HTTP caching on externally authenticated
	// routes. Authorization and Cookie requests automatically use private caching.
	PrivateCache bool
}

// Responder is an http.Handler for the configured GET and POST route.
// Construct it with NewResponder.
type Responder struct {
	config ResponderConfig
	route  string
}

// NewResponder snapshots configuration without querying status records.
func NewResponder(c ResponderConfig) (*Responder, error) {
	const maximumResponderCRLs = 32

	if c.StatusSource == nil || nilcheck.IsNil(c.Signer) || len(c.ResponderCertificateDER) == 0 ||
		len(c.ResponderCertificateDER) > maximumResponderCertificateBytes || c.RequireSignature && c.AuthorizeRequester == nil ||
		c.Profile != pki.OCSPRFC6960 && c.Profile != pki.OCSPRFC9919 || len(c.ResponderCRLs) > maximumResponderCRLs {
		return nil, pki.ErrPolicy
	}

	c.ResponderCertificateDER = bytes.Clone(c.ResponderCertificateDER)
	if _, err := x509.ParseCertificate(c.ResponderCertificateDER); err != nil {
		return nil, errors.Join(pki.ErrCertificate, err)
	}

	crls := make([][]byte, len(c.ResponderCRLs))

	remaining := maximumResponse
	for i, raw := range c.ResponderCRLs {
		if len(raw) > remaining {
			return nil, pki.ErrLimit
		}

		remaining -= len(raw)
		crls[i] = bytes.Clone(raw)
	}

	c.ResponderCRLs = crls
	if c.Path == "" {
		c.Path = "/"
	}

	if !strings.HasPrefix(c.Path, "/") || (c.Path != "/" && path.Clean(c.Path) != strings.TrimSuffix(c.Path, "/")) ||
		len(c.Path) > maximumURLBytes || strings.ContainsAny(c.Path, "\\?#") {
		return nil, ErrEndpoint
	}

	if c.MaxRequestBytes == 0 {
		c.MaxRequestBytes = maximumRequest
	}

	if c.MaxRequestBytes < 1 || c.MaxRequestBytes > maximumRequest {
		return nil, pki.ErrPolicy
	}

	if c.Now == nil {
		c.Now = time.Now
	}

	route := (&url.URL{Path: c.Path}).EscapedPath()

	return &Responder{config: c, route: route}, nil
}

// ServeHTTP decodes the wire request before consulting the status source. HTTP
// routing and framing failures use HTTP errors. OCSP protocol failures use a
// bounded unsigned OCSPResponse with HTTP 200.
func (s *Responder) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.serveHTTP(w, r, nil)
}

func (s *Responder) serveHTTP(w http.ResponseWriter, r *http.Request, confirmAdmission func() bool) {
	if s == nil || s.config.StatusSource == nil {
		writeHTTPError(w, http.StatusInternalServerError)
		return
	}

	der, httpStatus := s.readRequest(r)
	if httpStatus != 0 {
		if httpStatus == http.StatusMethodNotAllowed {
			w.Header().Set("Allow", "GET, POST")
		}

		writeHTTPError(w, httpStatus)

		return
	}

	msg, err := pki.ParseOCSPRequestMessage(der)
	if err != nil || pki.ValidateOCSPRequestProfile(s.config.Profile, msg) != nil {
		s.writeProtocolError(w, pki.OCSPMalformedRequest)
		return
	}

	if status := s.authorizeRequest(r.Context(), msg); status != 0 {
		s.writeProtocolError(w, status)
		return
	}

	ids := msg.CertIDs()

	entries := make([]pki.OCSPResponseEntry, 0, len(ids))
	for _, id := range ids {
		if r.Context().Err() != nil {
			return
		}

		entry, err := s.config.StatusSource(r.Context(), id)
		if err != nil {
			s.writeProtocolError(w, callbackStatus(err, pki.OCSPInternalError))
			return
		}

		entries = append(entries, entry)
	}

	observed := s.config.Now().UTC()
	produced := observed.Truncate(time.Second)

	next, fresh := responseTimes(entries, observed, s.config.Profile)
	if !fresh {
		s.writeProtocolError(w, pki.OCSPTryLater)
		return
	}

	response, err := pki.CreateOCSPBatchResponse(r.Context(), msg, entries, s.config.ResponderCertificateDER, s.config.Signer, pki.OCSPBatchResponseOptions{
		Profile: s.config.Profile, ProducedAt: produced, Hash: s.config.Hash, RSAPSS: s.config.RSAPSS,
		OmitNonce: s.config.OmitNonce, ResponderCRLs: s.config.ResponderCRLs,
	})
	if err != nil {
		s.writeProtocolError(w, pki.OCSPInternalError)
		return
	}

	// A broker round trip can outlast the signed response. Complete it
	// before sampling the final freshness and HTTP cache times.
	if r.Context().Err() != nil || confirmAdmission != nil && !confirmAdmission() {
		return
	}

	now := s.config.Now().UTC()
	if _, fresh := responseTimes(entries, now, s.config.Profile); now.Before(observed) || !fresh {
		s.writeProtocolError(w, pki.OCSPTryLater)
		return
	}

	s.writeResponse(w, r, msg, response, now.Truncate(time.Second), produced, next)
}

func (s *Responder) readRequest(r *http.Request) ([]byte, int) {
	escaped := r.URL.EscapedPath()
	prefix := appendSegment(s.route, "")
	base := escaped == s.route

	segment, underRoute := strings.CutPrefix(escaped, prefix)
	if !base && !underRoute {
		return nil, http.StatusNotFound
	}

	switch r.Method {
	case http.MethodGet:
		if !underRoute || segment == "" || strings.ContainsRune(segment, '/') {
			return nil, http.StatusBadRequest
		}

		return s.readGET(r, segment)
	case http.MethodPost:
		if !base {
			return nil, http.StatusNotFound
		}

		return s.readPOST(r)
	default:
		return nil, http.StatusMethodNotAllowed
	}
}

func (s *Responder) readGET(r *http.Request, segment string) ([]byte, int) {
	if r.Body != nil && r.Body != http.NoBody {
		return nil, http.StatusBadRequest
	}

	limit := base64.StdEncoding.EncodedLen(s.config.MaxRequestBytes)
	if len(segment) > 3*limit {
		return nil, http.StatusRequestURITooLong
	}

	encoded, err := url.PathUnescape(segment)
	if err != nil || strings.ContainsAny(encoded, "\r\n") {
		return nil, http.StatusBadRequest
	}

	if len(encoded) > limit {
		return nil, http.StatusRequestURITooLong
	}

	der, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil {
		return nil, http.StatusBadRequest
	}

	if len(der) > s.config.MaxRequestBytes {
		return nil, http.StatusRequestURITooLong
	}

	return der, 0
}

func (s *Responder) readPOST(r *http.Request) ([]byte, int) {
	if !hasMediaType(r.Header, lexicon.MediaTypeOCSPRequest) || !identityEncoding(r.Header) {
		return nil, http.StatusUnsupportedMediaType
	}

	if nilcheck.IsNil(r.Body) {
		return nil, http.StatusBadRequest
	}

	if r.ContentLength > int64(s.config.MaxRequestBytes) {
		return nil, http.StatusRequestEntityTooLarge
	}

	der, err := io.ReadAll(&streamio.Reader{Context: r.Context(), Source: r.Body, Limit: int64(s.config.MaxRequestBytes), LimitError: pki.ErrLimit})
	if errors.Is(err, pki.ErrLimit) {
		return nil, http.StatusRequestEntityTooLarge
	}

	if err != nil || r.ContentLength >= 0 && int64(len(der)) != r.ContentLength {
		return nil, http.StatusBadRequest
	}

	return der, 0
}

func (s *Responder) authorizeRequest(ctx context.Context, msg *pki.OCSPRequestMessage) pki.OCSPResponseError {
	if !msg.Signed() {
		if s.config.RequireSignature {
			return pki.OCSPSigRequired
		}

		return 0
	}

	if s.config.AuthorizeRequester == nil {
		if s.config.Profile == pki.OCSPRFC9919 {
			return 0 // This profile permits ignoring optional requester signatures.
		}

		return pki.OCSPUnauthorized
	}

	cert, err := s.config.AuthorizeRequester(ctx, msg)
	if err != nil {
		return callbackStatus(err, pki.OCSPUnauthorized)
	}

	if msg.VerifySignature(ctx, cert) != nil {
		return pki.OCSPUnauthorized
	}

	return 0
}

func callbackStatus(err error, fallback pki.OCSPResponseError) pki.OCSPResponseError {
	switch {
	case errors.Is(err, pki.OCSPUnauthorized):
		return pki.OCSPUnauthorized
	case errors.Is(err, pki.OCSPTryLater):
		return pki.OCSPTryLater
	case errors.Is(err, pki.OCSPInternalError):
		return pki.OCSPInternalError
	default:
		return fallback
	}
}

func responseTimes(entries []pki.OCSPResponseEntry, now time.Time, profile pki.OCSPProfile) (time.Time, bool) {
	var earliest time.Time

	allHaveNext := true

	for _, entry := range entries {
		if now.Before(entry.ThisUpdate) || statusExpired(now, entry.NextUpdate, profile) {
			return time.Time{}, false
		}

		if entry.NextUpdate.IsZero() {
			allHaveNext = false
		} else if earliest.IsZero() || entry.NextUpdate.Before(earliest) {
			earliest = entry.NextUpdate
		}
	}

	if !allHaveNext {
		earliest = time.Time{}
	}

	return earliest, true
}

func statusExpired(now, next time.Time, profile pki.OCSPProfile) bool {
	if next.IsZero() {
		return false
	}

	return now.After(next) || profile == pki.OCSPRFC6960 && now.Equal(next)
}

func (s *Responder) writeResponse(w http.ResponseWriter, r *http.Request, msg *pki.OCSPRequestMessage, response []byte, now, produced, next time.Time) {
	const headerIfNoneMatch = "If-None-Match"

	headers := w.Header()
	headers.Set(lexicon.HeaderContentType, ocspResponseMediaType)
	headers.Set("X-Content-Type-Options", "nosniff")
	headers.Set("Date", now.Format(http.TimeFormat))
	headers.Set(lexicon.HeaderLastModified, produced.Format(http.TimeFormat))

	tag := fmt.Sprintf("\"%x\"", sha256.Sum256(response))
	headers.Set(lexicon.HeaderETag, tag)

	if !next.IsZero() {
		headers.Set(headerExpires, next.UTC().Format(http.TimeFormat))
	}

	cacheable := !s.config.RequireSignature && !msg.Signed() && next.After(now.Add(time.Second))
	if cacheable {
		maxAge := int64((next.Sub(now) - time.Nanosecond) / time.Second)

		scope := "private"
		if r.Method == http.MethodGet && len(msg.Nonce()) == 0 && !s.config.PrivateCache &&
			len(r.Header.Values("Authorization")) == 0 && len(r.Header.Values("Cookie")) == 0 {
			scope = "public"
		}

		headers.Set(lexicon.HeaderCacheControl, fmt.Sprintf("max-age=%d, %s, no-transform, must-revalidate", maxAge, scope))
	} else {
		headers.Set(lexicon.HeaderCacheControl, "max-age=0, private, no-transform, must-revalidate")
	}

	if r.Method == http.MethodGet && weakETagMatches(r.Header.Values(headerIfNoneMatch), tag) {
		headers.Del(lexicon.HeaderContentType)
		w.WriteHeader(http.StatusNotModified)

		return
	}

	headers.Set(lexicon.HeaderContentLength, strconv.Itoa(len(response)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(response) // #nosec G705 -- Bounded, signed OCSP DER served with its binary media type and nosniff.
}

func weakETagMatches(values []string, etag string) bool {
	value := strings.Join(values, ",")
	if strings.TrimSpace(value) == "*" {
		return true
	}

	matches := false
	// Entity tags can contain commas in their quoted opaque value. Split only
	// on field-list delimiters outside double quotes.
	for value = strings.TrimLeft(value, " \t,"); value != ""; value = strings.TrimLeft(value, " \t,") {
		value = strings.TrimPrefix(value, "W/")
		if len(value) == 0 || value[0] != '"' {
			return false
		}

		opaque, rest, found := strings.Cut(value[1:], "\"")

		end := strings.TrimLeft(rest, " \t")
		if !found || end != "" && end[0] != ',' || !validETagValue(opaque) {
			return false
		}

		if value[:len(value)-len(rest)] == etag {
			matches = true
		}

		value = end
	}

	return matches
}

func validETagValue(opaque string) bool {
	for i := 0; i < len(opaque); i++ {
		if opaque[i] <= ' ' || opaque[i] == 0x7f {
			return false
		}
	}

	return true
}

func (s *Responder) writeProtocolError(w http.ResponseWriter, status pki.OCSPResponseError) {
	raw, err := pki.MarshalOCSPError(status)
	if err != nil {
		writeHTTPError(w, http.StatusInternalServerError)
		return
	}

	headers := w.Header()
	headers.Set(lexicon.HeaderContentType, ocspResponseMediaType)
	headers.Set("X-Content-Type-Options", "nosniff")
	headers.Set(lexicon.HeaderContentLength, strconv.Itoa(len(raw)))
	headers.Set(lexicon.HeaderCacheControl, lexicon.CacheDirectiveNoStore)
	headers.Set("Date", s.config.Now().UTC().Format(http.TimeFormat))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw) // #nosec G705 -- Encodes one fixed OCSP status as binary DER with nosniff.
}

func writeHTTPError(w http.ResponseWriter, status int) {
	w.Header().Set(lexicon.HeaderCacheControl, lexicon.CacheDirectiveNoStore)
	http.Error(w, http.StatusText(status), status)
}
