package metadata

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"mime"
	"net/http"
	"slices"
	"time"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/nilcheck"
	"github.com/skarm/xmlsec/saml/internal/httpclient"
	"github.com/skarm/xmlsec/saml/internal/profile"
	"github.com/skarm/xmlsec/saml/internal/xmlutil"
	"github.com/skarm/xmlsec/xmldsig"
)

// MediaType identifies SAML metadata over HTTP.
const MediaType = "application/samlmetadata+xml"

// WriteWellKnown serves one signed EntityDescriptor for a configured HTTPS
// entity ID. Route the handler at that URL. The verifier checks the publisher's
// key and expiration before sending any bytes.
func (v *Verifier) WriteWellKnown(ctx context.Context, w http.ResponseWriter, id string, d *document.Document, at time.Time) error {
	if nilcheck.IsNil(w) || !wellKnownID(id) {
		return ErrMetadata
	}

	if _, err := v.verifyOne(ctx, id, d, at); err != nil {
		return err
	}

	var buf bytes.Buffer
	if _, err := d.WriteXML(ctx, &buf, v.o.MaxBytes); err != nil {
		return err
	}

	w.Header().Set(lexicon.HeaderContentType, MediaType)
	w.Header().Set(lexicon.HeaderCacheControl, lexicon.CacheDirectiveNoStore)
	w.WriteHeader(http.StatusOK)

	n, err := w.Write(buf.Bytes())
	if err == nil && n != buf.Len() {
		return io.ErrShortWrite
	}

	return err
}

// WellKnownResolver retrieves a fresh signed descriptor for one preconfigured
// entity. The input identifier cannot select the network destination. No XML
// data, discovery results or resolution responses are cached between lookups.
type WellKnownResolver struct {
	// EntityID is the exact trusted HTTPS URL to retrieve.
	EntityID string
	// Redirects lists additional HTTPS URLs the publisher may redirect to.
	Redirects []string
	// Verifier supplies pinned signing keys and resource limits.
	Verifier *Verifier
	// Client supplies trusted TLS transport and timeout. Nil selects a default
	// client. Cookie jars and caller redirect policies are not used.
	Client *http.Client
}

func wellKnownID(id string) bool { return validEntityID(id) && profile.Endpoint(id, false) }

func (v *Verifier) verifyOne(ctx context.Context, id string, d *document.Document, at time.Time) (*Entity, error) {
	if ctx == nil || v == nil || d == nil || at.IsZero() || d.Root().Name() != xmlutil.Name(Namespace, xmlNameEntityDescriptor) || xmlutil.Attr(d.Root(), xmlNameEntityID) != id || len(xmldsig.Signatures(d)) != 1 {
		return nil, ErrMetadata
	}

	s, err := v.verifyDocument(ctx, d, at)
	if err != nil {
		return nil, err
	}

	return s.Find(id, at)
}

// Lookup retrieves one signed instance using verified TLS and exact endpoint
// matching. The supplied time is the retrieval time for cacheDuration.
func (r WellKnownResolver) Lookup(ctx context.Context, id string, at time.Time) (*Entity, error) {
	if ctx == nil || at.IsZero() || id != r.EntityID || !wellKnownID(id) || r.Verifier == nil || len(r.Verifier.keys) == 0 {
		return nil, ErrMetadata
	}

	return r.retrieve(ctx, r.EntityID, at, false)
}

func (r WellKnownResolver) retrieve(ctx context.Context, target string, at time.Time, group bool) (*Entity, error) {
	return r.retrievePinned(ctx, target, at, group, nil)
}

func (r WellKnownResolver) retrievePinned(ctx context.Context, target string, at time.Time, group bool, digest *[32]byte) (*Entity, error) {
	const maxRedirects = 5

	client, err := httpclient.WithoutRedirects(r.Client, ErrMetadata)
	if err != nil {
		return nil, err
	}

	client.Jar = nil

	for range maxRedirects + 1 {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
		if err != nil {
			return nil, err
		}

		req.Header.Set(lexicon.HeaderAccept, MediaType)
		req.Header.Set(lexicon.HeaderCacheControl, lexicon.CacheDirectiveNoCache)

		res, err := client.Do(req)
		if err != nil {
			return nil, err
		}

		entity, next, err := r.consume(ctx, res, at, group, digest)
		if err = errors.Join(err, res.Body.Close(), ctx.Err()); err != nil {
			return nil, err
		}

		if entity != nil {
			return entity, nil
		}

		target = next
	}

	return nil, ErrMetadata
}

func (r WellKnownResolver) consume(ctx context.Context, res *http.Response, at time.Time, group bool, digest *[32]byte) (*Entity, string, error) {
	if res.Request == nil || res.Request.URL == nil || res.TLS == nil || len(res.TLS.VerifiedChains) == 0 || len(res.TLS.PeerCertificates) == 0 || res.TLS.PeerCertificates[0] == nil || res.TLS.PeerCertificates[0].VerifyHostname(res.Request.URL.Hostname()) != nil {
		return nil, "", ErrMetadata
	}

	switch res.StatusCode {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusTemporaryRedirect:
		next, err := res.Location()
		if err != nil || !profile.Endpoint(next.String(), false) || !slices.Contains(r.Redirects, next.String()) {
			return nil, "", ErrMetadata
		}

		return nil, next.String(), nil
	case http.StatusOK:
		media, _, err := mime.ParseMediaType(res.Header.Get(lexicon.HeaderContentType))
		if err != nil || media != MediaType || len(res.Header.Values(lexicon.HeaderContentType)) != 1 {
			return nil, "", ErrMetadata
		}
	default:
		return nil, "", ErrMetadata
	}

	d, err := r.readPublication(ctx, res.Body, digest)
	if err != nil {
		return nil, "", err
	}

	if group {
		if d.Root().Name() != xmlutil.Name(Namespace, xmlNameEntitiesDescriptor) || len(xmldsig.Signatures(d)) != 1 {
			return nil, "", ErrMetadata
		}

		s, err := r.Verifier.verifyDocument(ctx, d, at)
		if err != nil {
			return nil, "", err
		}

		e, err := s.Find(r.EntityID, at)

		return e, "", err
	}

	e, err := r.Verifier.verifyOne(ctx, r.EntityID, d, at)

	return e, "", err
}

func (r WellKnownResolver) readPublication(ctx context.Context, body io.Reader, digest *[32]byte) (*document.Document, error) {
	limits := xmlutil.XMLLimits(document.Limits{}, r.Verifier.o.MaxBytes)
	if digest == nil {
		return document.ParseReader(ctx, body, limits)
	}

	h := sha256.New()

	doc, err := document.ParseReader(ctx, io.TeeReader(body, h), limits)
	if err != nil {
		return nil, err
	}

	if !bytes.Equal(h.Sum(nil), digest[:]) {
		return nil, ErrMetadata
	}

	return doc, nil
}
