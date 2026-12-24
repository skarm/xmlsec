package binding

import (
	"context"
	"crypto"
	"io"
	"net/http"
	"net/url"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/nilcheck"
	"github.com/skarm/xmlsec/saml/internal/profile"
)

// WriteRedirect signs and sends a non-cacheable HTTP 303 redirect. endpoint
// must come from trusted metadata or local policy and match Destination.
func WriteRedirect(ctx context.Context, w http.ResponseWriter, endpoint string, doc *document.Document, p Kind, relay *string, signer crypto.Signer, opt Options) error {
	u, err := deliveryURL(endpoint)
	if err != nil || nilcheck.IsNil(w) || !deliveryTarget(doc, p, endpoint) {
		return ErrBinding
	}

	query, err := SignRedirect(ctx, doc, p, relay, signer, opt)
	if err != nil {
		return err
	}

	if u.RawQuery != "" {
		u.RawQuery += "&"
	}

	u.RawQuery += query
	if _, err = parseQuery(ctx, u.RawQuery); err != nil {
		return err
	}

	writeLocation(w, u.String())

	return nil
}

// WritePOSTResponse delivers a protocol request or response as a non-cacheable
// HTML form. The caller supplies the trusted endpoint and signs the document
// as required by the profile. Rendering completes before headers are committed.
func WritePOSTResponse(ctx context.Context, w http.ResponseWriter, endpoint string, doc *document.Document, p Parameter, relay *string, limits POSTLimits) error {
	if _, err := deliveryURL(endpoint); err != nil || nilcheck.IsNil(w) || !deliveryTarget(doc, p, endpoint) {
		return ErrBinding
	}

	page, err := RenderPOSTForm(ctx, endpoint, doc, p, relay, limits)
	if err != nil {
		return err
	}

	return writeHTML(w, page)
}

func deliveryTarget(doc *document.Document, p Kind, endpoint string) bool {
	if doc == nil {
		return false
	}

	k, err := kindOf(doc)
	target, ok := doc.Root().Attribute(document.Name{Local: "Destination"})

	return err == nil && k == p && ok && target == endpoint
}

func deliveryURL(endpoint string) (*url.URL, error) {
	if !profile.Endpoint(endpoint, false) {
		return nil, ErrBinding
	}

	u, err := url.Parse(endpoint)
	if err != nil {
		return nil, ErrBinding
	}

	v, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return nil, ErrBinding
	}

	for _, name := range []string{fieldArtifact, fieldRelayState, string(Request), string(Response), fieldSignatureAlgorithm, nameSignature, fieldSAMLEncoding} {
		if _, ok := v[name]; ok {
			return nil, ErrBinding
		}
	}

	return u, nil
}

func writeLocation(w http.ResponseWriter, location string) {
	preventCaching(w)
	w.Header().Set("Location", location)
	w.WriteHeader(http.StatusSeeOther)
}

func writeHTML(w http.ResponseWriter, page []byte) error {
	preventCaching(w)
	w.Header().Set(lexicon.HeaderContentType, "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)

	n, err := w.Write(page)
	if err == nil && n != len(page) {
		return io.ErrShortWrite
	}

	return err
}

func preventCaching(w http.ResponseWriter) {
	w.Header().Del(lexicon.HeaderETag)
	w.Header().Del(lexicon.HeaderLastModified)
	w.Header().Set(lexicon.HeaderCacheControl, cacheControlNoStore)
	w.Header().Set(lexicon.HeaderPragma, lexicon.CacheDirectiveNoCache)
}
