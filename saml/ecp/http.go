package ecp

import (
	"bytes"
	"context"
	"errors"
	"io"
	"mime"
	"net/http"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/nilcheck"
	"github.com/skarm/xmlsec/internal/streamio"
	"github.com/skarm/xmlsec/saml/binding"
	"github.com/skarm/xmlsec/saml/internal/httpclient"
)

// The ECP HTTP writer declares its serialized SOAP bytes as UTF-8; this is an output media parameter, not a parser permission.
const (
	charsetUTF8Parameter = "; charset=" + lexicon.EncodingUTF8
)

// Transport cache directive for sensitive SAML responses; shared writers must retain the same no-store/HTTP compatibility behavior.
const (
	cacheControlNoStore = lexicon.CacheDirectiveNoCache + ", " + lexicon.CacheDirectiveNoStore
)

// WriteChallenge returns the negotiated ECP challenge as HTTP 200 PAOS content.
// Persist the SP request state before calling this method.
func WriteChallenge(ctx context.Context, w http.ResponseWriter, r *http.Request, envelope *document.Document) error {
	if ctx == nil || nilcheck.IsNil(w) || r == nil || envelope == nil || !Negotiated(r.Header) {
		return ErrECP
	}

	raw, err := envelope.XML(ctx)
	if err != nil {
		return err
	}

	if _, err := binding.DecodeSOAP(ctx, raw, binding.SOAPOptions{Understood: knownHeaders()}); err != nil {
		return err
	}

	w.Header().Set(lexicon.HeaderContentType, MediaType+charsetUTF8Parameter)
	w.Header().Del(lexicon.HeaderETag)
	w.Header().Del(lexicon.HeaderLastModified)
	w.Header().Set(lexicon.HeaderCacheControl, cacheControlNoStore+", must-revalidate, private")
	w.Header().Set(lexicon.HeaderPragma, lexicon.CacheDirectiveNoCache)
	w.WriteHeader(http.StatusOK)

	n, err := w.Write(raw)
	if err == nil && n != len(raw) {
		err = io.ErrShortWrite
	}

	return err
}

// ReadResponse reads the bounded PAOS POST delivered to the SP. It returns an
// unverified SAML response; SP.ConsumePAOS supplies the full Web SSO processing.
func ReadResponse(ctx context.Context, r *http.Request, expectedMessageID string, o binding.SOAPOptions) (*document.Document, *string, error) {
	const (
		defaultSOAPBytes = 2 << 20
		maximumSOAPBytes = 16 << 20
	)

	if ctx == nil || r == nil || nilcheck.IsNil(r.Body) || r.Method != http.MethodPost {
		return nil, nil, ErrECP
	}

	media, _, err := mime.ParseMediaType(r.Header.Get(lexicon.HeaderContentType))
	if err != nil || media != MediaType || len(r.Header.Values(lexicon.HeaderContentType)) != 1 {
		return nil, nil, ErrECP
	}

	maximum := o.MaxBytes
	if maximum == 0 {
		maximum = defaultSOAPBytes
	}

	if maximum < 1 || maximum > maximumSOAPBytes {
		return nil, nil, ErrECP
	}

	raw, err := io.ReadAll(&streamio.Reader{Context: ctx, Source: r.Body, Limit: int64(maximum), LimitError: ErrECP})
	if err != nil {
		return nil, nil, err
	}

	return DecodeResponse(ctx, raw, expectedMessageID, o)
}

// Deliver completes the ECP hop to the SP-controlled ACS. On a destination
// mismatch it sends only the generated SOAP fault to that original ACS and
// returns the routing error. Redirects are never followed. The caller owns and
// must close any returned response body, even when a routing error is returned.
// A typed-nil Transport or Jar returns ErrECP.
func (x *Exchange) Deliver(ctx context.Context, idpResponse []byte, client *http.Client, o binding.SOAPOptions) (*http.Response, error) {
	const (
		headerSOAPAction = "SoapAction"
		samlSOAPAction   = "\"http://www.oasis-open.org/committees/security\""
	)

	envelope, routingErr := x.Finish(ctx, idpResponse, o)
	if envelope == nil {
		return nil, routingErr
	}

	raw, err := envelope.XML(ctx)
	if err != nil {
		return nil, errors.Join(routingErr, err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, x.acs, bytes.NewReader(raw))
	if err != nil {
		return nil, errors.Join(routingErr, err)
	}

	req.Header.Set(lexicon.HeaderContentType, MediaType+charsetUTF8Parameter)
	req.Header.Set(headerSOAPAction, samlSOAPAction)
	req.Header.Set(lexicon.HeaderCacheControl, cacheControlNoStore)
	req.Header.Set(lexicon.HeaderPragma, lexicon.CacheDirectiveNoCache)

	c, err := httpclient.WithoutRedirects(client, ErrECP)
	if err != nil {
		return nil, errors.Join(routingErr, err)
	}

	response, err := c.Do(req)
	if err != nil {
		return nil, errors.Join(routingErr, err)
	}

	if canceled := ctx.Err(); canceled != nil {
		return nil, errors.Join(routingErr, canceled, response.Body.Close())
	}

	return response, routingErr
}
