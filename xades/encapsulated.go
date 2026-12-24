package xades

import (
	"bytes"
	"context"
	"net/url"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/der"
	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/tree"
)

// Encoding identifiers for EncapsulatedPKIDataType (EN 319 132-1 §5.1.3).
const (
	PKIDER              = encodingDER
	PKIBER              = encodingBER
	PKICER              = "http://uri.etsi.org/01903/v1.2.2#CER"
	PKIPER              = "http://uri.etsi.org/01903/v1.2.2#PER"
	PKIXER              = "http://uri.etsi.org/01903/v1.2.2#XER"
	encapsulatedPKIData = "EncapsulatedPKIData"
)

// EncapsulatedPKI retains the exact encoded PKI value. An omitted Encoding
// means DER. Raw contains the original octets, without the XML Base64 layer.
type EncapsulatedPKI struct {
	ID       string
	Encoding string
	Raw      []byte
}

// PKIDecoder must decode one complete object of the expected application type,
// rejecting trailing bytes and unsupported encodings. The encoding is always
// explicit here. Decoding grants no trust. Do not fetch resources from a URI.
type PKIDecoder func(ctx context.Context, encoding string, raw []byte) error

func (p EncapsulatedPKI) check(ctx context.Context, decode PKIDecoder) error {
	if ctx == nil || decode == nil || len(p.Raw) == 0 || len(p.Raw) > maximumMaterialValueBytes || len(p.ID) > maximumTextPropertyBytes || p.ID != "" && !tree.NCName(p.ID) {
		return ErrProfile
	}

	if err := ctx.Err(); err != nil {
		return err
	}

	encoding := p.Encoding
	if encoding == "" {
		encoding = PKIDER
	}

	if !baselineURI(encoding) {
		return ErrProfile
	}

	uri, err := url.Parse(encoding)
	if err != nil || !uri.IsAbs() {
		return ErrProfile
	}

	if encoding == PKIDER {
		if _, err := der.Read(p.Raw, maximumMaterialValueBytes); err != nil {
			return ErrProfile
		}
	}

	if err := decode(ctx, encoding, bytes.Clone(p.Raw)); err != nil {
		return err
	}

	return ctx.Err()
}

// Document builds the generic ETSI container. Property-specific readers
// enforce their own narrower encoding rules and are not changed by this API.
func (p EncapsulatedPKI) Document(ctx context.Context, decode PKIDecoder) (*document.Document, error) {
	if len(p.Raw) > maximumMaterialValueBytes {
		return nil, ErrProfile
	}

	p.Raw = bytes.Clone(p.Raw)
	if err := p.check(ctx, decode); err != nil {
		return nil, err
	}

	encoded, err := encodeBase64(ctx, len(p.Raw), bytes.NewReader(p.Raw))
	if err != nil {
		return nil, err
	}

	n := xnode(encapsulatedPKIData)

	n.NS = []tree.Namespace{{Prefix: prefixXAdES, URI: Namespace}}
	if p.ID != "" {
		attr(n, lexicon.SecurityAttrID, p.ID)
	}

	if p.Encoding != "" {
		attr(n, lexicon.SecurityAttrEncoding, p.Encoding)
	}

	text(n, encoded)

	return publishDraft(ctx, tree.FromNodes([]*tree.Node{n}, document.DefaultLimits()))
}

// DecodeEncapsulatedPKI reads an xades:EncapsulatedPKIData element, validates
// DER structure when applicable and dispatches to the caller's typed decoder.
func DecodeEncapsulatedPKI(ctx context.Context, e document.Element, decode PKIDecoder) (*EncapsulatedPKI, error) {
	if ctx == nil || decode == nil || !e.Valid() || e.Name() != name(encapsulatedPKIData) || len(e.Children()) != 0 {
		return nil, ErrProfile
	}

	var p EncapsulatedPKI

	for _, a := range e.Attributes() {
		if a.Name.Space != "" || a.Value == "" {
			return nil, ErrProfile
		}

		switch a.Name.Local {
		case lexicon.SecurityAttrID:
			p.ID = a.Value
		case lexicon.SecurityAttrEncoding:
			p.Encoding = a.Value
		default:
			return nil, ErrProfile
		}
	}

	raw, err := decodeElementBase64(ctx, e, maximumMaterialLexicalBytes, maximumMaterialValueBytes)
	if err != nil {
		return nil, err
	}

	p.Raw = raw
	if err := p.check(ctx, decode); err != nil {
		return nil, err
	}

	return &p, nil
}
