package timestamp

import (
	"bytes"
	"context"
	"encoding/asn1"
	"slices"

	"github.com/skarm/xmlsec/internal/der"
	"github.com/skarm/xmlsec/pki"
)

// EmbeddedRevocation returns untrusted CRLs and RFC 5940 OCSP responses
// from this token. The TSA signature does not cover these bags.
func (t *Token) EmbeddedRevocation(ctx context.Context) (pki.Evidence, error) {
	if t == nil {
		return pki.Evidence{}, ErrPolicy
	}

	return t.signed.EmbeddedRevocation(ctx)
}

// WithValidationData adds missing certificate and revocation choices to a
// copy of a token. The token digest changes. Authenticate the returned
// token and check trust before using it. Sources cannot be encoded in CMS.
func (t *Token) WithValidationData(ctx context.Context, data pki.Evidence) (*Token, error) {
	if ctx == nil || t == nil || t.signed == nil || len(data.Sources) != 0 {
		return nil, ErrPolicy
	}

	if err := t.checkValidationData(ctx, data); err != nil {
		return nil, err
	}

	// All fields came from the strict CMS parser. Keep digestAlgorithms,
	// encapContentInfo and signerInfos byte-for-byte, including unsigned attrs.
	outer, err := der.Read(t.DER(), maximumResponseBytes)
	if err != nil {
		return nil, ErrFormat
	}

	content, err := der.Sequence(outer, 2, 2)
	if err != nil {
		return nil, ErrFormat
	}

	body, err := der.Explicit(content[1], 0)
	if err != nil {
		return nil, ErrFormat
	}

	fields, err := der.Sequence(body, 4, 6)
	if err != nil {
		return nil, ErrFormat
	}

	version := fields[0].FullBytes

	certs := t.Certificates()
	for _, choice := range t.signed.ExtraCertificates() {
		certs = append(certs, choice.DER)
	}

	var revocations [][]byte
	for _, choice := range t.signed.RevocationChoices() {
		revocations = append(revocations, choice.DER)
	}

	status := slices.Clone(data.CRLs)
	for _, response := range data.OCSPResponses {
		// RFC 5652 §5.1 requires v5 for otherRevocationInfoFormat.
		version = der.Int(5)

		status = append(status, der.Ctx(1, der.OID(asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 16, 2}), response))
	}

	signed := der.Seq(version, fields[1].FullBytes, fields[2].FullBytes,
		validationBag(0, certs, data.Intermediates), validationBag(1, revocations, status),
		fields[len(fields)-1].FullBytes)

	return ParseToken(ctx, der.Seq(content[0].FullBytes, der.Ctx(0, signed)))
}

func validationBag(tag byte, original, additions [][]byte) []byte {
	for _, raw := range additions {
		if !slices.ContainsFunc(original, func(existing []byte) bool { return bytes.Equal(existing, raw) }) {
			original = append(original, raw)
		}
	}

	if len(original) == 0 {
		return nil
	}

	bag := der.Set(original...)
	bag[0] = 0xa0 | tag

	return bag
}

func (t *Token) checkValidationData(ctx context.Context, data pki.Evidence) error {
	budget := maximumResponseBytes - t.signed.Size()

	for _, group := range [][][]byte{data.Intermediates, data.CRLs, data.OCSPResponses} {
		if len(group) > 256 {
			return ErrPolicy
		}

		for _, raw := range group {
			if len(raw) > budget {
				return ErrPolicy
			}

			budget -= len(raw)

			value, err := der.Read(raw, len(raw))
			if err != nil || !der.Is(value, 0, asn1.TagSequence, true) {
				return ErrFormat
			}
		}
	}

	for _, raw := range data.OCSPResponses {
		if _, err := pki.InspectOCSPCertificates(ctx, raw); err != nil {
			return ErrFormat
		}
	}

	return ctx.Err()
}
