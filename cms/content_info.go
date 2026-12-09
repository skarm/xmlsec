package cms

import (
	"bytes"
	"context"
	"encoding/asn1"
	"errors"
	"fmt"

	"github.com/skarm/xmlsec/internal/der"
)

func oidEnvelopedData() asn1.ObjectIdentifier {
	return asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 3}
}

func oidDigestedData() asn1.ObjectIdentifier {
	return asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 5}
}

func oidEncryptedData() asn1.ObjectIdentifier {
	return asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 6}
}

func oidAuthenticatedData() asn1.ObjectIdentifier {
	return asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 1, 2}
}

func checkCMSInput(ctx context.Context, l Limits) (Limits, error) {
	if ctx == nil {
		return l, ErrPolicy
	}

	if err := ctx.Err(); err != nil {
		return l, err
	}

	return normalize(l)
}

func marshalContentInfo(contentType asn1.ObjectIdentifier, body []byte, l Limits) ([]byte, error) {
	oid := der.OID(contentType)
	if len(oid) == 0 {
		return nil, ErrPolicy
	}

	explicitSize := len(der.Header(encodedContext0Tag, len(body))) + len(body)

	contentSize := len(oid) + explicitSize
	if len(der.Header(encodedSequenceTag, contentSize))+contentSize > l.MaxBytes {
		return nil, ErrPolicy
	}

	return der.Seq(oid, der.Ctx(0, body)), nil
}

func parseContentInfo(input []byte, contentType asn1.ObjectIdentifier, l Limits) (asn1.RawValue, error) {
	if len(input) > l.MaxBytes {
		return asn1.RawValue{}, ErrPolicy
	}

	return readContentInfo(bytes.Clone(input), contentType, l)
}

// readContentInfo consumes an already owned buffer. The returned value borrows it.
func readContentInfo(input []byte, contentType asn1.ObjectIdentifier, l Limits) (asn1.RawValue, error) {
	root, err := der.Read(input, l.MaxBytes)
	if err != nil {
		if errors.Is(err, der.ErrLimit) {
			return asn1.RawValue{}, errors.Join(ErrPolicy, err)
		}

		return asn1.RawValue{}, errors.Join(ErrSyntax, err)
	}

	fields, err := der.Sequence(root, contentInfoFields, contentInfoFields)
	if err != nil {
		return asn1.RawValue{}, ErrSyntax
	}

	var received asn1.ObjectIdentifier
	if der.Decode(fields[0], &received) != nil {
		return asn1.RawValue{}, ErrSyntax
	}

	if !received.Equal(contentType) {
		return asn1.RawValue{}, fmt.Errorf("%w: content type %s", ErrUnsupported, received)
	}

	value, err := der.Explicit(fields[1], 0)
	if err != nil || !der.Is(value, asn1.ClassUniversal, asn1.TagSequence, true) {
		return asn1.RawValue{}, ErrSyntax
	}

	return value, nil
}

type encapsulatedContent struct {
	contentType asn1.ObjectIdentifier
	octets      []byte
	detached    bool
}

func parseEncapsulatedContent(value asn1.RawValue, l Limits) (encapsulatedContent, error) {
	fields, err := der.Sequence(value, encapsulatedContentMinimumFields, encapsulatedContentMaximumFields)
	if err != nil {
		return encapsulatedContent{}, ErrSyntax
	}

	result := encapsulatedContent{detached: len(fields) == encapsulatedContentMinimumFields}
	if der.Decode(fields[0], &result.contentType) != nil {
		return encapsulatedContent{}, ErrSyntax
	}

	if !result.detached {
		content, err := der.Explicit(fields[1], 0)
		if err != nil || !der.Is(content, asn1.ClassUniversal, asn1.TagOctetString, false) {
			return encapsulatedContent{}, ErrSyntax
		}

		if len(content.Bytes) > l.MaxContentBytes {
			return encapsulatedContent{}, ErrPolicy
		}

		result.octets = content.Bytes
	}

	return result, nil
}

func marshalEncapsulatedContent(contentType asn1.ObjectIdentifier, input []byte, detached bool) ([]byte, error) {
	oid := der.OID(contentType)
	if len(oid) == 0 {
		return nil, ErrPolicy
	}

	if detached {
		return der.Seq(oid), nil
	}

	return der.Seq(oid, der.Ctx(0, der.Octets(input))), nil
}

// content distinguishes unspecified detached content from an explicitly empty
// detached message. For an attached message a supplied slice is an error.
func (c encapsulatedContent) content(external []byte, l Limits) ([]byte, error) {
	if c.detached != (external != nil) || len(external) > l.MaxContentBytes {
		return nil, ErrPolicy
	}

	if c.detached {
		return external, nil
	}

	return c.octets, nil
}

func contentTypeOrData(t asn1.ObjectIdentifier) asn1.ObjectIdentifier {
	if len(t) == 0 {
		return oidData()
	}

	return t
}
