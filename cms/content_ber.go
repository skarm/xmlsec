package cms

import (
	"bytes"
	"context"
	"crypto/aes"
	"encoding/asn1"

	"github.com/skarm/xmlsec/internal/ber"
	"github.com/skarm/xmlsec/internal/der"
)

const primitiveContext0Tag = 0x80

// The selected CMS wrappers and payload OCTET STRING can use BER. Opaque
// fields are copied verbatim and then validated as DER, including attributes.
func parseContentBER(ctx context.Context, input []byte, contentType asn1.ObjectIdentifier, l Limits) (asn1.RawValue, error) {
	normalized, err := normalizeContentBER(ctx, input, contentType, l)
	if err != nil {
		return asn1.RawValue{}, err
	}

	return readContentInfo(normalized, contentType, l)
}

func normalizeContentBER(ctx context.Context, input []byte, contentType asn1.ObjectIdentifier, l Limits) ([]byte, error) {
	root, err := ber.Read(ctx, input, ber.Limits{MaxBytes: l.MaxBytes, MaxDepth: maximumBERDepth, MaxNodes: maximumBERNodes})
	if err != nil {
		return nil, cmsBERError(err)
	}

	if root.Tag != encodedSequenceTag || len(root.Children) != contentInfoFields {
		return nil, ErrSyntax
	}

	oid, explicit := root.Children[0], root.Children[1]

	oid.Full, err = normalizeField(ctx, oid, plainField, l.MaxBytes)
	if err != nil {
		return nil, err
	}

	var received asn1.ObjectIdentifier
	if err := der.Unmarshal(oid.Full, &received); err != nil {
		return nil, ErrSyntax
	}

	if !received.Equal(contentType) {
		if contentType.Equal(oidSignedData()) {
			return nil, ErrSyntax
		}

		return nil, ErrUnsupported
	}

	if explicit.Tag != encodedContext0Tag || len(explicit.Children) != 1 {
		return nil, ErrSyntax
	}

	body := explicit.Children[0]
	if body.Tag != encodedSequenceTag {
		return nil, ErrSyntax
	}

	index, encrypted, err := berContentIndex(contentType, body.Children)
	if err != nil {
		return nil, err
	}

	content, err := readBERContent(ctx, body.Children[index], encrypted, l)
	if err != nil {
		return nil, err
	}

	bodySize := content.size()

	for i, field := range body.Children {
		if i != index {
			normalized, e := normalizeField(ctx, field, bodyRole(contentType, i, index, len(body.Children)-1, field.Tag), l.MaxBytes)
			if e != nil {
				return nil, e
			}

			body.Children[i].Full = normalized
			bodySize += len(normalized)
		}
	}

	bodyHeader := der.Header(encodedSequenceTag, bodySize)
	explicitHeader := der.Header(encodedContext0Tag, len(bodyHeader)+bodySize)
	rootSize := len(oid.Full) + len(explicitHeader) + len(bodyHeader) + bodySize

	rootHeader := der.Header(encodedSequenceTag, rootSize)
	if len(rootHeader)+rootSize > l.MaxBytes {
		return nil, ErrPolicy
	}

	var out bytes.Buffer
	out.Grow(len(rootHeader) + rootSize)
	out.Write(rootHeader)
	out.Write(oid.Full)
	out.Write(explicitHeader)
	out.Write(bodyHeader)

	for i, field := range body.Children {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		if i == index {
			if err := content.appendTo(ctx, &out); err != nil {
				return nil, err
			}
		} else {
			out.Write(field.Full)
		}
	}

	return out.Bytes(), ctx.Err()
}

func berContentIndex(t asn1.ObjectIdentifier, fields []ber.Value) (index int, encrypted bool, err error) {
	switch {
	case t.Equal(oidSignedData()):
		if len(fields) >= signedDataMinimumFields && len(fields) <= signedDataMaximumFields {
			return 2, false, nil
		}
	case t.Equal(oidDigestedData()):
		if len(fields) == digestedDataFields {
			return 2, false, nil
		}
	case t.Equal(oidEncryptedData()):
		if len(fields) >= 2 && len(fields) <= 3 {
			return 1, true, nil
		}
	case t.Equal(oidEnvelopedData()):
		if len(fields) >= 3 && len(fields) <= 5 {
			index := 2
			if fields[1].Tag == encodedContext0Tag {
				index++
			}

			if index < len(fields) {
				return index, true, nil
			}
		}
	case t.Equal(oidAuthenticatedData()):
		// Tagged optional originatorInfo and digestAlgorithm bracket the two
		// mandatory recipient and MAC algorithm fields.
		if len(fields) >= authenticatedDataMinimumFields && len(fields) <= authenticatedDataMaximumFields {
			index := 3
			if fields[1].Tag == encodedContext0Tag {
				index++
			}

			if fields[index].Tag == encodedContext0Tag+authDigestAlgorithmTag {
				index++
			}

			if index < len(fields) {
				return index, false, nil
			}
		}
	}

	return 0, false, ErrSyntax
}

type berContent struct {
	prefix        []ber.Value
	octets        ber.Value
	octetsSize    int
	octetsHeader  []byte
	contentHeader []byte
	wrapperHeader []byte
}

func readBERContent(ctx context.Context, value ber.Value, encrypted bool, l Limits) (berContent, error) {
	required := encapsulatedContentMinimumFields
	if encrypted {
		required++
	}

	if value.Tag != encodedSequenceTag || len(value.Children) < required || len(value.Children) > required+1 {
		return berContent{}, ErrSyntax
	}

	c := berContent{prefix: value.Children[:required]}
	for i, f := range c.prefix {
		b, err := normalizeField(ctx, f, plainField, l.MaxBytes)
		if err != nil {
			return berContent{}, err
		}

		c.prefix[i].Full = b
	}

	if len(value.Children) == required+1 {
		field := value.Children[required]
		maximum := l.MaxContentBytes

		if encrypted {
			// A primitive or constructed IMPLICIT [0] replaces the OCTET
			// STRING tag while retaining its normal BER component encoding.
			switch field.Tag {
			case primitiveContext0Tag:
				field.Tag = asn1.TagOctetString
			case encodedContext0Tag:
				field.Tag = 0x20 | asn1.TagOctetString
			default:
				return berContent{}, ErrSyntax
			}

			maximum = min(maximum, l.MaxBytes) + aes.BlockSize
		} else {
			if field.Tag != encodedContext0Tag || len(field.Children) != 1 {
				return berContent{}, ErrSyntax
			}

			field = field.Children[0]
		}

		size, err := ber.OctetLength(ctx, field, maximum)
		if err != nil {
			return berContent{}, cmsBERError(err)
		}

		c.octets, c.octetsSize = field, size
		if encrypted {
			c.octetsHeader = der.Header(primitiveContext0Tag, size)
		} else {
			c.octetsHeader = der.Header(asn1.TagOctetString, size)
			c.contentHeader = der.Header(encodedContext0Tag, len(c.octetsHeader)+size)
		}
	}

	c.wrapperHeader = der.Header(encodedSequenceTag, c.bodySize())

	return c, nil
}

func (c berContent) bodySize() int {
	size := len(c.contentHeader) + len(c.octetsHeader) + c.octetsSize
	for _, field := range c.prefix {
		size += len(field.Full)
	}

	return size
}

func (c berContent) size() int { return len(c.wrapperHeader) + c.bodySize() }

func (c berContent) appendTo(ctx context.Context, out *bytes.Buffer) error {
	out.Write(c.wrapperHeader)

	for _, field := range c.prefix {
		out.Write(field.Full)
	}

	out.Write(c.contentHeader)
	out.Write(c.octetsHeader)

	if len(c.octetsHeader) != 0 {
		return cmsBERError(ber.AppendOctets(ctx, c.octets, out, out.Len()+c.octetsSize))
	}

	return nil
}
