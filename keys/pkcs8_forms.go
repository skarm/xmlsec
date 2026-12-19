package keys

import (
	"bytes"
	"context"
	"encoding/asn1"

	"github.com/skarm/xmlsec/internal/ber"
	"github.com/skarm/xmlsec/internal/der"
)

// Wrapper-only compatibility keeps algorithms, attributes and keys opaque.
// Field compatibility is a separate explicit choice. Both paths finish with
// the normal strict DER structure and key consistency checks.
func normalizePrivateBER(ctx context.Context, input []byte, maximum int, limits Limits, encrypted, fields bool) ([]byte, error) {
	root, err := ber.Read(ctx, input, ber.Limits{MaxBytes: maximum, MaxDepth: limits.MaxASN1Depth, MaxNodes: limits.MaxASN1Nodes})
	if err != nil {
		return nil, pkcs12BERError(err)
	}

	if root.Tag != encodedSequenceTag {
		return nil, ErrFormat
	}

	// Preserve strict DER PKCS#1/SEC1 inputs on the unencrypted API. A BER
	// traditional key remains invalid; compatibility is confined to PKCS#8.
	if !encrypted && len(root.Children) >= 2 && root.Children[1].Tag != encodedSequenceTag {
		if _, err := readDER(input, maximum, limits); err != nil {
			return nil, err
		}

		return bytes.Clone(input), nil
	}

	at := 2

	if encrypted {
		if len(root.Children) != 2 {
			return nil, ErrFormat
		}

		at = 1
	} else if len(root.Children) < privateKeyInfoMinimumFields || len(root.Children) > privateKeyInfoMaximumFields {
		return nil, ErrFormat
	}

	var octets bytes.Buffer
	defer func() { clear(octets.Bytes()) }()

	if err := ber.AppendOctets(ctx, root.Children[at], &octets, maximum); err != nil {
		return nil, pkcs12BERError(err)
	}

	payload := octets.Bytes()
	if fields && !encrypted {
		key, e := ber.Read(ctx, payload, ber.Limits{MaxBytes: limits.MaxKeyBytes, MaxDepth: limits.MaxASN1Depth, MaxNodes: limits.MaxASN1Nodes})
		if e != nil {
			return nil, pkcs12BERError(e)
		}

		payload, e = normalizeKeyField(ctx, key, limits.MaxKeyBytes, false)
		if e != nil {
			return nil, e
		}
		defer clear(payload)
	}

	return assemblePrivateFields(ctx, root, at, payload, maximum, limits, fields)
}

func assemblePrivateFields(ctx context.Context, root ber.Value, at int, payload []byte, maximum int, limits Limits, fields bool) ([]byte, error) {
	parts := make([][]byte, 0, len(root.Children))

	defer func() {
		if fields {
			for _, part := range parts {
				clear(part)
			}
		}
	}()

	for i, child := range root.Children {
		if i == at {
			parts = append(parts, der.Octets(payload))
		} else if fields {
			part, e := normalizeKeyField(ctx, child, limits.MaxKeyBytes, at == 2 && i == 3 && child.Tag == encodedContext0Tag)
			if e != nil {
				return nil, e
			}

			parts = append(parts, part)
		} else {
			parts = append(parts, child.Full)
		}
	}

	if !fields {
		defer clear(parts[at])
	}

	out := der.Seq(parts...)
	if len(out) > maximum {
		clear(out)
		return nil, ErrLimit
	}

	if _, err := readDER(out, maximum, limits); err != nil {
		clear(out)
		return nil, err
	}

	if err := ctx.Err(); err != nil {
		clear(out)
		return nil, err
	}

	return out, nil
}

// Only low-tag-number fields from the supported key formats are rebuilt.
// SET ordering is canonicalized before the ordinary attribute checks.
func normalizeKeyField(ctx context.Context, v ber.Value, maximum int, attributes bool) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	if len(v.Full) > maximum {
		return nil, ErrLimit
	}

	const constructed = 0x20

	if v.Tag&31 == 31 {
		return nil, ErrFormat
	}

	if v.Tag&constructed == 0 {
		return der.Wrap(int(v.Tag>>6), int(v.Tag&31), false, v.Body), nil
	}

	switch v.Tag {
	case constructed | asn1.TagOctetString:
		var buf bytes.Buffer
		defer func() { clear(buf.Bytes()) }()

		if e := ber.AppendOctets(ctx, v, &buf, maximum); e != nil {
			return nil, pkcs12BERError(e)
		}

		return der.Octets(buf.Bytes()), nil
	case constructed | asn1.TagBitString:
		buf := bytes.NewBuffer([]byte{0})
		if e := appendPublicBits(ctx, buf, v); e != nil {
			return nil, e
		}

		return der.Wrap(0, asn1.TagBitString, false, buf.Bytes()), nil
	case encodedSequenceTag, constructed | asn1.TagSet, encodedContext0Tag, 0xa1:
	default:
		return nil, ErrFormat
	}

	parts := make([][]byte, 0, len(v.Children))
	defer func() {
		for _, p := range parts {
			clear(p)
		}
	}()

	total := 0

	for _, child := range v.Children {
		part, err := normalizeKeyField(ctx, child, maximum, false)
		if err != nil {
			return nil, err
		}

		parts = append(parts, part)
		if len(part) > maximum-total {
			return nil, ErrLimit
		}

		total += len(part)
	}

	if attributes || v.Tag == constructed|asn1.TagSet {
		set := der.Set(parts...)
		set[0] = v.Tag

		return set, nil
	}

	out := der.Seq(parts...)
	out[0] = v.Tag

	return out, nil
}
