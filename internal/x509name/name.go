// Package x509name compares bounded X.509 distinguished names without changing
// their original DER, which remains the input to signatures and identifier hashes.
package x509name

import (
	"bytes"
	"context"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/skarm/xmlsec/internal/der"
)

const (
	maximumOIDBytes = 128
)

const (
	maxNameBytes = 64 << 10
	maxRDNs      = 256
	maxAVAs      = 1024
	maxKeyBytes  = 1 << 20
)

var (
	// ErrInvalid reports malformed DER or a prohibited stored string.
	ErrInvalid = errors.New("invalid distinguished name")
	// ErrUnsupported reports an attribute encoding outside the selected matching profile.
	ErrUnsupported = errors.New("unsupported distinguished name encoding")
	// ErrLimit reports the fixed byte, RDN, AVA or prepared-key budget.
	ErrLimit = errors.New("distinguished name resource limit exceeded")
)

// Key returns an unambiguous comparison key under RFC5280 section7.1.
// UTF8String, PrintableString, BMPString, UniversalString and the invariant
// Teletex subset use RFC 4518 caseIgnoreMatch with Unicode 3.2.
// domainComponent IA5String uses the exact ASCII case-insensitive rule in7.3.
// Other attribute encodings return ErrUnsupported. Empty RDNSequence is allowed;
// each present RDN must contain at least one AVA. The input is never modified.
// Limits are64KiB DER,256 RDNs,1024 AVAs and1MiB prepared key.
func Key(ctx context.Context, rawDER []byte) (string, error) {
	if ctx == nil {
		return "", ErrInvalid
	}

	if err := ctx.Err(); err != nil {
		return "", err
	}

	if len(rawDER) > maxNameBytes {
		return "", ErrLimit
	}

	if key, ok := nameCacheGet(rawDER); ok {
		if err := ctx.Err(); err != nil {
			return "", err
		}

		return key, nil
	}

	key, err := key(ctx, rawDER)
	if err != nil {
		return "", err
	}

	if err := ctx.Err(); err != nil {
		return "", err
	}

	nameCachePut(string(rawDER), key)

	return key, nil
}

// Equal performs semantic name comparison. Invalid/unsupported input or exhausted
// limits return false with an error; even identical malformed DER is rejected.
func Equal(ctx context.Context, a, b []byte) (bool, error) {
	left, err := Key(ctx, a)
	if err != nil {
		return false, err
	}

	right, err := Key(ctx, b)
	if err != nil {
		return false, err
	}

	if err := ctx.Err(); err != nil {
		return false, err
	}

	return left == right, nil
}

// EqualOrExact uses strict semantic comparison where supported. Only identical,
// completely validated DER may fall back when an optional value encoding is
// unsupported. Invalid/prohibited names, limits and cancellation never fall back.
func EqualOrExact(ctx context.Context, a, b []byte) (bool, error) {
	same, err := Equal(ctx, a, b)
	if err == nil || !errors.Is(err, ErrUnsupported) {
		return same, err
	}

	if ctx == nil {
		return false, ErrInvalid
	}

	if control := ctx.Err(); control != nil {
		return false, control
	}

	if bytes.Equal(a, b) {
		return true, nil
	}

	return false, err
}

func key(ctx context.Context, raw []byte) (string, error) {
	const (
		maximumNameDepth    = 6
		maximumAVANodes     = 5
		comparisonKeyPrefix = "DN4518\x00"
	)

	root, err := der.ReadLimits(raw, maxNameBytes, maximumNameDepth, 1+maxRDNs+maximumAVANodes*maxAVAs)
	if err != nil {
		return "", nameDERError(err)
	}

	if root.Class != asn1.ClassUniversal || root.Tag != asn1.TagSequence || !root.IsCompound {
		return "", ErrInvalid
	}

	rdns, err := der.ChildrenLimit(root, maxRDNs)
	if err != nil {
		return "", nameDERError(err)
	}

	out := binary.AppendUvarint([]byte(comparisonKeyPrefix), uint64(len(rdns)))
	count := 0
	unsupported := false

	for _, rdn := range rdns {
		if err := ctx.Err(); err != nil {
			return "", err
		}

		if rdn.Class != asn1.ClassUniversal || rdn.Tag != asn1.TagSet || !rdn.IsCompound {
			return "", ErrInvalid
		}

		avas, err := der.ChildrenLimit(rdn, maxAVAs-count)
		if err != nil {
			return "", nameDERError(err)
		}

		if len(avas) == 0 {
			return "", ErrInvalid
		}

		count += len(avas)

		keys := make([]string, 0, len(avas))
		for _, ava := range avas {
			k, err := avaKey(ctx, ava)
			if errors.Is(err, ErrUnsupported) {
				unsupported = true
				continue
			}

			if err != nil {
				return "", err
			}

			keys = append(keys, k)
		}

		slices.Sort(keys)

		out = binary.AppendUvarint(out, uint64(len(keys)))
		for _, k := range keys {
			if len(k) > maxKeyBytes-len(out)-binary.MaxVarintLen64 {
				return "", ErrLimit
			}

			out = binary.AppendUvarint(out, uint64(len(k)))
			out = append(out, k...)
		}
	}

	if unsupported {
		return "", ErrUnsupported
	}

	return string(out), ctx.Err()
}

func avaKey(ctx context.Context, ava asn1.RawValue) (string, error) {
	const (
		avaFields             = 2
		unicodeMatchKind byte = 1
		domainMatchKind  byte = 2
	)

	if ava.Class != asn1.ClassUniversal || ava.Tag != asn1.TagSequence || !ava.IsCompound {
		return "", ErrInvalid
	}

	fields, err := der.ChildrenLimit(ava, avaFields)
	if err != nil || len(fields) != avaFields {
		return "", ErrInvalid
	}

	typ, value := fields[0], fields[1]

	if typ.Class != asn1.ClassUniversal || typ.Tag != asn1.TagOID || typ.IsCompound {
		return "", ErrInvalid
	}

	if len(typ.Bytes) > maximumOIDBytes {
		return "", ErrLimit
	}

	var oid asn1.ObjectIdentifier
	if der.Unmarshal(typ.FullBytes, &oid) != nil {
		return "", ErrInvalid
	}

	if value.Class != asn1.ClassUniversal || value.IsCompound {
		return "", ErrUnsupported
	}

	var prepared string

	kind := unicodeMatchKind

	if oid.Equal(asn1.ObjectIdentifier{0, 9, 2342, 19200300, 100, 1, 25}) {
		if value.Tag != asn1.TagIA5String {
			return "", ErrUnsupported
		}

		prepared = strings.ToLower(string(value.Bytes)) // DER scanner already enforces ASCII.
		kind = domainMatchKind
	} else {
		decoded, err := DirectoryString(value)
		if err != nil {
			return "", err
		}

		prepared, err = prepare(ctx, decoded)
		if err != nil {
			return "", err
		}
	}

	out := binary.AppendUvarint(nil, uint64(len(typ.Bytes)))
	out = append(out, typ.Bytes...)
	out = append(out, kind)
	out = append(out, prepared...)

	return string(out), nil
}

func nameDERError(err error) error {
	if errors.Is(err, der.ErrLimit) {
		return fmt.Errorf("%w: %w", ErrLimit, err)
	}

	return fmt.Errorf("%w: %w", ErrInvalid, err)
}

// DirectoryString decodes a validated primitive DirectoryString. Ambiguous
// Teletex bytes outside the invariant repertoire require exact DER matching.
func DirectoryString(v asn1.RawValue) (string, error) {
	if v.Class != 0 || v.IsCompound {
		return "", ErrUnsupported
	}

	b := v.Bytes

	var out strings.Builder

	switch v.Tag {
	case asn1.TagUTF8String, asn1.TagPrintableString:
		return string(b), nil
	case asn1.TagBMPString:
		if len(b)%2 != 0 {
			return "", ErrInvalid
		}

		for len(b) > 0 {
			out.WriteRune(rune(binary.BigEndian.Uint16(b)))
			b = b[2:]
		}
	case der.TagUniversalString:
		if len(b)%4 != 0 {
			return "", ErrInvalid
		}

		for len(b) > 0 {
			c := binary.BigEndian.Uint32(b)
			if c > 0x10ffff {
				return "", ErrInvalid
			}

			out.WriteRune(rune(c))

			b = b[4:]
		}
	case asn1.TagT61String:
		for _, c := range b {
			if c < 32 || c > 126 || strings.ContainsRune("#$^\\~`{}|", rune(c)) {
				return "", ErrUnsupported
			}
		}

		return string(b), nil
	default:
		return "", ErrUnsupported
	}

	return out.String(), nil
}
