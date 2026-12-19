package keys

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/asn1"

	"github.com/skarm/xmlsec/internal/ber"
	"github.com/skarm/xmlsec/internal/der"
)

// MarshalECPrivateKey exports an unencrypted RFC 5915 named-curve key in
// DER. The caller must protect the returned secret and clear it after use.
func MarshalECPrivateKey(key *ecdsa.PrivateKey, limits Limits) ([]byte, error) {
	l, err := normalizeLimits(limits)
	if err != nil {
		return nil, err
	}

	owned, err := copyECDSAPrivateKey(key)
	if err != nil {
		return nil, err
	}

	raw, err := x509.MarshalECPrivateKey(owned)
	if err != nil {
		return nil, ErrFormat
	}

	if len(raw) > l.MaxInputBytes {
		clear(raw)
		return nil, ErrLimit
	}

	if _, err = parsePrivateDER(ecPrivateKeyPEMType, raw, l); err != nil {
		clear(raw)
		return nil, err
	}

	return raw, nil
}

// ParseECPrivateKeyBER accepts one binary RFC 5915 key. BER compatibility
// applies only to the SEC1 structure, never to signed objects or containers.
func ParseECPrivateKeyBER(ctx context.Context, data []byte, limits Limits) (*ecdsa.PrivateKey, error) {
	if ctx == nil {
		return nil, ErrPolicy
	}

	l, err := normalizeLimits(limits)
	if err != nil {
		return nil, err
	}

	maxBytes := min(l.MaxKeyBytes, l.MaxInputBytes)

	root, err := ber.Read(ctx, data, ber.Limits{MaxBytes: maxBytes, MaxDepth: l.MaxASN1Depth, MaxNodes: l.MaxASN1Nodes})
	if err != nil {
		return nil, pkcs12BERError(err)
	}

	f := root.Children
	if root.Tag != encodedSequenceTag || len(f) < 3 || len(f) > 4 || f[0].Tag != asn1.TagInteger || !bytes.Equal(f[0].Body, []byte{1}) || f[2].Tag != 0xa0 || len(f[2].Children) != 1 || f[2].Children[0].Tag != asn1.TagOID {
		return nil, ErrFormat
	}

	var scalar bytes.Buffer
	defer func() { clear(scalar.Bytes()) }()

	if err := ber.AppendOctets(ctx, f[1], &scalar, maxBytes); err != nil {
		return nil, pkcs12BERError(err)
	}

	octets := der.Octets(scalar.Bytes())
	defer clear(octets)

	fields := [][]byte{der.Int(1), octets, der.Ctx(0, der.Wrap(0, asn1.TagOID, false, f[2].Children[0].Body))}
	if len(f) == 4 {
		if f[3].Tag != 0xa1 || len(f[3].Children) != 1 {
			return nil, ErrFormat
		}

		pub := bytes.NewBuffer([]byte{0})
		if err := appendPublicBits(ctx, pub, f[3].Children[0]); err != nil {
			return nil, err
		}

		fields = append(fields, der.Ctx(1, der.Wrap(0, asn1.TagBitString, false, pub.Bytes())))
	}

	raw := der.Seq(fields...)
	defer clear(raw)

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	key, err := parsePrivateDER(ecPrivateKeyPEMType, raw, l)
	if err != nil {
		return nil, err
	}

	ec, ok := key.(*ecdsa.PrivateKey)
	if !ok {
		return nil, ErrFormat
	}

	return ec, nil
}

// An encoded EC point is octet aligned, including the final BER segment.
func appendPublicBits(ctx context.Context, out *bytes.Buffer, v ber.Value) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	switch v.Tag {
	case asn1.TagBitString:
		if len(v.Body) == 0 || v.Body[0] != 0 {
			return ErrFormat
		}

		out.Write(v.Body[1:])
	case 0x23:
		for _, part := range v.Children {
			if err := appendPublicBits(ctx, out, part); err != nil {
				return err
			}
		}
	default:
		return ErrFormat
	}

	return nil
}
