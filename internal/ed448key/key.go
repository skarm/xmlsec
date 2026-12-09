// Package ed448key validates Ed448 public keys and encodes RFC 8410 key identifiers.
package ed448key

import (
	"bytes"
	"crypto/subtle"
	"encoding/asn1"
	"errors"

	"github.com/cloudflare/circl/ecc/goldilocks"
	"github.com/cloudflare/circl/sign/ed448"

	"github.com/skarm/xmlsec/internal/der"
)

// ErrKey reports an invalid Ed448 key or key encoding.
var ErrKey = errors.New("invalid Ed448 key")

// OID returns the RFC 8410 id-Ed448 object identifier.
func OID() asn1.ObjectIdentifier { return asn1.ObjectIdentifier{1, 3, 101, 113} }

// ValidatePublicKey requires a canonical point in the nontrivial prime-order
// subgroup. CIRCL's scalar multiplication projects an input point onto that
// subgroup, so multiplication by one detects a torsion component.
func ValidatePublicKey(key ed448.PublicKey) error {
	if len(key) != ed448.PublicKeySize {
		return ErrKey
	}

	point, err := goldilocks.FromBytes(key)
	if err != nil || point.IsIdentity() {
		return ErrKey
	}

	curve := goldilocks.Curve{}
	if !curve.ScalarMult(&goldilocks.Scalar{1}, point).IsEqual(point) {
		return ErrKey
	}

	return nil
}

// MarshalPublicKey encodes a validated key as RFC 8410 SubjectPublicKeyInfo.
func MarshalPublicKey(key ed448.PublicKey) ([]byte, error) {
	if err := ValidatePublicKey(key); err != nil {
		return nil, err
	}

	bits := make([]byte, 1+len(key))
	copy(bits[1:], key)

	return der.Seq(der.Seq(der.OID(OID())), der.Wrap(asn1.ClassUniversal, asn1.TagBitString, false, bits)), nil
}

// MarshalPrivateKey encodes a consistent Ed448 key as RFC 8410
// PrivateKeyInfo with a CurvePrivateKey OCTET STRING.
func MarshalPrivateKey(private ed448.PrivateKey) ([]byte, error) {
	if len(private) != ed448.PrivateKeySize {
		return nil, ErrKey
	}

	seed := private[:ed448.SeedSize]
	derived := ed448.NewKeyFromSeed(seed)

	defer clear(derived)

	if subtle.ConstantTimeCompare(private, derived) != 1 {
		return nil, ErrKey
	}

	inner := der.Octets(seed)

	defer clear(inner)

	field := der.Octets(inner)

	defer clear(field)

	return der.Seq(der.Int(0), der.Seq(der.OID(OID())), field), nil
}

// ParsePublicKeyInfo examines a complete, DER-validated SubjectPublicKeyInfo.
// An Ed448 AlgorithmIdentifier must omit parameters. The key owns its bytes.
func ParsePublicKeyInfo(value asn1.RawValue) (key ed448.PublicKey, recognized bool, err error) {
	fields, err := der.Sequence(value, 2, 2)
	if err != nil {
		return nil, false, err
	}

	algorithm, err := der.Sequence(fields[0], 1, 2)
	if err != nil {
		return nil, false, err
	}

	if !der.OIDEqual(algorithm[0], OID()) {
		return nil, false, nil
	}

	bits := fields[1]
	if len(algorithm) != 1 || !der.Is(bits, asn1.ClassUniversal, asn1.TagBitString, false) ||
		len(bits.Bytes) != 1+ed448.PublicKeySize || bits.Bytes[0] != 0 {
		return nil, true, ErrKey
	}

	key = ed448.PublicKey(bits.Bytes[1:])
	if err := ValidatePublicKey(key); err != nil {
		return nil, true, err
	}

	return bytes.Clone(key), true, nil
}
