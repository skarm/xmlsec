package keys

import (
	"bytes"
	"crypto"
	"crypto/fips140"
	"crypto/x509"
	"encoding/asn1"

	"github.com/cloudflare/circl/sign/ed448"

	"github.com/skarm/xmlsec/internal/der"
	"github.com/skarm/xmlsec/internal/ed448key"
)

// parsePKCS8PrivateKey extends the standard-library decoder with strict
// RFC 8410 PrivateKeyInfo for Ed448. The raw input remains caller-owned.
func parsePKCS8PrivateKey(raw []byte, limits Limits) (any, error) {
	key, err := x509.ParsePKCS8PrivateKey(raw)
	if err == nil {
		return key, nil
	}

	value, decodeErr := readDER(raw, limits.MaxKeyBytes, limits)
	if decodeErr != nil {
		return nil, decodeErr
	}

	fields, decodeErr := privateKeyInfoFields(value)
	if decodeErr != nil {
		return nil, err
	}

	algorithm, decodeErr := der.Sequence(fields[1], algorithmIdentifierMinimumFields, algorithmIdentifierMaximumFields)
	if decodeErr != nil || !der.OIDEqual(algorithm[0], ed448key.OID()) {
		return nil, err
	}

	if fips140.Enabled() {
		return nil, ErrPolicy
	}

	if len(algorithm) != algorithmIdentifierMinimumFields {
		return nil, ErrFormat
	}

	seed, decodeErr := readDER(fields[2].Bytes, limits.MaxKeyBytes, limits)
	if decodeErr != nil || !der.Is(seed, asn1.ClassUniversal, asn1.TagOctetString, false) || len(seed.Bytes) != ed448.SeedSize {
		return nil, ErrFormat
	}

	private := ed448.NewKeyFromSeed(seed.Bytes)
	if public := fields[len(fields)-1]; der.Is(public, asn1.ClassContextSpecific, privateKeyPublicKeyTag, false) {
		if len(public.Bytes) != 1+ed448.PublicKeySize || public.Bytes[0] != 0 ||
			!bytes.Equal(public.Bytes[1:], private[ed448.SeedSize:]) {
			clear(private)
			return nil, ErrFormat
		}
	}

	return private, nil
}

func marshalPKCS8PrivateKey(key crypto.Signer) ([]byte, error) {
	private, ok := key.(ed448.PrivateKey)
	if !ok {
		return x509.MarshalPKCS8PrivateKey(key)
	}

	if fips140.Enabled() {
		return nil, ErrPolicy
	}

	return ed448key.MarshalPrivateKey(private)
}
