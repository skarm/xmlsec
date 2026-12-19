//nolint:staticcheck // SipHash is the algorithm name, unrelated to SIP.
package xmldsig

import (
	"context"
	"crypto/fips140"
	"crypto/subtle"
	"encoding/binary"
	"io"

	"github.com/skarm/xmlsec/internal/siphash"
)

// SipHash24 identifies RFC 9231 §2.2.5. Its short 64-bit tag is intended
// only for interoperability with profiles that explicitly require it.
const SipHash24 = "http://www.w3.org/2021/04/xmldsig-more#siphash-2-4"

// SipHashTag authenticates canonical SignedInfo octets with a 16-byte shared
// key and returns the raw eight bytes to encode in SignatureValue. The caller
// must enforce the parameterless SipHash24 method and validate references.
func SipHashTag(signedInfo, secret []byte) ([]byte, error) {
	if fips140.Enabled() {
		return nil, ErrPolicy
	}

	if len(secret) != 16 {
		return nil, ErrKey
	}

	k0 := binary.LittleEndian.Uint64(secret[:8])
	k1 := binary.LittleEndian.Uint64(secret[8:])

	return binary.LittleEndian.AppendUint64(nil, siphash.Hash(k0, k1, signedInfo)), nil
}

// VerifySipHashTag checks a decoded SignatureValue against canonical SignedInfo
// octets. This does not perform XML signature or reference validation.
func VerifySipHashTag(signedInfo, value, secret []byte) error {
	tag, err := SipHashTag(signedInfo, secret)
	if err != nil {
		return err
	}

	return compareSipTag(tag, value)
}

func compareSipTag(tag, value []byte) error {
	defer clear(tag)

	if subtle.ConstantTimeCompare(tag, value) != 1 {
		return ErrSignature
	}

	return nil
}

// SipHashTagReader computes SipHashTag over at most limit canonical bytes.
// The caller owns src. One extra byte may be read to detect overflow.
func SipHashTagReader(ctx context.Context, src io.Reader, secret []byte, limit int64) ([]byte, error) {
	if fips140.Enabled() {
		return nil, ErrPolicy
	}

	if len(secret) != 16 {
		return nil, ErrKey
	}

	return sumOptionalReader(ctx, src, limit, siphash.New(secret))
}

// VerifySipHashTagReader compares a decoded tag with the tag of the bounded
// stream. As with VerifySipHashTag, XML and reference validation are separate.
func VerifySipHashTagReader(ctx context.Context, src io.Reader, value, secret []byte, limit int64) error {
	tag, err := SipHashTagReader(ctx, src, secret, limit)
	if err != nil {
		return err
	}

	return compareSipTag(tag, value)
}
