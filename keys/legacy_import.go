package keys

import (
	"bytes"
	"crypto"
	"crypto/des" // #nosec G502 -- Explicit offline import only, never export.
	"crypto/fips140"
	"encoding/asn1"

	"github.com/skarm/xmlsec/internal/der"
)

// PBES1 pbeWithSHA1AndDES-CBC and PKCS#12 pbeWithSHAAnd3-KeyTripleDES-CBC.
// Only caller-selected offline imports reach this path. These formats provide
// no standalone authentication and must never be exposed as a network service.
func decryptLegacyPBE(s *passwordState, oid asn1.ObjectIdentifier, params asn1.RawValue, encrypted []byte, maximum int) ([]byte, error) {
	if fips140.Enabled() || !s.legacyPBE {
		return nil, ErrPolicy
	}

	single := oid.Equal(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 10})
	if !single && !oid.Equal(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 1, 3}) {
		return nil, ErrPolicy
	}

	f, err := der.Sequence(params, 2, 2)
	if err != nil || !der.Is(f[0], 0, asn1.TagOctetString, false) || len(encrypted) == 0 || len(encrypted)%des.BlockSize != 0 {
		return nil, ErrFormat
	}

	if len(encrypted) > maximum && len(encrypted)-maximum > des.BlockSize {
		return nil, ErrLimit
	}

	salt := f[0].Bytes

	n, err := integer(f[1])
	if err != nil || len(salt) < minimumSaltBytes || len(salt) > maximumSaltBytes || single && len(salt) != 8 {
		return nil, ErrFormat
	}

	if single {
		if err = s.charge(n, 1); err != nil {
			return nil, err
		}

		material, err := iterateLegacy(s, n, s.password, salt)
		if err != nil {
			return nil, err
		}
		defer clear(material)

		block, err := des.NewCipher(material[:8]) // #nosec G405 -- Read-only PBES1 compatibility.
		if err != nil {
			return nil, ErrPolicy
		}

		return decryptPadded(s, block, material[8:16], encrypted, maximum)
	}

	if err = s.charge(n, 3); err != nil {
		return nil, err
	}

	password, err := bmpPassword(s.password)
	if err != nil {
		return nil, err
	}
	defer clear(password)

	key, err := legacyMaterial(s, n, 1, 24, salt, password)
	if err != nil {
		return nil, err
	}
	defer clear(key)

	iv, err := legacyMaterial(s, n, 2, 8, salt, password)
	if err != nil {
		return nil, err
	}
	defer clear(iv)

	block, err := des.NewTripleDESCipher(key) // #nosec G405 -- Read-only PKCS#12 compatibility.
	if err != nil {
		return nil, ErrPolicy
	}

	return decryptPadded(s, block, iv, encrypted, maximum)
}

func iterateLegacy(s *passwordState, n int, first, second []byte) ([]byte, error) {
	h := crypto.SHA1.New()
	h.Write(first)
	h.Write(second)
	out := h.Sum(nil)

	for i := 1; i < n; i++ {
		if i%kdfCancellationInterval == 0 {
			if err := s.ctx.Err(); err != nil {
				clear(out)
				return nil, err
			}
		}

		h.Reset()
		h.Write(out)
		out = h.Sum(out[:0])
	}

	return out, nil
}

// RFC 7292 Appendix B.2. Each block of I is updated independently, in
// big-endian order, with carry initialized to one for each addition.
func legacyMaterial(s *passwordState, n int, id byte, size int, salt, password []byte) ([]byte, error) {
	v := crypto.SHA1.New().BlockSize()
	d := bytes.Repeat([]byte{id}, v)

	repeated := repeatBlock(password, v)
	defer clear(repeated)

	input := append(repeatBlock(salt, v), repeated...)
	defer clear(input)

	out := make([]byte, size)
	for offset := 0; offset < size; {
		a, err := iterateLegacy(s, n, d, input)
		if err != nil {
			clear(out)
			return nil, err
		}

		offset += copy(out[offset:], a)
		if offset < size {
			for start := 0; start < len(input); start += v {
				carry := 1
				for i := v - 1; i >= 0; i-- {
					sum := int(input[start+i]) + int(a[i%len(a)]) + carry
					input[start+i] = byte(sum & 255)
					carry = sum >> 8
				}
			}
		}

		clear(a)
	}

	return out, nil
}
