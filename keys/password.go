package keys

import (
	"bytes"
	"context"
	"crypto"
	"crypto/fips140"
	"crypto/hmac"
	_ "crypto/sha1" // #nosec G505 -- Import-only SHA-1 requires explicit legacy policy and is denied in FIPS mode.
	_ "crypto/sha256"
	_ "crypto/sha3"
	_ "crypto/sha512"
	"encoding/asn1"
	"encoding/binary"
	"errors"
)

const (
	// AES key length in bits used when selecting and validating the export cipher.
	aes128KeyBits = 128
	// AES key length in bits used when selecting and validating the export cipher.
	aes192KeyBits           = 192
	aes256KeyBits           = 256
	defaultExportIterations = 600000
	defaultExportKeyBits    = aes256KeyBits
	// Number of KDF iterations between context checks.
	kdfCancellationInterval = 1024
	// Caps a derived key length before KDF allocation, independently of salt length.
	maximumDerivedKeyBytes = 64
	// Maximum accepted salt length for the supported password-based KDF profiles, in bytes.
	maximumSaltBytes = 64
	// Minimum accepted salt length for the supported password-based KDF profiles, in bytes.
	minimumSaltBytes = 8
	// The strict Go FIPS backend enforces a 112-bit minimum HMAC key length.
	minimumFIPSOnlyHMACKeyBytes = 112 / 8
)

var (
	// ErrPolicy reports unsupported password protection or invalid caller options.
	ErrPolicy = errors.New("key protection policy violation")
	// ErrDecrypt reports a wrong password or corrupted encrypted key material.
	// It does not distinguish a padding failure from an invalid decrypted key.
	ErrDecrypt = errors.New("key material decryption failed")
)

// EncryptionOptions selects PBES2 with PBKDF2-HMAC-SHA-2 and AES-CBC for key
// storage. Fresh 16-byte salts and IVs are generated for every encryption. Standalone
// encrypted PKCS#8 has no MAC; this is a storage format, not an authenticated
// transport or a network decryption service. XML Encryption applies its own algorithm and legacy policies.
type EncryptionOptions struct {
	// KeyBits selects AES-128, AES-192 or AES-256; zero selects 256.
	KeyBits int
	// Hash selects PBKDF2-HMAC-SHA-256, SHA-384 or SHA-512; zero selects SHA-256.
	Hash crypto.Hash
	// Iterations is the PBKDF2 count per KDF; zero selects 600000.
	Iterations int
}

type passwordState struct {
	ctx                         context.Context
	password                    []byte
	limits                      Limits
	remaining                   int
	allowLegacy                 bool
	legacyPBE                   bool
	saltSource                  *SaltSource
	allowBER                    bool
	berFields                   bool
	allowNonDefaultMACKeyLength bool
}

func newPasswordState(ctx context.Context, password []byte, limits Limits) (*passwordState, error) {
	if ctx == nil {
		return nil, ErrPolicy
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	limits, err := normalizeLimits(limits)
	if err != nil {
		return nil, err
	}

	if len(password) > limits.MaxPasswordBytes {
		return nil, ErrLimit
	}

	return &passwordState{ctx: ctx, password: bytes.Clone(password), limits: limits, remaining: limits.MaxKDFWork}, nil
}

func (p *passwordState) close() { clear(p.password) }
func (p *passwordState) charge(iterations, blocks int) error {
	if err := p.ctx.Err(); err != nil {
		return err
	}

	if iterations < p.limits.MinIterations || iterations > p.limits.MaxIterations || blocks < 1 || blocks > p.remaining/iterations {
		return ErrLimit
	}

	p.remaining -= iterations * blocks

	return nil
}

func (p *passwordState) derive(hash crypto.Hash, salt []byte, iterations, size int) ([]byte, error) {
	// PBKDF2 appends a 32-bit big-endian block counter to the salt.
	const pbkdf2CounterBytes = 4

	if (!p.acceptHash(hash) && !sha3(hash)) || size < 1 || size > maximumDerivedKeyBytes || len(salt) < minimumSaltBytes || len(salt) > maximumSaltBytes {
		return nil, ErrPolicy
	}

	blocks := (size + hash.Size() - 1) / hash.Size()
	if err := p.charge(iterations, blocks); err != nil {
		return nil, err
	}

	if fips140.Enforced() && len(p.password) < minimumFIPSOnlyHMACKeyBytes {
		return nil, ErrPolicy
	}

	prf := hmac.New(hash.New, p.password)
	out := make([]byte, blocks*hash.Size())

	u, t := make([]byte, hash.Size()), make([]byte, hash.Size())
	defer clear(u)
	defer clear(t)

	var counter [pbkdf2CounterBytes]byte
	for block := 1; block <= blocks; block++ {
		binary.BigEndian.PutUint32(counter[:], uint32(block))
		prf.Reset()
		prf.Write(salt)
		prf.Write(counter[:])
		u = prf.Sum(u[:0])
		copy(t, u)

		for i := 1; i < iterations; i++ {
			if i%kdfCancellationInterval == 0 {
				if err := p.ctx.Err(); err != nil {
					clear(out)
					return nil, err
				}
			}

			prf.Reset()
			prf.Write(u)

			u = prf.Sum(u[:0])
			for j := range t {
				t[j] ^= u[j]
			}
		}

		copy(out[(block-1)*hash.Size():], t)
	}

	if err := p.ctx.Err(); err != nil {
		clear(out)
		return nil, err
	}

	clear(out[size:])

	return out[:size:size], nil
}

// SHA-1 is an import-only compatibility choice. It never widens export or
// RFC 9879 PBMAC1 policy, and is unavailable when the FIPS backend is enabled.
func (p *passwordState) acceptHash(h crypto.Hash) bool {
	return sha2(h) || h == crypto.SHA1 && p.allowLegacy && !fips140.Enabled()
}

func sha2(h crypto.Hash) bool { return h == crypto.SHA256 || h == crypto.SHA384 || h == crypto.SHA512 }

func sha3(h crypto.Hash) bool {
	return h == crypto.SHA3_224 || h == crypto.SHA3_256 || h == crypto.SHA3_384 || h == crypto.SHA3_512
}

func normalizeEncryption(options EncryptionOptions) (EncryptionOptions, error) {
	if options.KeyBits == 0 {
		options.KeyBits = defaultExportKeyBits
	}

	if options.Hash == 0 {
		options.Hash = crypto.SHA256
	}

	if options.Iterations == 0 {
		options.Iterations = defaultExportIterations
	}

	if (options.KeyBits != aes128KeyBits && options.KeyBits != aes192KeyBits && options.KeyBits != aes256KeyBits) || !sha2(options.Hash) || options.Iterations < 1 {
		return EncryptionOptions{}, ErrPolicy
	}

	return options, nil
}

func oidPBES2() asn1.ObjectIdentifier { return asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 13} }

func oidPBKDF2() asn1.ObjectIdentifier { return asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 12} }

func oidPBMAC1() asn1.ObjectIdentifier { return asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 14} }

func oidHMAC1() asn1.ObjectIdentifier { return asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 7} }

func oidHMAC256() asn1.ObjectIdentifier { return asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 9} }

func oidHMAC384() asn1.ObjectIdentifier { return asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 10} }

func oidHMAC512() asn1.ObjectIdentifier { return asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 11} }

func oidAES128CBC() asn1.ObjectIdentifier {
	return asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 2}
}

func oidAES192CBC() asn1.ObjectIdentifier {
	return asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 22}
}

func oidAES256CBC() asn1.ObjectIdentifier {
	return asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 42}
}
