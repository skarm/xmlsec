package xmlenc

import (
	"context"
	"crypto/cipher"
	"crypto/rsa"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/tree"
)

const (
	defaultMaxPlaintextBytes = 8 << 20
	maximumPlaintextBytes    = 32 << 20
	maximumRSAExponent       = 1<<31 - 1
	maximumRSAKeyBits        = 16384
	minimumRSAExponent       = 3
	minimumRSAKeyBits        = 2048
)

const (
	gcmNonceBytes = 12
	gcmTagBytes   = 16
)

type keyTransport struct {
	algorithm    string
	wrappedBytes int
	keyBits      int
	wrap         func([]byte) ([]byte, error)
	unwrap       func(context.Context, []byte) ([]byte, error)
	oaep         OAEPParameters
	keyInfo      *tree.Node
	checkKeyInfo func(context.Context, document.Element) error
	pbkdf2Work   int
	// directAgreement derives the data key without a wrapped key.
	directAgreement bool
}

type profile struct {
	options    CipherOptions
	decryption DecryptOptions
	keyBytes   int
	transport  keyTransport
	direct     cipher.Block
	data       dataCipher
	keyName    string
}

func normalize(ctx context.Context, options CipherOptions) (profile, error) {
	if ctx == nil {
		return profile{}, ErrPolicy
	}

	if err := ctx.Err(); err != nil {
		return profile{}, err
	}

	if options.DataAlgorithm == "" {
		options.DataAlgorithm = AES256GCM
	}

	if options.OctetStreamType != "" && options.OctetStreamType != EXIType {
		return profile{}, ErrPolicy
	}

	data, err := dataAlgorithm(options.DataAlgorithm, options.AllowLegacy)
	if err != nil {
		return profile{}, ErrPolicy
	}

	if options.MaxPlaintextBytes == 0 {
		options.MaxPlaintextBytes = defaultMaxPlaintextBytes
	}

	if options.MaxPlaintextBytes < 1 || options.MaxPlaintextBytes > maximumPlaintextBytes {
		return profile{}, ErrPolicy
	}

	return profile{options: options, keyBytes: data.keyBytes, data: data}, nil
}

func normalizeDecryption(ctx context.Context, cipherOptions CipherOptions, options DecryptOptions) (profile, error) {
	p, err := normalize(ctx, cipherOptions)
	if err != nil {
		return profile{}, err
	}

	if options.XMLLimits == (document.Limits{}) {
		options.XMLLimits = document.DefaultLimits()
	}

	options.XMLLimits.MaxBytes = min(options.XMLLimits.MaxBytes, p.options.MaxPlaintextBytes)

	if err := options.XMLLimits.Validate(); err != nil {
		return profile{}, err
	}

	if options.External != nil {
		external, err := normalizeExternal(*options.External, p.options.MaxPlaintextBytes+p.data.overhead())
		if err != nil {
			return profile{}, err
		}

		options.External = &external
	}

	if options.CipherProcessing != nil {
		processing, err := normalizeCipherProcessing(*options.CipherProcessing)
		if err != nil {
			return profile{}, err
		}

		options.CipherProcessing = &processing
	}

	p.decryption = options

	return p, nil
}

func validateRSAKey(key *rsa.PublicKey) error {
	if key == nil || key.N == nil || key.N.Sign() <= 0 || key.N.Bit(0) == 0 || key.N.BitLen() < minimumRSAKeyBits || key.N.BitLen() > maximumRSAKeyBits || key.E < minimumRSAExponent || key.E%2 == 0 || key.E > maximumRSAExponent {
		return ErrPolicy
	}

	return nil
}
