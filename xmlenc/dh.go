package xmlenc

import (
	"bytes"
	"context"
	"crypto"
	"crypto/aes"
	"crypto/fips140"
	"crypto/sha256"
	"strconv"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/nilcheck"
)

const (
	// DHES is XML Encryption 1.1 finite-field DH with explicit key derivation.
	DHES = Namespace11 + "dh-es"
	// DHLegacy is XML Encryption finite-field DH with the legacy key derivation.
	DHLegacy = Namespace + "dh"
	// DHKeyValue is the URI of the XML Encryption finite-field public key.
	DHKeyValue          = Namespace + "DHKeyValue"
	maximumDHNonceBytes = 1024
)

// DHOptions selects finite-field agreement with an application-supplied recipient.
// DH does not authenticate the originator or establish its identity.
type DHOptions struct {
	// Data selects the data cipher and plaintext budget.
	Data CipherOptions
	// KeyAlgorithm selects an AES key-wrap method. An empty value selects AES256KeyWrap.
	// Direct requires this field to be empty.
	KeyAlgorithm string
	// Direct derives the AES-GCM data key directly, without an EncryptedKey.
	Direct bool
	// KDF supplies the exact ConcatKDF parameters for DHES. When neither KDF is
	// supplied, SHA-256 binds the selected cipher URI and recipient public key.
	KDF *ConcatKDFParameters
	// PBKDF2 supplies an exact DHES PBKDF2 method and is exclusive with the other KDFs.
	PBKDF2 *PBKDF2Parameters
	// LegacyKDF explicitly selects DHLegacy and is mutually exclusive with KDF.
	LegacyKDF *DHLegacyKDFParameters
	// RecipientKeyName is an exact optional untrusted XML hint, limited to 1024 bytes.
	RecipientKeyName string
}

// DHLegacyKDFParameters controls the XML Encryption 1.1 section 5.6.2.2 KDF.
type DHLegacyKDFParameters struct {
	// Hash selects SHA-1, SHA-224, SHA-256 (default), SHA-384 or SHA-512.
	Hash crypto.Hash
	// Nonce is the expected KA-Nonce value, limited to 1024 bytes.
	Nonce []byte
	// AllowSHA1 enables the legacy SHA-1 digest for compatibility.
	AllowSHA1 bool
}

// EncryptBytesWithDH uses an explicit static DH recipient and the caller-selected key derivation.
func EncryptBytesWithDH(ctx context.Context, plaintext []byte, recipient *DHPublicKey, options DHOptions) (*document.Document, error) {
	p, err := dhEncryptProfile(ctx, recipient, options)
	if err != nil {
		return nil, err
	}

	return encrypt(ctx, plaintext, p)
}

// DecryptBytesWithDH uses an explicit static DH recipient and the caller-selected key derivation.
func DecryptBytesWithDH(ctx context.Context, doc *document.Document, recipient DHRecipient, options DHOptions, decryption DecryptOptions) ([]byte, error) {
	p, err := dhDecryptProfile(ctx, recipient, options, decryption)
	if err != nil {
		return nil, err
	}

	return decrypt(ctx, doc, p, "")
}

// EncryptDocumentWithDH has the root-element, NFC and snapshot contracts of EncryptDocument.
func EncryptDocumentWithDH(ctx context.Context, doc *document.Document, recipient *DHPublicKey, options DHOptions) (*document.Document, error) {
	p, err := dhEncryptProfile(ctx, recipient, options)
	if err != nil {
		return nil, err
	}

	return encryptDocument(ctx, doc, p)
}

// DecryptDocumentWithDH has the root-element, NFC and snapshot contracts of DecryptDocument.
func DecryptDocumentWithDH(ctx context.Context, doc *document.Document, recipient DHRecipient, options DHOptions, decryption DecryptOptions) (*document.Document, error) {
	p, err := dhDecryptProfile(ctx, recipient, options, decryption)
	if err != nil {
		return nil, err
	}

	return decryptDocument(ctx, doc, p)
}

// EncryptElementWithDH has the selected-node, namespace and budget contracts of EncryptElement.
func EncryptElementWithDH(ctx context.Context, doc *document.Document, selected document.Element, recipient *DHPublicKey, options DHOptions) (*document.Document, document.Element, error) {
	node, err := selectedNode(doc, selected)
	if err != nil {
		return nil, document.Element{}, err
	}

	p, err := dhEncryptProfile(ctx, recipient, options)
	if err != nil {
		return nil, document.Element{}, err
	}

	return encryptSelected(ctx, doc, node, p)
}

// DecryptElementWithDH has the selected-node, namespace and budget contracts of DecryptElement.
func DecryptElementWithDH(ctx context.Context, doc *document.Document, selected document.Element, recipient DHRecipient, options DHOptions, decryption DecryptOptions) (*document.Document, document.Element, error) {
	node, err := selectedNode(doc, selected)
	if err != nil {
		return nil, document.Element{}, err
	}

	p, err := dhDecryptProfile(ctx, recipient, options, decryption)
	if err != nil {
		return nil, document.Element{}, err
	}

	return decryptSelected(ctx, doc, node, p)
}

// EncryptContentWithDH has the selected-node, namespace and budget contracts of EncryptContent.
func EncryptContentWithDH(ctx context.Context, doc *document.Document, selected document.Element, recipient *DHPublicKey, options DHOptions) (*document.Document, document.Element, error) {
	node, err := contentParent(doc, selected)
	if err != nil {
		return nil, document.Element{}, err
	}

	p, err := dhEncryptProfile(ctx, recipient, options)
	if err != nil {
		return nil, document.Element{}, err
	}

	return encryptContent(ctx, doc, node, p)
}

// DecryptContentWithDH has the selected-node, namespace and budget contracts of DecryptContent.
func DecryptContentWithDH(ctx context.Context, doc *document.Document, selected document.Element, recipient DHRecipient, options DHOptions, decryption DecryptOptions) (*document.Document, document.Element, error) {
	node, err := selectedContent(doc, selected)
	if err != nil {
		return nil, document.Element{}, err
	}

	p, err := dhDecryptProfile(ctx, recipient, options, decryption)
	if err != nil {
		return nil, document.Element{}, err
	}

	return decryptContent(ctx, doc, node, p)
}

type dhAgreementParameters struct {
	algorithm string
	keyURI    string
	keyBytes  int
	keyName   string
	kdf       ConcatKDFParameters
	legacy    DHLegacyKDFParameters
	pbkdf2    *PBKDF2Parameters
	work      int
}

func prepareDH(ctx context.Context, p profile, public *DHPublicKey, options DHOptions) (dhAgreementParameters, error) {
	if fips140.Enabled() || public == nil || public.group.parameters() == nil || len(public.value) == 0 || !agreementKeyName(options.RecipientKeyName) {
		return dhAgreementParameters{}, ErrPolicy
	}

	parameters := dhAgreementParameters{algorithm: DHES, keyName: options.RecipientKeyName}
	if options.Direct {
		if options.KeyAlgorithm != "" || p.data.blockBytes != 0 {
			return parameters, ErrPolicy
		}

		parameters.keyURI, parameters.keyBytes = p.options.DataAlgorithm, p.keyBytes
	} else {
		parameters.keyURI = options.KeyAlgorithm
		if parameters.keyURI == "" {
			parameters.keyURI = AES256KeyWrap
		}

		parameters.keyBytes = graphWrappingKeyBytes(parameters.keyURI)
		if parameters.keyBytes == 0 || parameters.keyURI == TripleDESKeyWrap {
			return parameters, ErrPolicy
		}
	}

	if options.LegacyKDF != nil {
		if options.KDF != nil || options.PBKDF2 != nil {
			return parameters, ErrPolicy
		}

		return parameters.withLegacyKDF(ctx, *options.LegacyKDF)
	}

	if options.PBKDF2 != nil {
		if options.KDF != nil || options.PBKDF2.KeyBytes != parameters.keyBytes {
			return parameters, ErrPolicy
		}

		_, work, err := options.PBKDF2.validate()
		if err != nil {
			return parameters, err
		}

		pbkdf2 := *options.PBKDF2
		pbkdf2.Salt = bytes.Clone(pbkdf2.Salt)
		parameters.pbkdf2, parameters.work = &pbkdf2, work

		return parameters, ctx.Err()
	}

	if options.KDF == nil {
		digest := sha256.Sum256(public.value)
		parameters.kdf = ConcatKDFParameters{
			Hash: crypto.SHA256, AlgorithmID: append([]byte{0}, parameters.keyURI...),
			PartyUInfo: []byte{0}, PartyVInfo: append([]byte{0}, digest[:]...),
		}
	} else {
		for _, field := range concatKDFFields(*options.KDF) {
			if _, valid := concatFieldBits(field.value); !valid {
				return parameters, ErrPolicy
			}
		}

		parameters.kdf = cloneGraphKDF(*options.KDF)
	}

	probe, err := parameters.derive(ctx, []byte{1})
	clear(probe)

	return parameters, err
}

func (p dhAgreementParameters) withLegacyKDF(ctx context.Context, legacy DHLegacyKDFParameters) (dhAgreementParameters, error) {
	if legacy.Hash == 0 {
		legacy.Hash = crypto.SHA256
	}

	hash := legacy.Hash
	if !oaepHash(hash) || !hash.Available() || hash == crypto.SHA1 && !legacy.AllowSHA1 || len(legacy.Nonce) > maximumDHNonceBytes {
		return p, ErrPolicy
	}

	legacy.Nonce = bytes.Clone(legacy.Nonce)
	p.algorithm, p.legacy = DHLegacy, legacy

	return p, ctx.Err()
}

func (p dhAgreementParameters) derive(ctx context.Context, secret []byte) ([]byte, error) {
	if p.pbkdf2 != nil {
		return DerivePBKDF2Key(ctx, secret, *p.pbkdf2)
	}

	if p.algorithm == DHES {
		return DeriveConcatKey(ctx, secret, p.keyBytes*keyOctetBits, p.kdf)
	}

	return deriveDHLegacyKey(ctx, secret, p.keyURI, p.keyBytes, p.legacy)
}

func deriveDHLegacyKey(ctx context.Context, secret []byte, algorithm string, size int, p DHLegacyKDFParameters) ([]byte, error) {
	const (
		digits       = "0123456789ABCDEF"
		hexMask      = 0x0F
		hexDigitBits = 4
	)

	keySize := strconv.Itoa(size * keyOctetBits)
	result := make([]byte, size)
	digest := p.Hash.New()

	scratch := make([]byte, 0, digest.Size())
	defer func() { clear(scratch) }()

	for count, offset := byte(1), 0; offset < size; count++ {
		if err := ctx.Err(); err != nil {
			clear(result)

			return nil, err
		}

		counter := [2]byte{digits[count>>hexDigitBits], digits[count&hexMask]}

		digest.Reset()
		_, _ = digest.Write(secret)
		_, _ = digest.Write(counter[:])
		_, _ = digest.Write([]byte(algorithm))
		_, _ = digest.Write(p.Nonce)
		_, _ = digest.Write([]byte(keySize))
		scratch = digest.Sum(scratch[:0])
		offset += copy(result[offset:], scratch)
	}

	if err := ctx.Err(); err != nil {
		clear(result)

		return nil, err
	}

	return result, nil
}

func dhEncryptProfile(ctx context.Context, public *DHPublicKey, options DHOptions) (profile, error) {
	p, err := normalize(ctx, options.Data)
	if err != nil {
		return profile{}, err
	}

	parameters, err := prepareDH(ctx, p, public, options)
	if err != nil {
		return profile{}, err
	}

	ephemeral, err := GenerateDHKey(ctx, public.group)
	if err != nil {
		return profile{}, err
	}
	defer clear(ephemeral.exponent)

	secret, err := ephemeral.DH(ctx, public)
	if err != nil {
		return profile{}, err
	}
	defer clear(secret)

	key, err := parameters.derive(ctx, secret)
	if err != nil {
		return profile{}, err
	}
	defer clear(key)

	if options.Direct {
		p, err = bindSymmetricKey(p, key, "")
		p.transport.directAgreement = true
	} else {
		p, err = bindKeyWrap(p, key, parameters.keyURI)
	}

	if err != nil {
		return profile{}, err
	}

	p.transport.keyInfo, err = encodeDHAgreement(ctx, ephemeral.public, public, parameters)

	return p, err
}

func dhDecryptProfile(ctx context.Context, recipient DHRecipient, options DHOptions, decryption DecryptOptions) (profile, error) {
	p, err := normalizeDecryption(ctx, options.Data, decryption)
	if err != nil {
		return profile{}, err
	}

	p.transport, err = dhDecryptTransport(ctx, p, recipient, options, p.keyBytes)

	return p, err
}

func dhDecryptTransport(ctx context.Context, p profile, recipient DHRecipient, options DHOptions, keyBytes int) (keyTransport, error) {
	if nilcheck.IsNil(recipient) || fips140.Enabled() || !sessionKeySize(keyBytes) {
		return keyTransport{}, ErrPolicy
	}

	public := recipient.PublicKey()

	parameters, err := prepareDH(ctx, p, public, options)
	if err != nil {
		return keyTransport{}, err
	}

	var originator *DHPublicKey

	t := keyTransport{
		algorithm: parameters.keyURI, keyBits: parameters.keyBytes * keyOctetBits,
		wrappedBytes: keyBytes + keyWrapBlockBytes, directAgreement: options.Direct, pbkdf2Work: parameters.work,
		checkKeyInfo: func(ctx context.Context, info document.Element) error {
			var err error

			originator, err = decodeDHAgreement(ctx, info, public, parameters)

			return err
		},
		unwrap: func(ctx context.Context, wrapped []byte) ([]byte, error) {
			if originator == nil {
				return nil, ErrDecrypt
			}

			secret, err := recipient.DH(ctx, originator)
			defer clear(secret)

			if err != nil {
				return nil, err
			}

			if err := ctx.Err(); err != nil {
				return nil, err
			}

			if !public.group.parameters().validSecret(secret) {
				return nil, ErrDecrypt
			}

			key, err := parameters.derive(ctx, secret)
			if err != nil || options.Direct {
				return key, err
			}
			defer clear(key)

			block, err := aes.NewCipher(key)
			if err != nil {
				return nil, ErrDecrypt
			}

			return unwrapKey(block, wrapped, keyBytes)
		},
	}
	if options.Direct {
		t.wrappedBytes = 0
	}

	return t, nil
}
