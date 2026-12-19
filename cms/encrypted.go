package cms

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/subtle"
	"encoding/asn1"

	"github.com/skarm/xmlsec/internal/der"
	"github.com/skarm/xmlsec/internal/signature"
)

const (
	encryptedDataFixedFields         = 2
	encryptedDataMaxFields           = 3
	encryptedDataVersion             = 0
	encryptedContentInfoMinFields    = 2
	encryptedContentInfoMaxFields    = 3
	encryptedContentTag              = 0
	encryptedContentUnprotectedTag   = 1
	encryptedContentCipherChunkBytes = 32 << 10

	cmsAES128KeyBytes = 16
	cmsAES192KeyBytes = 24
	cmsAES256KeyBytes = 32
)

// EncryptionOptions configures the CMS AES-CBC confidentiality profile.
// Applications that require integrity must authenticate the complete container
// and any detached ciphertext independently before decryption.
type EncryptionOptions struct {
	// UnprotectedAttributes are outside confidentiality and authentication.
	UnprotectedAttributes []Attribute
	// OriginatorInfoDER is the complete IMPLICIT [0] value for Envelop only.
	OriginatorInfoDER []byte
	// ContentType defaults to id-data.
	ContentType asn1.ObjectIdentifier
	// Detached stores the ciphertext outside the CMS container.
	Detached bool
	// Limits bounds the content and the container. Limits.MaxCertificates also
	// bounds the recipient set of EnvelopedData.
	Limits Limits
}

// EncryptionOutput contains the generated CMS ContentInfo and, in detached mode,
// the AES ciphertext stored outside the container. The detached ciphertext
// consists of the encrypted content octets without ASN.1 wrapping or an IV.
type EncryptionOutput struct {
	DER                []byte
	DetachedCiphertext []byte
}

type encryptedContentInfo struct {
	contentType asn1.ObjectIdentifier
	iv          []byte
	ciphertext  []byte
	keySize     int
}

type parsedCMSCiphertext struct {
	unprotected []Attribute
	content     encryptedContentInfo
	raw         []byte
	limits      Limits
}

// EncryptedData is an immutable parsed CMS encrypted-data value. Its AES-CBC
// ciphertext has no authentication. Keys are managed by the caller.
type EncryptedData struct {
	data parsedCMSCiphertext
}

// Encrypt returns DER CMS EncryptedData using an external AES key of 16, 24 or
// 32 bytes and a random IV. The caller manages the key and independently
// authenticates DER and any detached ciphertext. Inputs are borrowed until the
// call returns. Errors produce no partial output.
func Encrypt(ctx context.Context, content, key []byte, options EncryptionOptions) (EncryptionOutput, error) {
	l, contentType, err := checkEncryptionInput(ctx, content, options)
	if err != nil {
		return EncryptionOutput{}, err
	}

	encoded, detached, err := encryptContent(ctx, content, key, contentType, options.Detached, l)
	if err != nil {
		return EncryptionOutput{}, err
	}

	if len(options.OriginatorInfoDER) > 0 {
		return EncryptionOutput{}, ErrPolicy
	}

	attrs, err := unprotectedDER(options.UnprotectedAttributes, l)
	if err != nil {
		return EncryptionOutput{}, err
	}

	version := encryptedDataVersion
	if len(attrs) > 0 {
		version = 2
	}

	body := der.Seq(der.Int(version), encoded, attrs)

	out, err := marshalContentInfo(oidEncryptedData(), body, l)
	if err != nil {
		return EncryptionOutput{}, err
	}

	if err := ctx.Err(); err != nil {
		return EncryptionOutput{}, err
	}

	return EncryptionOutput{DER: out, DetachedCiphertext: detached}, nil
}

// ParseEncryptedData copies and validates a bounded DER CMS EncryptedData
// container. Its profile includes AES-CBC with caller-managed keys and optional
// detached encrypted content. Unprotected attributes are untrusted metadata.
func ParseEncryptedData(ctx context.Context, input []byte, limits Limits) (*EncryptedData, error) {
	return parseEncryptedData(ctx, input, limits, false)
}

// ParseEncryptedDataBER also accepts supported BER wrappers and constructed
// encrypted octets. DER reports the normalized definite encoding.
func ParseEncryptedDataBER(ctx context.Context, input []byte, limits Limits) (*EncryptedData, error) {
	return parseEncryptedData(ctx, input, limits, true)
}

func parseEncryptedData(ctx context.Context, input []byte, limits Limits, ber bool) (*EncryptedData, error) {
	l, err := checkCMSInput(ctx, limits)
	if err != nil {
		return nil, err
	}

	body, err := encryptedContentBody(ctx, input, oidEncryptedData(), l, ber)
	if err != nil {
		return nil, err
	}

	fields, err := der.Sequence(body, encryptedDataFixedFields, encryptedDataMaxFields)
	if err != nil {
		return nil, ErrSyntax
	}

	var attrs []Attribute

	required := encryptedDataVersion

	if len(fields) == encryptedDataMaxFields {
		attrs, err = parseUnprotected(fields[2], l)
		if err != nil {
			return nil, err
		}

		required = 2
	}

	var version int
	if err := der.Decode(fields[0], &version); err != nil || version != required {
		return nil, ErrSyntax
	}

	content, err := parseEncryptedContentInfo(fields[1], l)
	if err != nil {
		return nil, err
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	return &EncryptedData{data: parsedCMSCiphertext{unprotected: attrs, content: content, raw: body.FullBytes, limits: l}}, nil
}

// DER returns an owned copy of the definite ContentInfo encoding.
func (d *EncryptedData) DER() []byte {
	if d == nil || d.data.raw == nil {
		return nil
	}

	raw, _ := marshalContentInfo(oidEncryptedData(), d.data.raw, d.data.limits)

	return raw
}

// ContentType returns an owned copy of the unauthenticated content type.
func (d *EncryptedData) ContentType() asn1.ObjectIdentifier {
	if d == nil {
		return nil
	}

	return append(asn1.ObjectIdentifier(nil), d.data.content.contentType...)
}

// Detached reports whether the parsed container omits the ciphertext.
func (d *EncryptedData) Detached() bool {
	return d != nil && d.data.raw != nil && d.data.content.ciphertext == nil
}

// DecryptUnauthenticated decrypts with a caller-provided AES key. For detached
// CMS, supply the ciphertext octets explicitly. For attached CMS, pass nil.
// Authenticate the entire CMS object and any detached ciphertext independently
// before decrypting data from other parties, and keep decryption results
// private. An unsuccessful operation returns no plaintext.
func (d *EncryptedData) DecryptUnauthenticated(ctx context.Context, key, detachedCiphertext []byte) ([]byte, error) {
	if d == nil {
		return nil, ErrPolicy
	}

	ciphertext, err := d.data.ciphertextForDecryption(ctx, detachedCiphertext)
	if err != nil {
		return nil, err
	}

	return decryptContent(ctx, d.data, key, ciphertext)
}

func encryptedContentBody(ctx context.Context, input []byte, oid asn1.ObjectIdentifier, l Limits, ber bool) (asn1.RawValue, error) {
	if ber {
		return parseContentBER(ctx, input, oid, l)
	}

	return parseContentInfo(input, oid, l)
}

func checkEncryptionInput(ctx context.Context, content []byte, options EncryptionOptions) (Limits, []byte, error) {
	l, err := checkCMSInput(ctx, options.Limits)
	if err != nil {
		return l, nil, err
	}

	if len(content) > l.MaxContentBytes || len(content) > l.MaxBytes-cmsCBCPadding(len(content)) {
		return l, nil, ErrPolicy
	}

	encoded := der.OID(contentTypeOrData(options.ContentType))
	if encoded == nil {
		return l, nil, ErrPolicy
	}

	return l, encoded, nil
}

func encryptContent(ctx context.Context, content, key, contentType []byte, detached bool, l Limits) (encoded, detachedCiphertext []byte, err error) {
	oid := cmsAESCBCCipherOID(len(key))
	if oid == nil {
		return nil, nil, ErrPolicy
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, ErrPolicy
	}

	iv := make([]byte, aes.BlockSize)
	if _, err := rand.Read(iv); err != nil {
		return nil, nil, err
	}

	padding := cmsCBCPadding(len(content))
	ciphertext := make([]byte, len(content)+padding)
	copy(ciphertext, content)

	paddingOctet := byte(padding) // #nosec G115 -- PKCS#7 padding is in [1, aes.BlockSize].
	for i := len(content); i < len(ciphertext); i++ {
		ciphertext[i] = paddingOctet
	}

	if err := cryptCMSContent(ctx, cipher.NewCBCEncrypter(block, iv), ciphertext, ciphertext); err != nil {
		clear(ciphertext)
		return nil, nil, err
	}

	algorithm := der.Seq(der.OID(oid), der.Octets(iv))
	if detached {
		return der.Seq(contentType, algorithm), ciphertext, nil
	}

	if len(ciphertext) >= l.MaxBytes {
		return nil, nil, ErrPolicy
	}

	return der.Seq(contentType, algorithm, der.Wrap(asn1.ClassContextSpecific, encryptedContentTag, false, ciphertext)), nil, nil
}

func parseEncryptedContentInfo(value asn1.RawValue, l Limits) (encryptedContentInfo, error) {
	var content encryptedContentInfo

	fields, err := der.Sequence(value, encryptedContentInfoMinFields, encryptedContentInfoMaxFields)
	if err != nil || der.Decode(fields[0], &content.contentType) != nil {
		return content, ErrSyntax
	}

	algorithm, err := signature.Algorithm(fields[1])
	if err != nil {
		return content, ErrSyntax
	}

	content.keySize = cmsAESCBCKeyBytes(algorithm.Algorithm)
	if content.keySize == 0 {
		return content, ErrUnsupported
	}

	if !der.Is(algorithm.Parameters, asn1.ClassUniversal, asn1.TagOctetString, false) || len(algorithm.Parameters.Bytes) != aes.BlockSize {
		return content, ErrSyntax
	}

	content.iv = algorithm.Parameters.Bytes

	if len(fields) == encryptedContentInfoMaxFields {
		ciphertext := fields[2]
		if !der.Is(ciphertext, asn1.ClassContextSpecific, encryptedContentTag, false) || !validCMSCiphertextSize(len(ciphertext.Bytes)) {
			return content, ErrSyntax
		}

		if cmsCiphertextOverLimit(len(ciphertext.Bytes), l) {
			return content, ErrPolicy
		}

		content.ciphertext = ciphertext.Bytes
	}

	return content, nil
}

func (p parsedCMSCiphertext) ciphertextForDecryption(ctx context.Context, detachedCiphertext []byte) ([]byte, error) {
	if ctx == nil || p.raw == nil {
		return nil, ErrPolicy
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	if p.content.ciphertext != nil {
		if detachedCiphertext != nil {
			return nil, ErrPolicy
		}

		return p.content.ciphertext, nil
	}

	if detachedCiphertext == nil {
		return nil, ErrPolicy
	}

	if cmsCiphertextOverLimit(len(detachedCiphertext), p.limits) {
		return nil, ErrPolicy
	}

	if !validCMSCiphertextSize(len(detachedCiphertext)) {
		return nil, ErrDecryption
	}

	return detachedCiphertext, nil
}

func decryptContent(ctx context.Context, data parsedCMSCiphertext, key, ciphertext []byte) ([]byte, error) {
	if len(key) != data.content.keySize {
		return nil, ErrDecryption
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, ErrDecryption
	}

	plain := make([]byte, len(ciphertext))
	if err := cryptCMSContent(ctx, cipher.NewCBCDecrypter(block, data.content.iv), plain, ciphertext); err != nil {
		clear(plain)
		return nil, err
	}

	length, valid := cmsUnpaddedLength(plain)
	if !valid || length > data.limits.MaxContentBytes {
		clear(plain)
		return nil, ErrDecryption
	}

	return plain[:length:length], nil
}

func cmsCBCPadding(length int) int { return aes.BlockSize - length%aes.BlockSize }

func validCMSCiphertextSize(length int) bool { return length > 0 && length%aes.BlockSize == 0 }

func cmsCiphertextOverLimit(length int, l Limits) bool {
	return length > l.MaxBytes || length-l.MaxContentBytes > aes.BlockSize
}

// cmsUnpaddedLength checks every byte of the final block regardless of padding.
func cmsUnpaddedLength(plain []byte) (int, bool) {
	padding := plain[len(plain)-1]
	paddingLen := int(padding)

	valid := subtle.ConstantTimeLessOrEq(1, paddingLen) & subtle.ConstantTimeLessOrEq(paddingLen, aes.BlockSize)
	for i := range aes.BlockSize {
		inPadding := subtle.ConstantTimeLessOrEq(i+1, paddingLen)
		valid &= 1 - inPadding | subtle.ConstantTimeByteEq(plain[len(plain)-1-i], padding)
	}

	return len(plain) - paddingLen, valid == 1
}

func cryptCMSContent(ctx context.Context, mode cipher.BlockMode, dst, src []byte) error {
	for len(src) > 0 {
		if err := ctx.Err(); err != nil {
			return err
		}

		size := min(len(src), encryptedContentCipherChunkBytes)
		mode.CryptBlocks(dst[:size], src[:size])
		dst, src = dst[size:], src[size:]
	}

	return ctx.Err()
}

func cmsAESCBCCipherOID(keyBytes int) asn1.ObjectIdentifier {
	var cipherArc int

	switch keyBytes {
	case cmsAES128KeyBytes:
		cipherArc = 2
	case cmsAES192KeyBytes:
		cipherArc = 22
	case cmsAES256KeyBytes:
		cipherArc = 42
	default:
		return nil
	}

	return asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, cipherArc}
}

func cmsAESCBCKeyBytes(oid asn1.ObjectIdentifier) int {
	for _, size := range []int{cmsAES128KeyBytes, cmsAES192KeyBytes, cmsAES256KeyBytes} {
		if oid.Equal(cmsAESCBCCipherOID(size)) {
			return size
		}
	}

	return 0
}
