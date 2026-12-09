package cms

import (
	"context"
	"crypto/rand"
	"encoding/asn1"

	"github.com/skarm/xmlsec/internal/der"
)

const (
	envelopedDataFixedFields = 3
	envelopedDataMaxFields   = 5
	envelopedDataVersionZero = 0
	envelopedDataVersionTwo  = 2
	envelopedOriginatorTag   = 0
)

// EnvelopedData is an immutable parsed CMS enveloped-data value. Its AES-CBC
// ciphertext has no authentication. The RSA-OAEP recipient set transports the
// content-encryption key to callers with a matching private key.
type EnvelopedData struct {
	data       parsedCMSCiphertext
	recipients keyTransportRecipients
}

// Envelop returns DER CMS EnvelopedData using AES-256-CBC with a random key and
// IV. Each trusted recipient receives the same content key using RSA-OAEP
// with SHA-256, MGF1-SHA256 and the empty label. The caller independently
// authenticates DER and any detached ciphertext. Inputs are borrowed until
// the call returns. Errors produce no partial output.
func Envelop(ctx context.Context, content []byte, recipients []KeyTransportRecipient, options EncryptionOptions) (EncryptionOutput, error) {
	l, contentType, err := checkEncryptionInput(ctx, content, options)
	if err != nil {
		return EncryptionOutput{}, err
	}

	key := make([]byte, cmsAES256KeyBytes)
	if _, err := rand.Read(key); err != nil {
		return EncryptionOutput{}, err
	}
	defer clear(key)

	infos, versionZero, err := marshalKeyTransportRecipients(ctx, recipients, key, l)
	if err != nil {
		return EncryptionOutput{}, err
	}

	version := envelopedDataVersionTwo
	if versionZero {
		version = envelopedDataVersionZero
	}

	encoded, detached, err := encryptContent(ctx, content, key, contentType, options.Detached, l)
	if err != nil {
		return EncryptionOutput{}, err
	}

	body := der.Seq(der.Int(version), infos, encoded)

	out, err := marshalContentInfo(oidEnvelopedData(), body, l)
	if err != nil {
		return EncryptionOutput{}, err
	}

	if err := ctx.Err(); err != nil {
		return EncryptionOutput{}, err
	}

	return EncryptionOutput{DER: out, DetachedCiphertext: detached}, nil
}

// ParseEnvelopedData copies and validates a bounded DER CMS EnvelopedData
// container. AES-CBC and RSA-OAEP recipient infos with issuer and serial or
// subject key identifiers are supported. Other recipient choices, originator
// info, and unprotected attributes are unsupported.
func ParseEnvelopedData(ctx context.Context, input []byte, limits Limits) (*EnvelopedData, error) {
	return parseEnvelopedData(ctx, input, limits, false)
}

// ParseEnvelopedDataBER also accepts supported BER wrappers and constructed
// encrypted octets. DER reports the normalized definite encoding.
func ParseEnvelopedDataBER(ctx context.Context, input []byte, limits Limits) (*EnvelopedData, error) {
	return parseEnvelopedData(ctx, input, limits, true)
}

func parseEnvelopedData(ctx context.Context, input []byte, limits Limits, ber bool) (*EnvelopedData, error) {
	l, err := checkCMSInput(ctx, limits)
	if err != nil {
		return nil, err
	}

	body, err := encryptedContentBody(ctx, input, oidEnvelopedData(), l, ber)
	if err != nil {
		return nil, err
	}

	fields, err := der.Sequence(body, envelopedDataFixedFields, envelopedDataMaxFields)
	if err != nil {
		return nil, ErrSyntax
	}

	if der.Is(fields[1], asn1.ClassContextSpecific, envelopedOriginatorTag, true) ||
		len(fields) > envelopedDataFixedFields && der.Is(fields[len(fields)-1], asn1.ClassContextSpecific, encryptedContentUnprotectedTag, true) {
		return nil, ErrUnsupported
	}

	if len(fields) != envelopedDataFixedFields {
		return nil, ErrSyntax
	}

	var version int
	if err := der.Decode(fields[0], &version); err != nil {
		return nil, ErrSyntax
	}

	recipients, err := parseKeyTransportRecipients(fields[1], l)
	if err != nil {
		return nil, err
	}

	requiredVersion := envelopedDataVersionTwo
	if recipients.allVersionZero() {
		requiredVersion = envelopedDataVersionZero
	}

	if version != requiredVersion {
		return nil, ErrSyntax
	}

	content, err := parseEncryptedContentInfo(fields[2], l)
	if err != nil {
		return nil, err
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	return &EnvelopedData{data: parsedCMSCiphertext{content: content, raw: body.FullBytes, limits: l}, recipients: recipients}, nil
}

// DER returns an owned copy of the definite ContentInfo encoding.
func (d *EnvelopedData) DER() []byte {
	if d == nil || d.data.raw == nil {
		return nil
	}

	raw, _ := marshalContentInfo(oidEnvelopedData(), d.data.raw, d.data.limits)

	return raw
}

// ContentType returns an owned copy of the unauthenticated content type.
func (d *EnvelopedData) ContentType() asn1.ObjectIdentifier {
	if d == nil {
		return nil
	}

	return append(asn1.ObjectIdentifier(nil), d.data.content.contentType...)
}

// Detached reports whether the parsed container omits the ciphertext.
func (d *EnvelopedData) Detached() bool {
	return d != nil && d.data.raw != nil && d.data.content.ciphertext == nil
}

// DecryptUnauthenticated uses key to recover the AES content key and decrypts
// the ciphertext. For detached CMS, supply the ciphertext octets explicitly.
// For attached CMS, pass nil. Authenticate the entire CMS object and any
// detached ciphertext independently before decrypting data from other parties,
// and keep decryption results private. An unsuccessful operation returns no
// plaintext.
func (d *EnvelopedData) DecryptUnauthenticated(ctx context.Context, key KeyTransportKey, detachedCiphertext []byte) ([]byte, error) {
	if d == nil {
		return nil, ErrPolicy
	}

	ciphertext, err := d.data.ciphertextForDecryption(ctx, detachedCiphertext)
	if err != nil {
		return nil, err
	}

	secret, err := d.recipients.unwrap(ctx, key, d.data.content.keySize)
	if err != nil {
		return nil, err
	}
	defer clear(secret)

	return decryptContent(ctx, d.data, secret, ciphertext)
}
