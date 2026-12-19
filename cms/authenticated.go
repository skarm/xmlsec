package cms

import (
	"bytes"
	"context"
	"crypto"
	"crypto/hmac"
	"crypto/rand"
	"crypto/x509/pkix"
	"encoding/asn1"

	"github.com/skarm/xmlsec/internal/der"
	"github.com/skarm/xmlsec/internal/signature"
)

const (
	authenticatedDataMinimumFields = 5
	authenticatedDataMaximumFields = 9
	authDigestAlgorithmTag         = 1
	authAttributesTag              = 2
	unauthAttributesTag            = 3
	maximumMACKeyBytes             = 128
)

// AuthenticateOptions selects content placement, HMAC, and authenticated
// attributes. Recipients use RSA-OAEP, ECDH or a pre-shared KEK.
type AuthenticateOptions struct {
	// OriginatorInfoDER is optional unauthenticated IMPLICIT [0] metadata.
	OriginatorInfoDER []byte
	// ContentType defaults to id-data.
	ContentType asn1.ObjectIdentifier
	// Hash selects HMAC-SHA-256 (default), HMAC-SHA-384 or HMAC-SHA-512.
	// When attributes are present, this hash also digests the content.
	Hash crypto.Hash
	// Limits bounds parsing and generation. Zero fields select defaults.
	Limits Limits
	// Detached omits the content octets.
	Detached bool
	// OmitAttributes permits direct HMAC over id-data content. Otherwise,
	// content type, content digest and RFC 6211 algorithm protection are
	// bound into the MAC.
	OmitAttributes bool
}

// AuthenticatedVerifyOptions selects the content and the expected MAC mode.
type AuthenticatedVerifyOptions struct {
	// DetachedContent supplies an external message. Use nil for embedded
	// messages and a non-nil slice for detached messages, even when empty.
	DetachedContent []byte
	// ExpectedContentType, when provided, constrains the inner type.
	ExpectedContentType asn1.ObjectIdentifier
	// DirectMAC requires a MAC over raw id-data content. The zero value
	// requires a MAC over authenticated attributes, covering its content digest.
	DirectMAC bool
}

// AuthenticatedData is an immutable RFC 5652 content/MAC container. A valid
// MAC establishes possession of the transported key. Anyone with a recipient's
// public certificate can create such a container. Authenticate sender identity
// separately when an application requires it.
type AuthenticatedData struct {
	originator []byte
	encap      encapsulatedContent
	recipients keyTransportRecipients
	macHash    crypto.Hash
	digestHash crypto.Hash
	attributes []Attribute
	macInput   []byte
	mac        []byte
	body       []byte
	limits     Limits
}

// AuthenticatedContent holds a recipient's verified content and attributes.
// The result carries no sender identity assertion and does not provide secrecy.
type AuthenticatedContent struct {
	content     []byte
	contentType asn1.ObjectIdentifier
	attributes  []Attribute
}

// Content returns the verified content in owned storage.
func (a *AuthenticatedContent) Content() []byte {
	if a == nil {
		return nil
	}

	return bytes.Clone(a.content)
}

// ContentType returns an owned copy of the content's type.
func (a *AuthenticatedContent) ContentType() asn1.ObjectIdentifier {
	if a == nil {
		return nil
	}

	return append(asn1.ObjectIdentifier(nil), a.contentType...)
}

// Attributes returns owned copies of MAC-protected attributes. Applications
// remain responsible for interpreting attribute values.
func (a *AuthenticatedContent) Attributes() []Attribute {
	if a == nil {
		return nil
	}

	return cloneAttributes(a.attributes)
}

// Authenticate creates DER AuthenticatedData with a fresh MAC key transported
// to the selected recipients. Input slices must remain unchanged during the call.
func Authenticate(ctx context.Context, content []byte, recipients []KeyTransportRecipient, options AuthenticateOptions) ([]byte, error) {
	l, err := checkCMSInput(ctx, options.Limits)
	if err != nil {
		return nil, err
	}

	contentType := contentTypeOrData(options.ContentType)
	if len(content) > l.MaxContentBytes || !options.Detached && len(content) > l.MaxBytes ||
		options.OmitAttributes && !contentType.Equal(oidData()) {
		return nil, ErrPolicy
	}

	hash := options.Hash
	if hash == 0 {
		hash = crypto.SHA256
	}

	macOID, err := hmacOID(hash)
	if err != nil {
		return nil, err
	}

	macAlgorithm := pkix.AlgorithmIdentifier{Algorithm: macOID, Parameters: asn1.NullRawValue}

	encap, err := marshalEncapsulatedContent(contentType, content, options.Detached)
	if err != nil {
		return nil, err
	}

	key := make([]byte, hash.Size())
	defer clear(key)

	if _, err := rand.Read(key); err != nil {
		return nil, err
	}

	recipientInfos, _, err := marshalKeyTransportRecipients(ctx, recipients, key, l)
	if err != nil {
		return nil, err
	}

	version, err := originatorVersion(ctx, options.OriginatorInfoDER, l, true)
	if err != nil {
		return nil, err
	}

	fields := [][]byte{der.Int(version), options.OriginatorInfoDER, recipientInfos, signature.EncAlgorithm(macAlgorithm)}
	macInput := content

	if options.OmitAttributes {
		fields = append(fields, encap)
	} else {
		digestField, attrsField, macBytes, err := marshalAuthAttributes(content, contentType, hash, macAlgorithm, l)
		if err != nil {
			return nil, err
		}

		fields = append(fields, digestField, encap, attrsField)
		macInput = macBytes
	}

	mac := contentMAC(hash, key, macInput)

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	return marshalContentInfo(oidAuthenticatedData(), der.Seq(append(fields, der.Octets(mac))...), l)
}

func marshalAuthAttributes(content []byte, contentType asn1.ObjectIdentifier, hash crypto.Hash, macAlgorithm pkix.AlgorithmIdentifier, l Limits) (digestField, attrsField, macBytes []byte, err error) {
	digestAlgorithm, err := signature.DigestAlgorithm(hash)
	if err != nil {
		return nil, nil, nil, ErrUnsupported
	}

	digestWire := signature.EncAlgorithm(digestAlgorithm)

	digest, err := signature.Sum(hash, content)
	if err != nil {
		return nil, nil, nil, ErrPolicy
	}

	macImplicit := append([]byte(nil), signature.EncAlgorithm(macAlgorithm)...)
	macImplicit[0] = encodedContext0Tag + authAttributesTag

	macBytes, err = encodeAttributes([]Attribute{
		{OID: oidContentType(), ValuesDER: [][]byte{der.OID(contentType)}},
		{OID: oidMessageDigest(), ValuesDER: [][]byte{der.Octets(digest)}},
		{OID: oidAlgorithmProtect(), ValuesDER: [][]byte{der.Seq(digestWire, macImplicit)}},
	}, l.MaxAttributes)
	if err != nil {
		return nil, nil, nil, err
	}

	digestWire[0] = encodedContext0Tag + authDigestAlgorithmTag

	attrsField = bytes.Clone(macBytes)
	attrsField[0] = encodedContext0Tag + authAttributesTag

	return digestWire, attrsField, macBytes, nil
}

func hmacOID(hash crypto.Hash) (asn1.ObjectIdentifier, error) {
	var arc int

	switch hash {
	case crypto.SHA256:
		arc = 9
	case crypto.SHA384:
		arc = 10
	case crypto.SHA512:
		arc = 11
	default:
		return nil, ErrUnsupported
	}

	if !hash.Available() {
		return nil, ErrUnsupported
	}

	return asn1.ObjectIdentifier{1, 2, 840, 113549, 2, arc}, nil
}

func parseMACAlgorithm(value asn1.RawValue) (crypto.Hash, error) {
	algorithm, err := signature.Algorithm(value)
	if err != nil {
		return 0, ErrSyntax
	}

	if !signature.NullOrAbsent(algorithm.Parameters) {
		return 0, ErrUnsupported
	}

	for _, hash := range []crypto.Hash{crypto.SHA256, crypto.SHA384, crypto.SHA512} {
		oid, err := hmacOID(hash)
		if err == nil && algorithm.Algorithm.Equal(oid) {
			return hash, nil
		}
	}

	return 0, ErrUnsupported
}

func contentMAC(hash crypto.Hash, key, input []byte) []byte {
	mac := hmac.New(hash.New, key)
	_, _ = mac.Write(input)

	return mac.Sum(nil)
}
