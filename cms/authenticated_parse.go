package cms

import (
	"bytes"
	"context"
	"crypto"
	"crypto/hmac"
	"encoding/asn1"
	"errors"

	"github.com/skarm/xmlsec/internal/der"
	"github.com/skarm/xmlsec/internal/signature"
)

// ParseAuthenticatedData parses bounded DER. Use Verify with a matching
// recipient credential before relying on content or protected attributes.
func ParseAuthenticatedData(ctx context.Context, input []byte, limits Limits) (*AuthenticatedData, error) {
	return parseAuthenticatedData(ctx, input, limits, parseContentInfo)
}

// ParseAuthenticatedDataBER additionally accepts BER wrappers and constructed
// eContent as described by ParseBERReader. The received authenticated attribute
// bytes must be DER even when the surrounding container uses BER.
func ParseAuthenticatedDataBER(ctx context.Context, input []byte, limits Limits) (*AuthenticatedData, error) {
	return parseAuthenticatedData(ctx, input, limits, func(input []byte, oid asn1.ObjectIdentifier, l Limits) (asn1.RawValue, error) {
		return parseContentBER(ctx, input, oid, l)
	})
}

func parseAuthenticatedData(ctx context.Context, input []byte, limits Limits, read func([]byte, asn1.ObjectIdentifier, Limits) (asn1.RawValue, error)) (*AuthenticatedData, error) {
	l, err := checkCMSInput(ctx, limits)
	if err != nil {
		return nil, err
	}

	body, err := read(input, oidAuthenticatedData(), l)
	if err != nil {
		return nil, err
	}

	fields, err := der.Sequence(body, authenticatedDataMinimumFields, authenticatedDataMaximumFields)
	if err != nil {
		return nil, ErrSyntax
	}

	a := &AuthenticatedData{body: body.FullBytes, limits: l}

	var version int
	if der.Decode(fields[0], &version) != nil {
		return nil, ErrSyntax
	}

	if der.Is(fields[1], asn1.ClassContextSpecific, 0, true) {
		a.originator = fields[1].FullBytes
		fields = fields[1:]
	}

	required, err := originatorVersion(ctx, a.originator, l, true)
	if err != nil {
		return nil, err
	}

	if version != required || len(fields) < authenticatedDataMinimumFields {
		return nil, ErrSyntax
	}

	a.recipients, err = parseKeyTransportRecipients(fields[1], l)
	if err != nil {
		return nil, err
	}

	a.macHash, err = parseMACAlgorithm(fields[2])
	if err != nil {
		return nil, err
	}

	if err := a.parseProtectedFields(fields[3:]); err != nil {
		return nil, err
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	return a, nil
}

func (a *AuthenticatedData) parseProtectedFields(fields []asn1.RawValue) error {
	index := 0

	if der.Is(fields[index], asn1.ClassContextSpecific, authDigestAlgorithmTag, true) {
		hash, err := parseAuthDigest(fields[index])
		if err != nil {
			return err
		}

		a.digestHash = hash
		index++
	}

	var err error

	a.encap, err = parseEncapsulatedContent(fields[index], a.limits)
	if err != nil {
		return err
	}

	index++

	if index < len(fields) && der.Is(fields[index], asn1.ClassContextSpecific, authAttributesTag, true) {
		if err := a.parseAuthAttributes(fields[index]); err != nil {
			return err
		}

		index++
	} else if a.digestHash != 0 || !a.encap.contentType.Equal(oidData()) {
		return ErrSyntax
	}

	if index >= len(fields) || !der.Is(fields[index], asn1.ClassUniversal, asn1.TagOctetString, false) ||
		len(fields[index].Bytes) != a.macHash.Size() {
		return ErrSyntax
	}

	a.mac = fields[index].Bytes
	index++

	if index < len(fields) {
		if err := parseUnauthAttributes(fields[index], a.limits); err != nil {
			return err
		}

		index++
	}

	if index != len(fields) {
		return ErrSyntax
	}

	return nil
}

func parseAuthDigest(value asn1.RawValue) (crypto.Hash, error) {
	value.Class, value.Tag = asn1.ClassUniversal, asn1.TagSequence

	algorithm, err := signature.Algorithm(value)
	if err != nil {
		return 0, ErrSyntax
	}

	hash, err := signature.Hash(algorithm, false)
	if err != nil || !hash.Available() {
		return 0, ErrUnsupported
	}

	return hash, nil
}

func (a *AuthenticatedData) parseAuthAttributes(value asn1.RawValue) error {
	if a.digestHash == 0 {
		return ErrSyntax
	}

	if len(value.FullBytes) > maximumAttributeBytes {
		return ErrPolicy
	}

	// Authenticate the original attribute ordering and length octets. The
	// universal DER SET tag replaces the one-byte IMPLICIT tag (RFC 5652 §9.2).
	a.macInput = bytes.Clone(value.FullBytes)
	a.macInput[0] = encodedSetTag

	// Both attribute sets share the same DER and cardinality rules. Reject
	// signer-certificate bindings, which only have meaning in SignerInfo.
	value.Tag = signedAttributesTag

	attrs, err := parseAttributes(value, signedAttributesTag, a.limits.MaxAttributes)
	if err != nil {
		return err
	}

	for _, attr := range attrs {
		if attr.OID.Equal(oidSigningCertificate()) || attr.OID.Equal(oidSigningCertificateV2()) {
			return ErrSyntax
		}
	}

	a.attributes = attrs

	return nil
}

func parseUnauthAttributes(value asn1.RawValue, l Limits) error {
	if !der.Is(value, asn1.ClassContextSpecific, unauthAttributesTag, true) {
		return ErrSyntax
	}

	if len(value.FullBytes) > maximumAttributeBytes {
		return ErrPolicy
	}

	value.Tag = unsignedAttributesTag

	attrs, err := parseAttributes(value, unsignedAttributesTag, l.MaxAttributes)
	if err != nil {
		return err
	}

	for _, attr := range attrs {
		if attr.OID.Equal(oidCountersignature()) {
			return ErrSyntax
		}
	}

	return nil
}

func verifyAuthAlgorithmProtection(attributes []Attribute, digestHash, macHash crypto.Hash) error {
	const algorithmProtectionFields = 2

	raw, found, err := attributeValue(attributes, oidAlgorithmProtect())
	if err != nil || !found {
		return err
	}

	value, err := der.Read(raw, maximumAlgorithmIdentifierBytes)
	if err != nil {
		return ErrSyntax
	}

	fields, err := der.Sequence(value, algorithmProtectionFields, algorithmProtectionFields)
	if err != nil || !der.Is(fields[1], asn1.ClassContextSpecific, authAttributesTag, true) {
		return ErrSyntax
	}

	if !der.Is(fields[0], asn1.ClassUniversal, asn1.TagSequence, true) {
		return ErrSyntax
	}

	digest, err := parseAuthDigest(fields[0])
	if err != nil {
		return err
	}

	fields[1].Class, fields[1].Tag = asn1.ClassUniversal, asn1.TagSequence

	mac, err := parseMACAlgorithm(fields[1])
	if err != nil {
		return err
	}

	if digest != digestHash || mac != macHash {
		return ErrSignature
	}

	return nil
}

// DER returns the normalized container in owned storage.
func (a *AuthenticatedData) DER() []byte {
	if a == nil || a.body == nil {
		return nil
	}

	value, _ := marshalContentInfo(oidAuthenticatedData(), a.body, a.limits)

	return value
}

// Detached reports whether the container omits the content octets.
func (a *AuthenticatedData) Detached() bool { return a != nil && a.encap.detached }

// RecipientCount returns the number of key-transport entries.
func (a *AuthenticatedData) RecipientCount() int {
	if a == nil {
		return 0
	}

	return len(a.recipients)
}

// Verify unwraps the MAC key for the selected recipient and verifies content
// and attributes in the configured MAC mode. The result establishes no sender
// identity. Treat failures uniformly at network-facing trust boundaries.
func (a *AuthenticatedData) Verify(ctx context.Context, recipient KeyTransportKey, options AuthenticatedVerifyOptions) (*AuthenticatedContent, error) {
	if ctx == nil || a == nil || a.body == nil {
		return nil, ErrPolicy
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	if options.DirectMAC != (a.macInput == nil) {
		return nil, ErrPolicy
	}

	if len(options.ExpectedContentType) != 0 && !options.ExpectedContentType.Equal(a.encap.contentType) {
		return nil, ErrPolicy
	}

	content, err := a.encap.content(options.DetachedContent, a.limits)
	if err != nil {
		return nil, err
	}

	key, err := a.recipients.unwrap(ctx, recipient, 0)
	if err != nil {
		if errors.Is(err, ErrDecryption) {
			return nil, ErrSignature
		}

		return nil, err
	}

	defer clear(key)

	if len(key) < a.macHash.Size() || len(key) > maximumMACKeyBytes {
		return nil, ErrSignature
	}

	input := content
	if a.macInput != nil {
		input = a.macInput
	}

	if !hmac.Equal(contentMAC(a.macHash, key, input), a.mac) {
		return nil, ErrSignature
	}

	if a.macInput != nil {
		digest, err := signature.Sum(a.digestHash, content)
		if err != nil {
			return nil, ErrPolicy
		}

		if err := verifyContentDigest(a.attributes, a.encap.contentType, digest); err != nil {
			return nil, err
		}

		if err := verifyAuthAlgorithmProtection(a.attributes, a.digestHash, a.macHash); err != nil {
			return nil, err
		}
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	return &AuthenticatedContent{
		content:     bytes.Clone(content),
		contentType: a.encap.contentType,
		attributes:  cloneAttributes(a.attributes),
	}, nil
}
