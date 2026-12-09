package cms

import (
	"bytes"
	"context"
	"crypto"
	"encoding/asn1"
	"fmt"

	"github.com/skarm/xmlsec/internal/der"
	"github.com/skarm/xmlsec/internal/signature"
)

// CountersignOptions controls whether the countersigner certificate is embedded
// as an untrusted certificate candidate.
type CountersignOptions struct {
	// OmitCertificate leaves the existing certificate bag untouched.
	OmitCertificate bool
}

// Countersign returns a new definite-length container with a countersignature attached to
// the signer at parentPath. Its signed attributes cover the exact signature
// OCTET STRING value of that signer. It preserves the original message and its
// signatures. Before signing, authenticate the parent or otherwise establish
// that its signature value is authorized. DER sorting can change the indices
// in the returned container.
func (s *SignedData) Countersign(ctx context.Context, parentPath []int, signer Signer, options CountersignOptions) ([]byte, error) {
	if ctx == nil || len(parentPath) > maximumCountersignatureDepth {
		return nil, ErrPolicy
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	parent, err := s.signerAtPath(parentPath)
	if err != nil {
		return nil, err
	}

	if s.countersignatureCount >= maximumCountersignatures {
		return nil, fmt.Errorf("%w: CMS countersignature limit", ErrPolicy)
	}

	// The signature provider may call application code. Keep the chosen path
	// stable even if the caller changes its original slice there.
	path := append([]int(nil), parentPath...)

	if signer.Hash == 0 {
		signer.Hash = crypto.SHA256
	}

	if _, err := signature.HashOID(signer.Hash); err != nil || signer.Hash == crypto.SHA1 {
		return nil, ErrPolicy
	}

	digest, err := signature.Sum(signer.Hash, parent.sig)
	if err != nil {
		return nil, err
	}

	encoder := signedDataEncoder{
		contentDigests: map[crypto.Hash][]byte{signer.Hash: digest},
		limits:         s.limits,
		digestSeen:     make(map[crypto.Hash]struct{}),
	}

	certificate, err := encoder.signerCertificate(signer)
	if err != nil {
		return nil, err
	}

	if err := encoder.addSigner(ctx, signer, certificate); err != nil {
		return nil, err
	}

	encodedChild := encoder.infos[0]

	value, err := der.Read(encodedChild, s.limits.MaxBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: generated CMS countersigner: %w", ErrPolicy, err)
	}

	child, err := parseSigner(value, s.limits)
	if err != nil {
		return nil, err
	}

	// Verify against the captured certificate in case the provider changed keys
	// after the initial certificate match.
	if _, err := s.verifySignerDigest(ctx, child, certificate, signer.Hash, digest, nil, VerifyOptions{}); err != nil {
		return nil, err
	}

	rewritten, err := attachCountersignature(ctx, s.signers[path[0]], path[1:], encodedChild, s.limits)
	if err != nil {
		return nil, err
	}

	var extraCertificate []byte
	if !options.OmitCertificate {
		extraCertificate = certificate.Raw
	}

	return s.encodeCountersigned(ctx, path[0], rewritten, extraCertificate)
}

func attachCountersignature(ctx context.Context, signer parsedSigner, children []int, child []byte, limits Limits) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	var (
		childIndex int
		rewritten  []byte
		err        error
	)
	if len(children) > 0 {
		childIndex = children[0]

		rewritten, err = attachCountersignature(ctx, signer.countersignatures[childIndex], children[1:], child, limits)
		if err != nil {
			return nil, err
		}
	}

	attributes, err := encodeCounterUnsignedAttributes(signer.unsigned, childIndex, rewritten, child, limits)
	if err != nil {
		return nil, err
	}

	value, _ := der.ValidatedValue(signer.raw)

	fields, err := der.Children(value)
	if err != nil {
		return nil, ErrSyntax
	}

	if len(signer.unsigned) > 0 {
		fields = fields[:len(fields)-1]
	}

	parts := make([][]byte, 0, len(fields)+1)
	size := len(attributes)

	for _, field := range fields {
		parts = append(parts, field.FullBytes)
		size += len(field.FullBytes)
	}

	if derSize(size) > limits.MaxBytes {
		return nil, ErrPolicy
	}

	return der.Seq(append(parts, attributes)...), nil
}

func encodeCounterUnsignedAttributes(attrs []Attribute, childIndex int, replacement, newChild []byte, limits Limits) ([]byte, error) {
	var (
		parts = make([][]byte, 0, len(attrs)+1)
		size  int
		done  bool
	)
	for _, attr := range attrs {
		values := attr.ValuesDER
		if !done && attr.OID.Equal(oidCountersignature()) {
			if replacement == nil && len(values) < maximumAttributeValues {
				values = append(append([][]byte(nil), values...), newChild)
				done = true
			} else if replacement != nil && childIndex < len(values) {
				values = append([][]byte(nil), values...)
				values[childIndex] = replacement
				done = true
			} else {
				childIndex -= len(values)
			}
		}

		attrDER, err := encodeCounterUnsignedAttribute(attr.OID, values, limits.MaxBytes-size)
		if err != nil {
			return nil, err
		}

		parts = append(parts, attrDER)
		size += len(attrDER)
	}

	if !done {
		if replacement != nil || len(attrs) == limits.MaxAttributes {
			return nil, ErrPolicy
		}

		attrDER, err := encodeCounterUnsignedAttribute(oidCountersignature(), [][]byte{newChild}, limits.MaxBytes-size)
		if err != nil {
			return nil, err
		}

		parts = append(parts, attrDER)
		size += len(attrDER)
	}

	if derSize(size) > limits.MaxBytes {
		return nil, ErrPolicy
	}

	encoded := der.Set(parts...)
	encoded[0] = byte(asn1.ClassContextSpecific<<6 | 0x20 | unsignedAttributesTag)

	return encoded, nil
}

func encodeCounterUnsignedAttribute(oid asn1.ObjectIdentifier, values [][]byte, remaining int) ([]byte, error) {
	size := 0
	for _, value := range values {
		if len(value) > remaining-size {
			return nil, ErrPolicy
		}

		size += len(value)
	}

	oidDER := der.OID(oid)
	if derSize(len(oidDER)+derSize(size)) > remaining {
		return nil, ErrPolicy
	}

	return der.Seq(oidDER, der.Set(values...)), nil
}

func (s *SignedData) encodeCountersigned(ctx context.Context, index int, replacement, extraCertificate []byte) ([]byte, error) {
	v, _ := der.ValidatedValue(s.raw)

	outer, err := der.Sequence(v, contentInfoFields, contentInfoFields)
	if err != nil {
		return nil, ErrSyntax
	}

	inner, err := der.Explicit(outer[1], 0)
	if err != nil {
		return nil, ErrSyntax
	}

	fields, err := der.Sequence(inner, signedDataMinimumFields, signedDataMaximumFields)
	if err != nil {
		return nil, ErrSyntax
	}

	var originalCertificates asn1.RawValue

	// The first three fields are required. The optional certificate bag, if
	// present, is the first field after that prefix.
	prefix := fields[:3]
	optional := fields[3 : len(fields)-1]

	if len(optional) > 0 && der.Is(optional[0], asn1.ClassContextSpecific, 0, true) {
		originalCertificates = optional[0]
		optional = optional[1:]
	}

	certificates, err := counterCertificateBag(originalCertificates, extraCertificate, s.limits)
	if err != nil {
		return nil, err
	}

	signers := make([][]byte, 0, len(s.signers))
	for i, signer := range s.signers {
		if i == index {
			signers = append(signers, replacement)
		} else {
			signers = append(signers, signer.raw)
		}
	}

	parts := make([][]byte, 0, len(fields))
	for _, field := range prefix {
		parts = append(parts, field.FullBytes)
	}

	parts = append(parts, certificates)
	for _, field := range optional {
		parts = append(parts, field.FullBytes)
	}

	signerBytes := 0
	for _, signer := range signers {
		signerBytes += len(signer)
	}

	signedBytes := derSize(signerBytes)
	for _, part := range parts {
		signedBytes += len(part)
	}

	outerBytes := len(outer[0].FullBytes) + derSize(derSize(signedBytes))

	size := derSize(outerBytes)
	if size > s.limits.MaxBytes {
		return nil, ErrPolicy
	}

	result := make([]byte, 0, size)
	result = append(result, der.Header(encodedSequenceTag, outerBytes)...)
	result = append(result, outer[0].FullBytes...)
	result = append(result, der.Header(encodedContext0Tag, derSize(signedBytes))...)
	result = append(result, der.Header(encodedSequenceTag, signedBytes)...)

	for _, part := range parts {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		result = append(result, part...)
	}

	result = append(result, der.Set(signers...)...)

	value, err := der.Read(result, s.limits.MaxBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: generated CMS countersignature: %w", ErrPolicy, err)
	}

	if _, err := parseOwned(ctx, value, s.limits); err != nil {
		return nil, err
	}

	return result, nil
}

func counterCertificateBag(value asn1.RawValue, extra []byte, limits Limits) ([]byte, error) {
	if len(extra) == 0 {
		return value.FullBytes, nil
	}

	certificates := [][]byte{extra}
	size := len(extra)

	for candidate := range der.ValidatedChildren(value) {
		if bytes.Equal(candidate.FullBytes, extra) {
			return value.FullBytes, nil
		}

		size += len(candidate.FullBytes)
		certificates = append(certificates, candidate.FullBytes)
	}

	if len(certificates) > limits.MaxCertificates || derSize(size) > limits.MaxBytes {
		return nil, ErrPolicy
	}

	encoded := der.Set(certificates...)
	encoded[0] = encodedContext0Tag

	return encoded, nil
}
