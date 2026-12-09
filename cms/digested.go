package cms

import (
	"bytes"
	"context"
	"crypto"
	"encoding/asn1"

	"github.com/skarm/xmlsec/internal/der"
	"github.com/skarm/xmlsec/internal/signature"
)

const digestedDataFields = 4

// DigestOptions selects the content type, digest algorithm and placement.
type DigestOptions struct {
	// ContentType defaults to id-data.
	ContentType asn1.ObjectIdentifier
	// Hash defaults to SHA-256. SHA-384 and SHA-512 are also supported.
	Hash crypto.Hash
	// Limits bounds parsing and generation. Zero fields select defaults.
	Limits Limits
	// Detached omits the content octets from the container.
	Detached bool
}

// DigestedData is an immutable RFC 5652 content/digest container. The digest
// detects accidental corruption. A party that can replace the content can also
// replace the digest, so use authenticated content where an attacker can write.
type DigestedData struct {
	encap     encapsulatedContent
	algorithm crypto.Hash
	digest    []byte
	body      []byte
	limits    Limits
}

// Digest encodes content in a DER DigestedData ContentInfo. Input slices must
// remain unchanged during the call.
func Digest(ctx context.Context, content []byte, options DigestOptions) ([]byte, error) {
	l, err := checkCMSInput(ctx, options.Limits)
	if err != nil {
		return nil, err
	}

	if len(content) > l.MaxContentBytes || !options.Detached && len(content) > l.MaxBytes {
		return nil, ErrPolicy
	}

	hash := options.Hash
	if hash == 0 {
		hash = crypto.SHA256
	}

	algorithm, err := signature.DigestAlgorithm(hash)
	if err != nil {
		return nil, ErrUnsupported
	}

	if _, err := signature.Hash(algorithm, false); err != nil {
		return nil, ErrUnsupported
	}

	contentType := contentTypeOrData(options.ContentType)

	encodedContent, err := marshalEncapsulatedContent(contentType, content, options.Detached)
	if err != nil {
		return nil, err
	}

	sum, err := signature.Sum(hash, content)
	if err != nil {
		return nil, ErrPolicy
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	body := der.Seq(der.Int(digestedDataVersion(contentType)), signature.EncAlgorithm(algorithm), encodedContent, der.Octets(sum))

	return marshalContentInfo(oidDigestedData(), body, l)
}

// ParseDigestedData parses an owned, bounded DER DigestedData ContentInfo.
// Call Check to compare its digest with an independently computed digest.
func ParseDigestedData(ctx context.Context, input []byte, limits Limits) (*DigestedData, error) {
	return parseDigestedData(ctx, input, limits, parseContentInfo)
}

// ParseDigestedDataBER additionally accepts BER wrappers and constructed
// eContent as described by ParseBERReader. The digest and algorithm fields
// must remain DER. DER returns the normalized definite encoding.
func ParseDigestedDataBER(ctx context.Context, input []byte, limits Limits) (*DigestedData, error) {
	return parseDigestedData(ctx, input, limits, func(input []byte, oid asn1.ObjectIdentifier, l Limits) (asn1.RawValue, error) {
		return parseContentBER(ctx, input, oid, l)
	})
}

func parseDigestedData(ctx context.Context, input []byte, limits Limits, read func([]byte, asn1.ObjectIdentifier, Limits) (asn1.RawValue, error)) (*DigestedData, error) {
	l, err := checkCMSInput(ctx, limits)
	if err != nil {
		return nil, err
	}

	body, err := read(input, oidDigestedData(), l)
	if err != nil {
		return nil, err
	}

	fields, err := der.Sequence(body, digestedDataFields, digestedDataFields)
	if err != nil {
		return nil, ErrSyntax
	}

	encap, err := parseEncapsulatedContent(fields[2], l)
	if err != nil {
		return nil, err
	}

	var version int
	if der.Decode(fields[0], &version) != nil || version != digestedDataVersion(encap.contentType) {
		return nil, ErrSyntax
	}

	algorithm, err := signature.Algorithm(fields[1])
	if err != nil {
		return nil, ErrSyntax
	}

	hash, err := signature.Hash(algorithm, false)
	if err != nil || !hash.Available() {
		return nil, ErrUnsupported
	}

	if !der.Is(fields[3], asn1.ClassUniversal, asn1.TagOctetString, false) || len(fields[3].Bytes) != hash.Size() {
		return nil, ErrSyntax
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	return &DigestedData{encap: encap, algorithm: hash, digest: fields[3].Bytes, body: body.FullBytes, limits: l}, nil
}

func digestedDataVersion(contentType asn1.ObjectIdentifier) int {
	if contentType.Equal(oidData()) {
		return 0
	}

	return 2
}

// DER returns the normalized container in owned storage.
func (d *DigestedData) DER() []byte {
	if d == nil || d.body == nil {
		return nil
	}

	value, _ := marshalContentInfo(oidDigestedData(), d.body, d.limits)

	return value
}

// ContentType returns an owned copy of the inner content type.
func (d *DigestedData) ContentType() asn1.ObjectIdentifier {
	if d == nil {
		return nil
	}

	return append(asn1.ObjectIdentifier(nil), d.encap.contentType...)
}

// Detached reports whether the container omits the content octets.
func (d *DigestedData) Detached() bool { return d != nil && d.encap.detached }

// Check compares the encoded digest with a new hash of the content and returns
// an owned copy on success. Use nil for embedded content and a non-nil slice
// (possibly empty) for detached content. This check provides no authentication.
func (d *DigestedData) Check(ctx context.Context, detached []byte) ([]byte, error) {
	if ctx == nil || d == nil || d.body == nil {
		return nil, ErrPolicy
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	content, err := d.encap.content(detached, d.limits)
	if err != nil {
		return nil, err
	}

	sum, err := signature.Sum(d.algorithm, content)
	if err != nil || !bytes.Equal(sum, d.digest) {
		return nil, ErrSignature
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	return bytes.Clone(content), nil
}
