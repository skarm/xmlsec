package ers

import (
	"bytes"
	"context"
	"encoding/asn1"
	"fmt"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/der"
	"github.com/skarm/xmlsec/internal/nilcheck"
	"github.com/skarm/xmlsec/internal/tree"
)

// Encryption pins a single archive's public encryption metadata and trusted
// implementation. The application OID defines the format of Parameters, an
// OCTET STRING in DER and base64 in XML. Never include secret keys.
// For a structured RFC 4998 profile, set ParameterSequenceDER instead to a
// complete nonempty DER SEQUENCE. The caller validates its application schema.
// All forms must commit to the key, algorithm and all per-object randomness.
// The same ordering of objects must be used throughout the archive lifetime.
type Encryption struct {
	Type                 asn1.ObjectIdentifier
	Parameters           []byte
	ParameterSequenceDER []byte
	// ParameterXML pins one self-contained namespaced parameter element
	// instead of either octet or DER parameters. XMLERS only. Equality
	// uses exclusive XML canonicalization with comments. The application
	// schema must not rely on inherited context or QName-valued content.
	ParameterXML []byte
	Provider     ArchiveCipher
	// CiphertextOnly selects already encrypted binary objects for issuance,
	// verification and renewal. It requires a nil Provider. Only the exact
	// ciphertext group is attested. No claim is made about decryption,
	// plaintext, key ownership or authenticity of the encryption metadata.
	// RecoverDER and RecoverXML require the ordinary provider mode.
	CiphertextOnly bool
}

// ArchiveCipher is bound by the caller to the pinned Encryption profile.
// Reencrypt must reproduce the original authenticated ciphertext exactly,
// including for initial issuance. It must reject any other plaintext for the
// same encryption parameters if reuse would be unsafe. Open must authenticate
// before returning plaintext. The zero-based index identifies a group member.
// Batch issuance restarts the index at zero for each group. A shared
// provider must safely reproduce each archived ciphertext even when
// different groups use the same index. Never derive a nonce solely from
// that index under a shared key. Reject unsupported inputs before sealing.
// Implementations must respect cancellation and bound their output.
type ArchiveCipher interface {
	Reencrypt(context.Context, int, []byte) ([]byte, error)
	Open(context.Context, int, []byte) ([]byte, error)
}

const (
	xmlEncryption      = "EncryptionInformation"
	xmlEncryptionType  = "EncryptionInformationType"
	xmlEncryptionValue = "EncryptionInformationValue"
)

func (e *Encryption) validate() error {
	if e == nil {
		return nil
	}

	if len(e.Type) > 64 || len(e.Parameters) > maximumXMLProofBytes || len(e.ParameterSequenceDER) > maximumXMLProofBytes || len(e.ParameterXML) > maximumXMLProofBytes {
		return ErrLimit
	}

	if e.CiphertextOnly && e.Provider != nil || !e.CiphertextOnly && nilcheck.IsNil(e.Provider) {
		return ErrPolicy
	}

	if len(der.OID(e.Type)) == 0 {
		return ErrPolicy
	}

	if e.ParameterXML != nil {
		if len(e.ParameterXML) == 0 || e.Parameters != nil || e.ParameterSequenceDER != nil {
			return ErrPolicy
		}

		return nil
	}

	if e.ParameterSequenceDER == nil {
		if len(e.Parameters) == 0 {
			return ErrPolicy
		}

		return nil
	}

	value, err := der.Read(e.ParameterSequenceDER, maximumXMLProofBytes)
	if e.Parameters != nil || err != nil || !der.Is(value, asn1.ClassUniversal, asn1.TagSequence, true) || len(value.Bytes) == 0 {
		return ErrPolicy
	}

	return nil
}

func (e *Encryption) encodeDER() []byte {
	if e == nil {
		return nil
	}

	value := e.ParameterSequenceDER
	if value == nil {
		value = der.Octets(e.Parameters)
	}

	return der.Ctx(derEncryptionInfoTag, der.OID(e.Type), value)
}

func (e *Encryption) appendXML(root, parameter *tree.Node) {
	if e == nil {
		return
	}

	info := newXMLArchiveNode(root.Prefix, xmlEncryption)
	kind := newXMLArchiveNode(root.Prefix, xmlEncryptionType)
	xmlArchiveAppend(kind, &tree.Node{Kind: tree.TextNode, Data: e.Type.String()})
	xmlArchiveAppend(info, kind)

	if parameter == nil {
		xmlArchiveAppend(info, newXMLArchiveBinary(root.Prefix, xmlEncryptionValue, e.Parameters))
	} else {
		value := newXMLArchiveNode(root.Prefix, xmlEncryptionValue)
		xmlArchiveAppend(value, parameter)
		xmlArchiveAppend(info, value)
	}

	xmlArchiveAppend(root, info)
}

func (e *Encryption) validateXML() error {
	if err := e.validate(); err != nil {
		return err
	}
	// RFC 6283 section 8 restricts the second arc to 0..39.
	if e != nil && (e.Type[1] > 39 || e.ParameterSequenceDER != nil) {
		return ErrPolicy
	}

	return nil
}

func (e *Encryption) checkXML(ctx context.Context, element document.Element) error {
	if err := e.validateXML(); err != nil {
		return err
	}

	if (e != nil) != element.Valid() {
		return ErrPolicy
	}

	if e == nil {
		return nil
	}

	fields, err := xmlERSChildren(element)
	if err != nil || len(fields) != 2 || fields[0].Name() != xmlERSName(xmlEncryptionType) || fields[1].Name() != xmlERSName(xmlEncryptionValue) {
		return ErrFormat
	}

	for _, field := range []document.Element{element, fields[0], fields[1]} {
		if len(field.Attributes()) != 0 {
			return ErrFormat
		}
	}

	if len(fields[0].Children()) != 0 || fields[0].Text() != e.Type.String() {
		return ErrPolicy
	}

	if e.ParameterXML != nil {
		return e.checkXMLParameter(ctx, fields[1])
	}

	params, err := xmlERSBytes(ctx, fields[1], maximumXMLProofBytes)
	if err != nil {
		return err
	}

	if !bytes.Equal(params, e.Parameters) {
		return ErrPolicy
	}

	return nil
}

func (o VerifyOptions) prepareDER(ctx context.Context, objects [][]byte) (*derObjectDigests, error) {
	targets, err := newDERObjects(objects)
	if err != nil || o.Encryption == nil || o.ciphertext {
		return targets, err
	}

	if o.Encryption.CiphertextOnly {
		for _, object := range objects {
			if len(object) == 0 {
				return nil, ErrPolicy
			}
		}

		return targets, ctx.Err()
	}

	targets.objects, err = o.Encryption.transform(ctx, objects, false, maximumDERObjectBytes, maximumDERObjectBytes)

	return targets, err
}

func (o VerifyOptions) prepareXML(ctx context.Context, objects []XMLObject) ([]XMLObject, error) {
	if err := validateXMLObjects(ctx, objects); err != nil {
		return nil, err
	}

	if err := o.Encryption.validateXML(); err != nil {
		return nil, err
	}

	if o.Encryption == nil || o.ciphertext {
		return objects, nil
	}

	raw := make([][]byte, len(objects))
	for i, obj := range objects {
		if obj.Element.Valid() || o.Encryption.CiphertextOnly && len(obj.Data) == 0 {
			return nil, ErrPolicy
		}

		raw[i] = obj.Data
	}

	if o.Encryption.CiphertextOnly {
		return objects, ctx.Err()
	}

	encrypted, err := o.Encryption.transform(ctx, raw, false, maximumXMLObjectBytes, maximumXMLHashedBytes)
	if err != nil {
		return nil, err
	}

	return binaryObjects(encrypted), nil
}

func binaryObjects(data [][]byte) []XMLObject {
	objects := make([]XMLObject, len(data))
	for i, b := range data {
		objects[i].Data = b
	}

	return objects
}

func (e *Encryption) transform(ctx context.Context, objects [][]byte, open bool, limit, total int) ([][]byte, error) {
	if ctx == nil || e == nil || e.CiphertextOnly {
		return nil, ErrPolicy
	}

	if err := e.validate(); err != nil {
		return nil, err
	}

	input, output := total, total
	for _, b := range objects {
		if len(b) > limit || len(b) > input {
			return nil, ErrLimit
		}

		input -= len(b)
	}

	result := make([][]byte, len(objects))
	for i, b := range objects {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		method := e.Provider.Reencrypt
		if open {
			method = e.Provider.Open
		}

		value, err := method(ctx, i, bytes.Clone(b))
		if err != nil {
			return nil, fmt.Errorf("%w: archive object %d: %w", ErrBinding, i, err)
		}

		if len(value) > limit || len(value) > output {
			return nil, ErrLimit
		}

		output -= len(value)

		result[i] = bytes.Clone(value)
		if open {
			reproduced, err := e.Provider.Reencrypt(ctx, i, bytes.Clone(value))
			if err != nil || !bytes.Equal(reproduced, b) {
				return nil, ErrBinding
			}
		} else if len(value) == 0 {
			return nil, ErrBinding
		}
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	return result, nil
}

// RecoverDER authenticates the ciphertext group and the whole record before
// opening any object. No plaintext is returned on any failure.
func RecoverDER(ctx context.Context, record []byte, ciphertext [][]byte, options VerifyOptions) ([][]byte, error) {
	if options.Encryption == nil || options.Encryption.CiphertextOnly {
		return nil, ErrPolicy
	}

	if _, err := newDERObjects(ciphertext); err != nil {
		return nil, err
	}

	frozen := snapshotObjects(ciphertext)

	options.ciphertext = true
	if _, err := VerifyDER(ctx, record, frozen, options); err != nil {
		return nil, err
	}

	return options.Encryption.transform(ctx, frozen, true, maximumDERObjectBytes, maximumDERObjectBytes)
}

// RecoverXML is RecoverDER for an XMLERS record over binary ciphertexts.
func RecoverXML(ctx context.Context, record []byte, ciphertext [][]byte, options VerifyOptions) ([][]byte, error) {
	if options.Encryption == nil || options.Encryption.CiphertextOnly {
		return nil, ErrPolicy
	}

	if len(ciphertext) > maximumXMLObjects {
		return nil, ErrLimit
	}

	if err := validateXMLObjects(ctx, binaryObjects(ciphertext)); err != nil {
		return nil, err
	}

	remaining := maximumXMLHashedBytes
	for _, b := range ciphertext {
		if len(b) > remaining {
			return nil, ErrLimit
		}

		remaining -= len(b)
	}

	frozen := snapshotObjects(ciphertext)

	options.ciphertext = true
	if _, err := VerifyXML(ctx, record, binaryObjects(frozen), options); err != nil {
		return nil, err
	}

	return options.Encryption.transform(ctx, frozen, true, maximumXMLObjectBytes, maximumXMLHashedBytes)
}

func snapshotObjects(objects [][]byte) [][]byte {
	out := make([][]byte, len(objects))
	for i, b := range objects {
		out[i] = bytes.Clone(b)
	}

	return out
}

// Parse the out-of-band pin before invoking either the archive provider
// or the issuer. Reserve three ancestor levels for the XMLERS wrappers.
func (e *Encryption) xmlParameter(ctx context.Context) (document.Element, error) {
	if err := e.validateXML(); err != nil {
		return document.Element{}, err
	}

	if e == nil || e.ParameterXML == nil {
		return document.Element{}, nil
	}

	limits := xmlArchiveLimits()
	limits.MaxBytes = maximumXMLProofBytes
	limits.MaxDepth -= 3

	doc, err := document.Parse(ctx, e.ParameterXML, limits)
	if err != nil {
		return document.Element{}, xmlArchiveError(err)
	}

	if _, ok := doc.DTD(); ok || len(tree.Children(doc)) != 1 || doc.Root().Name().Space == "" {
		return document.Element{}, ErrPolicy
	}

	return doc.Root(), nil
}

func (e *Encryption) checkXMLParameter(ctx context.Context, value document.Element) error {
	doc, node := tree.Unwrap(value)
	if len(node.Children) != 1 || node.Children[0].Kind != tree.ElementNode {
		return ErrFormat
	}

	pin, err := e.xmlParameter(ctx)
	if err != nil {
		return err
	}

	expected, err := canonicalXMLValue(ctx, pin, maximumXMLProofBytes)
	if err != nil {
		return err
	}

	actual, err := canonicalXMLValue(ctx, tree.Wrap(doc, node.Children[0]), maximumXMLProofBytes)
	if err != nil {
		return err
	}

	if !bytes.Equal(expected, actual) {
		return ErrPolicy
	}

	return nil
}
