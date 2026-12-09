package xmlenc

import (
	"context"
	"crypto/aes"
	"crypto/fips140"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"io"
	"unicode/utf8"

	"crypto/des" // #nosec G502 -- Explicit legacy XMLENC key-wrap policy.

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/internal/uriref"
)

const (
	maximumGeneratedGraphBytes = 128 << 10
	maximumGeneratedReferences = 64
	maximumGraphMetadataBytes  = 1024
	maximumIDBytes             = 1024
	maximumRecipientNameBytes  = 1024
	// Container for encryption metadata preserved with the protected value. Compare the expected XML
	// Encryption namespace when matching it.
	nameEncryptionProperties = "EncryptionProperties"
	// Logical reference to an explicitly configured master key. Compare the expected XML Encryption
	// namespace when matching it.
	nameMasterKeyName = "MasterKeyName"
	// Suggested prefix for generated XML Encryption 1.1 elements; identity comes from Namespace11.
	prefixXEnc11 = "xenc11"
)

// KeyGraphReference identifies data or an encrypted or derived key that uses a
// generated key. Key selects KeyReference; false selects DataReference. The URI
// grants no resource retrieval permission.
type KeyGraphReference struct {
	// URI identifies the data or key that uses this generated key.
	URI string
	// Key selects KeyReference when true and DataReference when false.
	Key bool
}

// EncryptedKeyOptions selects metadata for a standalone EncryptedKey. Algorithm
// must match the supplied recipient's explicit Algorithm. Empty names and IDs omit
// their metadata. Generation creates no container protocol or key store and performs
// no external I/O.
type EncryptedKeyOptions struct {
	// Algorithm is the wrapping algorithm URI and must match the supplied recipient's
	// Algorithm.
	Algorithm string
	// OAEP selects exact RSA-OAEP parameters when the wrapping algorithm uses RSA.
	OAEP *OAEPParameters
	// AllowLegacy explicitly permits supported legacy key wrapping without changing
	// Algorithm.
	AllowLegacy bool
	// ID supplies an optional XML Id for the EncryptedKey element.
	ID string
	// Recipient supplies an optional recipient label without establishing identity.
	Recipient string
	// CarriedKeyName supplies an optional exact label for the wrapped key.
	CarriedKeyName string
	// References lists the data and key objects that use the wrapped key.
	References []KeyGraphReference
	// Properties is an optional EncryptionProperties document, copied into output.
	Properties *document.Document
}

// DerivedKeyOptions supplies derivation metadata and key relationships. MasterKeyName
// identifies the master by an exact application label. Building this metadata does
// not resolve, derive, store or publish secret material.
type DerivedKeyOptions struct {
	// Parameters supplies the ConcatKDF context. Leave it zero to select PBKDF2.
	Parameters ConcatKDFParameters
	// PBKDF2 selects a password-derivation context instead of ConcatKDF.
	PBKDF2 *PBKDF2Parameters
	// ID supplies an optional XML Id for the DerivedKey element.
	ID string
	// Recipient supplies an optional recipient label without establishing identity.
	Recipient string
	// DerivedKeyName is the label assigned to the derived key.
	DerivedKeyName string
	// MasterKeyName identifies the application-selected master key by its exact label.
	MasterKeyName string
	// References lists the data and key objects that use the derived key.
	References []KeyGraphReference
}

// EncryptKey wraps rawKey into standalone EncryptedKey. The recipient supplies
// exactly one RSA PublicKey, ECDHPublicKey or DHPublicKey with AES key wrap,
// or symmetric Secret.
// Raw keys are 16/24/32 bytes. TripleDES wrap accepts only a 24-byte TripleDES
// key under explicit legacy policy and adjusts its DES parity as RFC3217 requires.
func EncryptKey(ctx context.Context, rawKey []byte, recipient KeyGraphKey, options EncryptedKeyOptions) (*document.Document, error) {
	if ctx == nil {
		return nil, ErrPolicy
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	if !sessionKeySize(len(rawKey)) || recipient.Algorithm == "" || options.Algorithm != recipient.Algorithm || recipient.Decrypter != nil || len(recipient.Name) > maximumRecipientNameBytes || !utf8.ValidString(recipient.Name) {
		return nil, ErrPolicy
	}

	root := encryptedElement(nameEncryptedKey)
	if err := graphGeneratedMetadata(root, options.ID, options.Recipient); err != nil {
		return nil, err
	}

	method := encryptedElement(nameEncryptionMethod)
	setAttribute(method, lexicon.SecurityAttrAlgorithm, options.Algorithm)
	appendChild(root, method)

	wrapped, info, err := graphGenerateKey(ctx, recipient, rawKey, options, method)
	if err != nil {
		return nil, err
	}
	defer clear(wrapped)

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	if info != nil {
		appendChild(root, info)
	} else if recipient.Name != "" {
		info := newElement(SignatureNamespace, lexicon.PrefixDSig, lexicon.DSigElementKeyInfo)
		name := newElement(SignatureNamespace, lexicon.PrefixDSig, lexicon.DSigElementKeyName)
		appendChild(name, &tree.Node{Kind: tree.TextNode, Data: recipient.Name})
		appendChild(info, name)
		appendChild(root, info)
	}

	data, err := encodeCipherData(ctx, wrapped)
	if err != nil {
		return nil, err
	}

	appendChild(root, data)

	if options.Properties != nil {
		if options.Properties.Root().Name() != elementName(Namespace, nameEncryptionProperties) || checkGraphProperties(options.Properties.Root()) != nil {
			return nil, ErrFormat
		}

		root.Children = append(root.Children, tree.Root(options.Properties))
	}

	if err := graphAppendReferences(root, options.References); err != nil {
		return nil, err
	}

	if len(options.CarriedKeyName) > maximumKeyNameBytes || !utf8.ValidString(options.CarriedKeyName) {
		return nil, ErrPolicy
	}

	if options.CarriedKeyName != "" {
		name := encryptedElement(nameCarriedKeyName)
		appendChild(name, &tree.Node{Kind: tree.TextNode, Data: options.CarriedKeyName})
		appendChild(root, name)
	}

	return graphGeneratedDocument(ctx, root)
}

// BuildDerivedKey produces a standalone XMLENC1.1 DerivedKey.
func BuildDerivedKey(ctx context.Context, options DerivedKeyOptions) (*document.Document, error) {
	if ctx == nil {
		return nil, ErrPolicy
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	root := newElement(Namespace11, prefixXEnc11, nameDerivedKey)
	if err := graphGeneratedMetadata(root, options.ID, options.Recipient); err != nil {
		return nil, err
	}

	method, err := encodeDerivedKeyMethod(ctx, options)
	if err != nil {
		return nil, err
	}

	appendChild(root, method)

	if err := graphAppendReferences(root, options.References); err != nil {
		return nil, err
	}

	for _, item := range []struct {
		name  string
		value string
	}{{nameDerivedKeyName, options.DerivedKeyName}, {nameMasterKeyName, options.MasterKeyName}} {
		if len(item.value) > maximumGraphMetadataBytes || !utf8.ValidString(item.value) {
			return nil, ErrPolicy
		}

		if item.value != "" {
			name := newElement(Namespace11, prefixXEnc11, item.name)
			appendChild(name, &tree.Node{Kind: tree.TextNode, Data: item.value})
			appendChild(root, name)
		}
	}

	return graphGeneratedDocument(ctx, root)
}

func encodeDerivedKeyMethod(ctx context.Context, options DerivedKeyOptions) (*tree.Node, error) {
	if options.PBKDF2 == nil {
		return encodeConcatKDFParameters(ctx, options.Parameters)
	}

	if options.Parameters.Hash != 0 || options.Parameters.AllowLegacy {
		return nil, ErrPolicy
	}

	for _, field := range concatKDFFields(options.Parameters) {
		if len(field.value) != 0 {
			return nil, ErrPolicy
		}
	}

	return encodePBKDF2Parameters(ctx, *options.PBKDF2)
}

func graphGenerateKey(ctx context.Context, recipient KeyGraphKey, raw []byte, options EncryptedKeyOptions, method *tree.Node) ([]byte, *tree.Node, error) {
	if recipient.DHPublicKey != nil || recipient.DHRecipient != nil || recipient.DH != nil {
		return graphGenerateDHKey(ctx, recipient, raw, options)
	}

	if recipient.ECDHPublicKey == nil {
		if recipient.ECDHRecipient != nil || recipient.ECDH != nil {
			return nil, nil, ErrPolicy
		}

		wrapped, err := graphWrapMaterial(recipient, raw, options, method)

		return wrapped, nil, err
	}

	if recipient.PublicKey != nil || recipient.Decrypter != nil || recipient.ECDHRecipient != nil || len(recipient.Secret) != 0 || options.OAEP != nil {
		return nil, nil, ErrPolicy
	}

	agreement := ECDHOptions{}
	if recipient.ECDH != nil {
		agreement = *recipient.ECDH
	}

	if agreement.Data != (CipherOptions{}) || agreement.KeyAlgorithm != "" && agreement.KeyAlgorithm != recipient.Algorithm || agreement.RecipientKeyName != "" && agreement.RecipientKeyName != recipient.Name {
		return nil, nil, ErrPolicy
	}

	agreement.KeyAlgorithm, agreement.RecipientKeyName = recipient.Algorithm, recipient.Name

	profile, err := ecdhEncryptProfile(ctx, recipient.ECDHPublicKey, agreement)
	if err != nil {
		return nil, nil, err
	}

	wrapped, err := profile.transport.wrap(raw)

	return wrapped, profile.transport.keyInfo, err
}

func graphWrapMaterial(recipient KeyGraphKey, rawKey []byte, options EncryptedKeyOptions, method *tree.Node) ([]byte, error) {
	var (
		wrapped []byte
		err     error
	)

	switch {
	case rsaOAEPAlgorithm(options.Algorithm):
		if len(recipient.Secret) != 0 || validateRSAKey(recipient.PublicKey) != nil {
			return nil, ErrPolicy
		}

		parameters, normalizeErr := normalizeOAEP(options.OAEP)
		if normalizeErr != nil || parameters.Algorithm != options.Algorithm {
			return nil, errors.Join(ErrPolicy, normalizeErr)
		}
		defer clear(parameters.Label)

		encodeOAEP(method, parameters)
		wrapped, err = rsa.EncryptOAEPWithOptions(rand.Reader, recipient.PublicKey, rawKey, &rsa.OAEPOptions{Hash: parameters.Hash, MGFHash: parameters.MGFHash, Label: parameters.Label})
	case options.Algorithm == TripleDESKeyWrap:
		if recipient.PublicKey != nil || options.OAEP != nil || !options.AllowLegacy || fips140.Enabled() || len(recipient.Secret) != tripleDESKeyBytes || len(rawKey) != tripleDESKeyBytes {
			return nil, ErrPolicy
		}

		block, blockErr := des.NewTripleDESCipher(recipient.Secret) // #nosec G405 -- Explicit legacy policy and FIPS guard above.
		if blockErr != nil {
			return nil, ErrPolicy
		}

		wrapped, err = wrapTripleDES(block, rawKey)
	default:
		if recipient.PublicKey != nil || options.OAEP != nil || graphWrappingKeyBytes(options.Algorithm) == 0 || graphWrappingKeyBytes(options.Algorithm) != len(recipient.Secret) {
			return nil, ErrPolicy
		}

		block, blockErr := aes.NewCipher(recipient.Secret)
		if blockErr != nil {
			return nil, ErrPolicy
		}

		wrapped, err = wrapKey(block, rawKey)
	}

	return wrapped, err
}

func graphGeneratedMetadata(root *tree.Node, id, recipient string) error {
	if len(id) > maximumIDBytes || id != "" && !tree.NCName(id) || len(recipient) > maximumRecipientNameBytes || !utf8.ValidString(recipient) {
		return ErrPolicy
	}

	if id != "" {
		setAttribute(root, lexicon.SecurityAttrID, id)
	}

	if recipient != "" {
		setAttribute(root, attrRecipient, recipient)
	}

	return nil
}

func graphAppendReferences(root *tree.Node, references []KeyGraphReference) error {
	if len(references) > maximumGeneratedReferences {
		return ErrPolicy
	}

	if len(references) == 0 {
		return nil
	}

	list := encryptedElement(nameReferenceList)

	for _, ref := range references {
		if !validGraphReference(ref.URI) || uriref.Validate(ref.URI) != nil {
			return ErrPolicy
		}

		name := nameDataReference
		if ref.Key {
			name = nameKeyReference
		}

		child := encryptedElement(name)
		setAttribute(child, lexicon.SecurityAttrURI, ref.URI)
		appendChild(list, child)
	}

	appendChild(root, list)

	return nil
}

func graphGeneratedDocument(ctx context.Context, root *tree.Node) (*document.Document, error) {
	if ctx == nil {
		return nil, ErrPolicy
	}

	root.NS = []tree.Namespace{{Prefix: prefixXEnc, URI: Namespace}, {Prefix: prefixXEnc11, URI: Namespace11}, {Prefix: lexicon.PrefixDSig, URI: SignatureNamespace}}
	limits := document.DefaultLimits()
	limits.MaxBytes = maximumGeneratedGraphBytes

	return tree.ParseProduced(ctx, func(dst io.Writer) error {
		_, err := tree.WriteXMLFragment(ctx, dst, []*tree.Node{root}, limits.MaxBytes)
		return err
	}, limits)
}
