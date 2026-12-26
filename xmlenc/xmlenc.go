package xmlenc

import (
	"crypto"
	"errors"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/lexicon"
)

const (
	// Namespace is the XML Encryption 1.0 namespace URI.
	Namespace = lexicon.NamespaceXMLEnc
	// Namespace11 is the XML Encryption 1.1 namespace URI.
	Namespace11 = lexicon.NamespaceXMLEnc11
	// SignatureNamespace is the XMLDSig namespace URI used by key information.
	SignatureNamespace = lexicon.NamespaceDSig
	// AES128GCM is the AES-128 GCM data encryption URI.
	AES128GCM = Namespace11 + "aes128-gcm"
	// AES192GCM is the AES-192 GCM data encryption URI.
	AES192GCM = Namespace11 + "aes192-gcm"
	// AES256GCM is the AES-256 GCM data encryption URI.
	AES256GCM = Namespace11 + "aes256-gcm"
	// AES128CBC is the legacy AES-128 CBC data encryption URI.
	AES128CBC = Namespace + "aes128-cbc"
	// AES192CBC is the optional legacy AES-192 CBC data encryption URI.
	AES192CBC = Namespace + "aes192-cbc"
	// AES256CBC is the legacy AES-256 CBC data encryption URI.
	AES256CBC = Namespace + "aes256-cbc"
	// TripleDESCBC is the legacy three-key TripleDES CBC data encryption URI.
	TripleDESCBC = Namespace + "tripledes-cbc"
	// TripleDESKeyWrap is the legacy CMS TripleDES Key Wrap URI.
	TripleDESKeyWrap = Namespace + "kw-tripledes"
	// AES128KeyWrap is the AES-128 Key Wrap URI.
	AES128KeyWrap = Namespace + "kw-aes128"
	// AES192KeyWrap is the AES-192 Key Wrap URI.
	AES192KeyWrap = Namespace + "kw-aes192"
	// AES256KeyWrap is the AES-256 Key Wrap URI.
	AES256KeyWrap = Namespace + "kw-aes256"
	// RSAOAEP is the XML Encryption 1.1 RSA-OAEP key transport URI.
	RSAOAEP = Namespace11 + "rsa-oaep"
	// RSAOAEP10 is the legacy XML Encryption RSA-OAEP URI with fixed MGF1-SHA1.
	RSAOAEP10 = Namespace + "rsa-oaep-mgf1p"
	// RSA15 is legacy RSA PKCS#1 v1.5 key transport. It requires AllowLegacy.
	RSA15 = Namespace + "rsa-1_5"
	// MGF1SHA1 is the MGF1-SHA1 mask-generation URI, requiring AllowLegacy.
	MGF1SHA1 = Namespace11 + "mgf1sha1"
	// MGF1SHA224 is the MGF1-SHA224 mask-generation URI.
	MGF1SHA224 = Namespace11 + "mgf1sha224"
	// MGF1SHA256 is the MGF1-SHA256 mask-generation URI.
	MGF1SHA256 = Namespace11 + "mgf1sha256"
	// MGF1SHA384 is the MGF1-SHA384 mask-generation URI.
	MGF1SHA384 = Namespace11 + "mgf1sha384"
	// MGF1SHA512 is the MGF1-SHA512 mask-generation URI.
	MGF1SHA512 = Namespace11 + "mgf1sha512"
	// RIPEMD160 is the legacy OAEP digest URI, requiring AllowLegacy.
	RIPEMD160 = Namespace + "ripemd160"
	// SHA1 is the legacy SHA-1 digest URI, requiring AllowLegacy.
	SHA1 = lexicon.DigestSHA1
	// SHA224 is the SHA-224 digest algorithm URI.
	SHA224 = lexicon.DigestSHA224
	// SHA256 is the SHA-256 digest algorithm URI.
	SHA256 = lexicon.DigestSHA256
	// SHA384 is the SHA-384 digest algorithm URI.
	SHA384 = lexicon.DigestSHA384
	// SHA512 is the SHA-512 digest algorithm URI.
	SHA512 = lexicon.DigestSHA512
	// ElementType identifies plaintext representing one XML element.
	ElementType = lexicon.XMLEncElementType
	// ContentType identifies plaintext representing an XML element's content.
	ContentType = lexicon.XMLEncContentType
	// EXIType identifies an already serialized Efficient XML Interchange stream.
	EXIType = Namespace11 + "EXI"
)

var (
	// ErrPolicy reports XML Encryption policy violation.
	ErrPolicy = errors.New("XML Encryption policy violation")
	// ErrFormat reports unsupported or malformed XML Encryption profile.
	ErrFormat = errors.New("unsupported or malformed XML Encryption profile")
	// ErrDecrypt reports XML Encryption decryption failed.
	ErrDecrypt = errors.New("XML Encryption decryption failed")
	// ErrResource reports a cipher or opt-in key-graph resource resolver/reader failure.
	ErrResource = errors.New("XML Encryption resource failure")
)

// SerializationOptions controls optional wire representations when generating
// EncryptedData. Decryption always checks every declared key size against
// the selected algorithm and key, independent of these output preferences.
type SerializationOptions struct {
	// DataKeySize emits the data key length in bits.
	DataKeySize bool
	// TransportKeySize emits the wrapping key length or RSA modulus length
	// when the profile includes a nested EncryptedKey. Leave this off for
	// RSA recipients using xmlsec1 1.3.10 or 1.3.13.
	TransportKeySize bool
	// EmptyContentCDATA encodes empty XML Content as an empty CDATA section
	// for peers that cannot replace a zero-byte fragment. Its twelve bytes
	// count against the plaintext limit. Other plaintext is unchanged.
	EmptyContentCDATA bool
}

// CipherOptions selects the data cipher and plaintext budget. The zero value
// uses AES256GCM and the default budget. Decryption requires the XML Algorithm to
// match the selected cipher.
type CipherOptions struct {
	// Serialization selects optional output forms during encryption.
	Serialization SerializationOptions
	// AllowLegacy permits supported legacy CBC ciphers and TripleDES key wrap
	// when the caller explicitly selects them.
	// CBC plaintext is unauthenticated. Callers must establish any required
	// ciphertext integrity before decryption and keep legacy keys separate from
	// GCM keys. This flag changes no algorithm choice and grants no trust.
	// Selected legacy algorithms are rejected with crypto/fips140 enabled.
	AllowLegacy bool
	// DataAlgorithm selects the expected data cipher; empty selects AES256GCM.
	// Decryption rejects ciphertext declaring a different algorithm.
	DataAlgorithm string
	// OctetStreamType is empty for ordinary opaque bytes or EXIType for an
	// encoded EXI stream. The byte APIs preserve the stream without encoding
	// or decoding its body. The XML document/element/content APIs require zero.
	OctetStreamType string
	// MaxPlaintextBytes bounds plaintext bytes; default 8 MiB, maximum 32 MiB.
	MaxPlaintextBytes int
}

// RSAOptions selects the data cipher and RSA key transport. The zero value
// uses AES-256-GCM and RSA-OAEP with SHA-256 for both hashes and an empty label.
type RSAOptions struct {
	// Serialization selects optional output forms during encryption.
	Serialization SerializationOptions
	// DataAlgorithm selects the data cipher as in [CipherOptions.DataAlgorithm].
	DataAlgorithm string
	// OctetStreamType selects the byte representation, as in CipherOptions.
	OctetStreamType string
	// MaxPlaintextBytes bounds plaintext as in [CipherOptions.MaxPlaintextBytes].
	MaxPlaintextBytes int
	// AllowLegacy permits explicitly selected legacy CBC ciphers and RSA15.
	// CBC and RSA15 require ciphertext authentication before decryption.
	// OAEP compatibility is controlled by [OAEPParameters.AllowLegacy].
	AllowLegacy bool
	// KeyTransportAlgorithm is empty for RSA-OAEP. Set it to RSA15 to select
	// legacy PKCS#1 v1.5 transport. RSA15 requires AllowLegacy and a nil OAEP
	// field and is disabled in FIPS mode.
	KeyTransportAlgorithm string
	// OAEP selects RSA-OAEP parameters. Nil uses SHA-256 for both hashes
	// and an empty label.
	OAEP *OAEPParameters
}

func (o RSAOptions) cipherOptions() CipherOptions {
	return CipherOptions{
		Serialization: o.Serialization,
		DataAlgorithm: o.DataAlgorithm, OctetStreamType: o.OctetStreamType, MaxPlaintextBytes: o.MaxPlaintextBytes, AllowLegacy: o.AllowLegacy,
	}
}

// DecryptOptions sets the decrypted XML budget and external ciphertext policy.
// The zero value uses default XML limits and accepts inline ciphertext only.
type DecryptOptions struct {
	// Entities supplies trusted internal general entity declarations for
	// contextual Element and Content wrapping. Nil keeps DTDs disabled.
	Entities *FragmentEntities
	// External permits one exact application-selected CipherReference URI on
	// decryption. Nil denies external ciphertext; no implicit I/O is performed.
	External *ExternalCipherReference
	// CipherProcessing selects a CipherReference transform policy. Nil keeps
	// the default raw/Base64 external profile and the key graph's built-ins.
	CipherProcessing *CipherReferenceProcessing
	// XMLLimits bounds decrypted XML. Zero uses document defaults, and the
	// byte limit is capped by the selected plaintext budget.
	XMLLimits document.Limits
}

// OAEPParameters selects the exact RSA-OAEP algorithm, hashes and label to emit
// and accept. Parameters are explicit except for RSAOAEP10's fixed MGF.
// Omitted XML digest or MGF parameters mean SHA-1 and require the caller to select
// the corresponding SHA-1 hash. Received parameters never broaden policy.
// SHA-1, RIPEMD-160 and RSAOAEP10 require AllowLegacy and are rejected when crypto/fips140
// is enabled.
type OAEPParameters struct {
	// Algorithm selects RSAOAEP (default) or the legacy RSAOAEP10 URI.
	Algorithm string
	// Hash selects the digest; zero uses SHA-256. RIPEMD-160 needs an explicit
	// SHA-based MGFHash for RSAOAEP.
	Hash crypto.Hash
	// MGFHash selects the MGF1 hash; zero uses Hash for RSAOAEP and SHA-1 for
	// RSAOAEP10. RSAOAEP10 rejects an explicit hash other than SHA-1.
	MGFHash crypto.Hash
	// AllowLegacy explicitly permits SHA-1, RIPEMD-160 and the RSAOAEP10 URI. It does not
	// change the selected parameters or permit alternative values on decryption.
	AllowLegacy bool
	// Label is the PSource byte string encoded in OAEPparams, bounded to 1024 bytes.
	// It must match the caller's expected value on decryption; it is not sender identity.
	Label []byte
}

// SymmetricOptions selects a direct application-supplied data key. Its size must
// match Data.DataAlgorithm. The API generates and accepts no EncryptedKey and
// resolves no key from XML. CBC requires Data.AllowLegacy and provides no
// authentication.
type SymmetricOptions struct {
	// Data selects the exact data cipher and plaintext budget.
	Data CipherOptions
	// KeyName supplies an optional untrusted KeyInfo hint, bounded to 1024 bytes.
	// When configured, decryption requires the same name. Empty requires no KeyInfo.
	KeyName string
}

// KeyWrapOptions selects the data cipher and the algorithm of an explicit
// key-encryption key. AES wrapping requires 16, 24 or 32 key bytes as selected by
// KeyAlgorithm; neither XML nor key length selects the algorithm. Zero options
// use AES256GCM and AES256KeyWrap. TripleDESKeyWrap requires a 24-byte wrapping
// key, TripleDESCBC data and Data.AllowLegacy.
type KeyWrapOptions struct {
	// Data selects the exact data cipher and plaintext budget.
	Data CipherOptions
	// KeyAlgorithm defaults to AES256KeyWrap. The supplied key-encryption key
	// must match this algorithm's size; its length does not select the algorithm.
	KeyAlgorithm string
}
