// Package xmlenc implements bounded XML Encryption 1.1 envelopes.
// AES-GCM authenticates ciphertext; explicit legacy CBC provides confidentiality
// without authentication. Callers choose the data algorithm, key transport and
// key material; received XML does not select another algorithm or initiate
// implicit I/O.
//
// # Keys and algorithms
//
// [CipherOptions] and [RSAOptions] default to AES-256-GCM. The RSA APIs default
// to RSA-OAEP with SHA-256 for both OAEP and MGF1. Use [RSAOptions.OAEP] to
// select supported hashes and a bounded OAEP label. [OAEPParameters.AllowLegacy]
// permits SHA-1, RIPEMD-160 with SHA-based MGF and the XMLENC 1.0 URI. It never
// changes the selected parameters or permits wire-driven algorithm negotiation.
// Legacy OAEP is rejected with crypto/fips140 enabled; this is not a claim that
// the entire XMLENC profile can execute in FIPS-only mode.
// KeyWrap APIs use an application-supplied RFC 3394 AES key-encryption key
// or explicitly permitted RFC 3217 TripleDES wrapping of a TripleDES data key.
// [WrapAESKey] and [UnwrapAESKey] also support explicitly agreed integrity
// registers in raw operations. These options never change XML defaults.
// [WrapAESKeyWithPadding] and [UnwrapAESKeyWithPadding] implement raw RFC 5649
// key wrapping for up to 64 KiB of key material. XML operations reject the
// reserved padded identifiers in XML Encryption 1.1 Appendix A.1.
// WithKey APIs use a direct symmetric data key and emit no
// EncryptedKey. Direct-key callers must manage distribution and the per-key
// encryption bound documented by [EncryptBytesWithKey].
// ECDH-ES APIs use an explicitly supplied recipient and ConcatKDF, with P-256
// mandatory and P-384/P-521 also supported. Agreement derives wrapping material;
// it does not authenticate the sender. [DeriveConcatKey] also exposes bounded
// standalone derivation with XMLENC padding-count-prefixed bitstring fields.
//
// # Select what to encrypt
//
// Bytes APIs preserve arbitrary bytes and can explicitly label pre-encoded EXI
// with [CipherOptions.OctetStreamType]. EXI mode checks the header's distinguishing
// bits and preserves the stream verbatim. The application supplies the EXI codec.
// Document APIs encrypt the complete root
// element, excluding document-level comments and processing instructions.
// [EncryptElement] replaces one selected element; [EncryptContent] replaces all
// children of the selected parent while leaving that parent's attributes
// visible. Element and Content plaintext uses UTF-8/NFC; non-NFC serialization
// is rejected without normalization. NFC validation accepts normalized long
// combining sequences without inserting joiners or changing the encrypted
// plaintext.
//
// [NewFragmentEntities] pins internal entity declarations for a contextual
// fragment. External entity resolution remains disabled.
// GCM decryption authenticates before parsing restored XML. Legacy CBC checks
// its padding but has no message authentication; a successful CBC decrypt does
// not establish integrity. No plaintext is returned on a reported failure.
// Element and Content replacement returns a new complete snapshot
// and its exact handles. Other encrypted siblings remain untouched; recursive
// decryption is not performed.
//
// # External ciphertext and trust
//
// [ExternalizeCiphertext] returns a new envelope and owned ciphertext for the
// application to store. Reading CipherReference requires [DecryptOptions.External]
// with an exact absolute URI and a bounded [CipherResolver]. The resolver returns
// raw bytes or Base64 by default. [CipherReferenceProcessing] permits additional
// bounded transform chains. XPath, XPath Filter 2 and XSLT require approval of
// each exact program before resolving ciphertext.
// The strict entry points keep wrapped keys inline. Explicit key-graph entry
// points additionally support nested, retrieved, derived and external key
// relationships under [KeyGraphOptions]. External key resources and ciphertext
// have separate permissions. References and key names grant no I/O permission
// or trust. Resolvers and readers must honor cancellation. Password-derived keys
// require [PBKDF2Parameters] and a directly bound application password.
// [ECDHOptions.PBKDF2] can also derive a wrapping key from the ECDH shared secret.
// [DHOptions] selects finite-field parameters pinned by the recipient's key.
// Derivation can use ConcatKDF, PBKDF2 or the XML Encryption legacy KDF.
// Finite-field DH is disabled in Go FIPS mode.
//
// GCM authentication does not establish sender identity or signature coverage;
// anyone with a recipient's public key can create an RSA-transport envelope.
// Legacy CBC ciphers require [CipherOptions.AllowLegacy] or
// [RSAOptions.AllowLegacy] and are denied in FIPS mode. Before decryption,
// establish ciphertext integrity with a protocol that binds integrity to the
// encryption key. Keep CBC and GCM keys separate. Equal error strings and
// dummy-key processing do not prove resistance to decryption oracles. Legacy
// permission preserves the caller's algorithm choices and the GCM default.
// RSA PKCS#1 v1.5 transport requires [RSAOptions.KeyTransportAlgorithm] set to
// [RSA15] and [RSAOptions.AllowLegacy] set to true. FIPS mode and a non-nil
// [RSAOptions.OAEP] field prevent this transport. Decryptors
// receive rsa.PKCS1v15DecryptOptions with SessionKeyLen for implicit rejection.
// Applications must authenticate ciphertext before invoking this legacy path.
//
// # Storage requirements
//
// Encryption and decryption require a complete bounded message. GCM plaintext
// is returned only after tag verification. Unknown-length external ciphertext
// is collected in chunks and joined; the chunks and contiguous buffer coexist
// temporarily. XML operations retain complete source and result trees;
// reader/writer wrappers would not make this cryptographic core incremental.
package xmlenc
