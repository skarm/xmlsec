package keys

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"io"

	"github.com/skarm/xmlsec/internal/der"
	"github.com/skarm/xmlsec/internal/nilcheck"
	"github.com/skarm/xmlsec/internal/streamio"
)

// Complete ASN.1 identifiers used by key-container framing and BER normalization.
// Constructed [0] wraps explicit content; primitive [0] holds encrypted octets.
const (
	encodedSequenceTag          = 0x30
	encodedContext0Tag          = 0xa0
	encodedPrimitiveContext0Tag = 0x80
)

const (
	// Hard byte caps for optional PKCS#12 bag attributes.
	maximumFriendlyNameBytes = 512
	maximumLocalKeyIDBytes   = 64
)

// PKCS#12 wire roles shared by strict parsing, BER wrappers and export.
const (
	// The supported PFX version is the encoded INTEGER 3.
	pkcs12Version     = 3
	pfxRequiredFields = 3 // MacData is mandatory in the supported profile.
	// EncryptedData without unprotected attributes has encoded version 0.
	pkcs12EncryptedDataVersion = 0
	// EncryptedContentInfo contains its content type, encryption algorithm and ciphertext.
	encryptedContentInfoFields = 3
	safeBagMaximumFields       = 3 // Two required fields and optional bag attributes.
)

const (
	// AuthenticatedSafe has two ContentInfo values. Its encrypted certificate
	// ContentInfo holds the deepest structure and more values than the fixed
	// PFX and key SafeContents, for either MAC format.
	pkcs12AuthenticatedSafeDepth = 11
	pkcs12AuthenticatedSafeNodes = 28
	// Certificate SafeContents has its SEQUENCE and the leaf's localKeyId
	// attribute, plus each SafeBag and its wrapped CertBag.
	pkcs12CertificateSafeFixedNodes = 6
	pkcs12NodesPerCertificateBag    = 7
)

// PKCS12Identity contains caller-owned mutable objects from a password-authenticated
// container. Certificate and PrivateKey match by SubjectPublicKeyInfo.
// ExtraCertificates is unordered untrusted evidence. The container MAC establishes
// password integrity without establishing sender identity or certificate trust.
type PKCS12Identity struct {
	// PrivateKey is the parsed signing key owned by the caller.
	PrivateKey crypto.Signer
	// Certificate is the owned certificate whose public key matches PrivateKey.
	Certificate *x509.Certificate
	// ExtraCertificates contains unordered, untrusted certificates from the container.
	ExtraCertificates []*x509.Certificate
}

// PKCS12ParseOptions enables selected container encodings and identity selection.
// The zero value requires the strict flat DER profile. Container authentication
// precedes bag processing for every identity.
type PKCS12ParseOptions struct {
	// AllowLegacyPBE permits authenticated import of old SHA-1/DES and
	// SHA-1/3DES protected contents outside FIPS mode. Export is unchanged.
	AllowLegacyPBE bool
	// AllowLegacy permits import-only HMAC-SHA-1 PBKDF2 and traditional SHA-1
	// container MACs. RFC 9879 PBMAC1 rejects SHA-1. FIPS rejects SHA-1 and scrypt.
	AllowLegacy bool
	// AllowNonDefaultMACKeyLength permits RFC 9879 PBMAC1 keys of 16..64 bytes
	// whose size differs from the MAC output. Zero requires the MAC output size.
	// Export always uses the MAC output size. Keys shorter than 16 bytes are rejected.
	AllowNonDefaultMACKeyLength bool
	// AllowBER enables indefinite container/ContentInfo/SafeBag wrappers and
	// constructed OCTET STRING payloads. Keys, algorithms and attributes retain
	// their strict DER rules. MAC parameters keep primitive/structure checks;
	// the explicit PBMAC1 outer DEFAULT 1 placeholder in RFC 9879 vectors is
	// tolerated independently of this option. Original MAC input stays unchanged.
	AllowBER bool
	// AllowNestedSafeContents enables bounded recursive safeContentsBag values.
	AllowNestedSafeContents bool
	// CertificateSHA256 selects one exact certificate when parsing one identity.
	// Zero requires exactly one identity. Local names never select a key.
	CertificateSHA256 [sha256.Size]byte
}

// PKCS12Options selects encryption and integrity for one DER PKCS#12 identity.
// Both integrity modes require a MAC and independently generated salts. Export
// rejects RC2, 3DES, SHA-1, BER and containers without a MAC. Password bytes must be
// UTF-8 and nonempty; only import accepts an empty password.
type PKCS12Options struct {
	// Encryption selects the private-key encryption parameters. Zero fields select
	// defaults.
	Encryption EncryptionOptions
	// ClassicMAC selects RFC 7292 SHA-2 integrity and requires a BMP-only password.
	// False selects RFC 9879 PBMAC1 with UTF-8 passwords.
	ClassicMAC bool
	// PBMAC1 selects integrity algorithms independently of bag encryption.
	// Its zero value derives both PBMAC1 hashes from Encryption.Hash. It must
	// remain zero with ClassicMAC.
	PBMAC1 PBMAC1Options
}

// PBMAC1Options selects the RFC 9879 MAC and its key derivation function.
type PBMAC1Options struct {
	// Hash selects the HMAC digest. PBMAC1 supports SHA-2 (256, 384, 512)
	// and SHA-3 (224, 256, 384, 512). Zero selects Encryption.Hash.
	Hash crypto.Hash
	// PBKDF2Hash selects the PBKDF2 PRF independently of the HMAC digest.
	// It accepts the same algorithms and uses Encryption.Iterations. When
	// Scrypt is nil, zero selects Encryption.Hash.
	PBKDF2Hash crypto.Hash
	// Scrypt selects the RFC 7914 KDF. It cannot be combined with PBKDF2Hash
	// and is unavailable when Go's FIPS mode is enabled.
	Scrypt *ScryptOptions
}

// ScryptOptions configures the RFC 7914 cost, block size and parallelization.
// Zero fields select N=32768, R=8 and P=1. The memory and aggregate work limits
// also apply to this KDF. PKCS#12 bag encryption continues to use PBES2
// with PBKDF2.
type ScryptOptions struct {
	N int
	R int
	P int
}

// ParsePKCS12 imports exactly one identity from the strict flat DER profile.
// It authenticates the mandatory password MAC before decryption, enforces
// aggregate KDF work, and performs no certificate trust processing or I/O.
func ParsePKCS12(ctx context.Context, data, password []byte, limits Limits) (*PKCS12Identity, error) {
	return ParsePKCS12WithOptions(ctx, data, password, PKCS12ParseOptions{}, limits)
}

// ParsePKCS12WithOptions imports one identity using an explicit container-form
// policy and optional exact certificate digest. Every bag and identity must be
// valid, including unselected keys; no partial success is returned on error.
func ParsePKCS12WithOptions(ctx context.Context, data, password []byte, options PKCS12ParseOptions, limits Limits) (*PKCS12Identity, error) {
	items, err := parsePKCS12Identities(ctx, data, password, options, limits)
	if err != nil {
		return nil, err
	}

	if options.CertificateSHA256 == [sha256.Size]byte{} {
		if len(items) != 1 {
			return nil, ErrFormat
		}

		return items[0], nil
	}

	for _, item := range items {
		if sha256.Sum256(item.Certificate.Raw) == options.CertificateSHA256 {
			return item, nil
		}
	}

	return nil, ErrFormat
}

// ParsePKCS12Identities imports every unambiguously bound private-key/certificate
// pair in bag order. It never chooses a wire-named identity or grants PKIX trust.
// CertificateSHA256 must be zero; use ParsePKCS12WithOptions for exact selection.
// Certificate objects are owned by this result and can be shared between its
// identities' ExtraCertificates. Callers must coordinate mutation within it.
// Password bytes are UTF-8; classic MAC uses BMP with a terminal zero pair.
// Unsupported bags/attributes, duplicate keys/certificates, conflicting IDs and
// unmatched/ambiguous keys fail the entire operation. Output remains DER-only.
func ParsePKCS12Identities(ctx context.Context, data, password []byte, options PKCS12ParseOptions, limits Limits) ([]*PKCS12Identity, error) {
	if options.CertificateSHA256 != [sha256.Size]byte{} {
		return nil, ErrPolicy
	}

	return parsePKCS12Identities(ctx, data, password, options, limits)
}

// MarshalPKCS12 exports one private key, its matching certificate and optional
// additional certificates to a password-authenticated DER PFX. It encrypts both
// certificate SafeContents and the PKCS#8 key with separate PBES2 salts/IVs;
// the MAC is mandatory. Zero options use RFC 9879 PBMAC1. ClassicMAC explicitly
// selects RFC 7292 SHA-2 integrity for older readers. Certificate objects are
// parsed from their Raw DER, ownership is copied and no trust is inferred.
// Password must be nonempty UTF-8. It performs no file/network I/O.
func MarshalPKCS12(ctx context.Context, identity PKCS12Identity, password []byte, options PKCS12Options, limits Limits) ([]byte, error) {
	parts, err := preparePKCS12(ctx, identity, password, options, limits)
	if err != nil {
		return nil, err
	}

	return parts.bytes(ctx)
}

// WritePKCS12 exports a password-authenticated PFX directly to dst. It retains
// certificate snapshots and ciphertext but does not build a complete PFX or
// repeated nested DER buffers. Limits and KDF work are checked before output.
// The destination stays open and may contain partial output on error.
func WritePKCS12(ctx context.Context, dst io.Writer, identity PKCS12Identity, password []byte, options PKCS12Options, limits Limits) (int64, error) {
	if nilcheck.IsNil(dst) {
		return 0, ErrPolicy
	}

	parts, err := preparePKCS12(ctx, identity, password, options, limits)
	if err != nil {
		return 0, err
	}

	return parts.write(ctx, dst)
}

func parsePKCS12Identities(ctx context.Context, data, password []byte, options PKCS12ParseOptions, limits Limits) ([]*PKCS12Identity, error) {
	state, err := newPasswordState(ctx, password, limits)
	if err != nil {
		return nil, err
	}
	defer state.close()

	state.legacyPBE = options.AllowLegacyPBE
	state.allowLegacy = options.AllowLegacy
	state.allowNonDefaultMACKeyLength = options.AllowNonDefaultMACKeyLength

	if !validPKCS12Password(state.password) {
		return nil, ErrPolicy
	}

	if len(data) > state.limits.MaxInputBytes || len(data) > state.limits.MaxContainerBytes {
		return nil, ErrLimit
	}

	// The container is borrowed for this call. Keys are decoded into independent
	// objects, and certificates get their own DER before plaintext is cleared.
	encoded := data
	if options.AllowBER {
		encoded, err = normalizePKCS12BER(state, data, pfxForm)
		if err != nil {
			return nil, err
		}
		defer clear(encoded)
	}

	v, err := readDER(encoded, state.limits.MaxContainerBytes, state.limits)
	if err != nil {
		return nil, err
	}

	f, err := der.Sequence(v, pfxRequiredFields, pfxRequiredFields) // MacData is mandatory in this profile.
	if err != nil {
		return nil, ErrFormat
	}

	version, err := integer(f[0])
	if err != nil || version != pkcs12Version {
		return nil, ErrFormat
	}

	oid, authSafe, err := contentInfo(f[1])
	if err != nil || !oid.Equal(oidData()) || !der.Is(authSafe, asn1.ClassUniversal, asn1.TagOctetString, false) {
		return nil, ErrFormat
	}

	if err := verifyPKCS12MAC(state, f[2], authSafe.Bytes); err != nil {
		return nil, err
	}

	return parseAuthenticatedSafe(state, authSafe.Bytes, options, nil)
}

func parseAuthenticatedSafe(state *passwordState, authenticated []byte, options PKCS12ParseOptions, archive *archiveState) ([]*PKCS12Identity, error) {
	var err error
	if options.AllowBER {
		authenticated, err = normalizePKCS12BER(state, authenticated, authenticatedForm)
		if err != nil {
			return nil, err
		}
		defer clear(authenticated)
	}

	v, err := readDER(authenticated, state.limits.MaxContainerBytes, state.limits)
	if err != nil {
		return nil, err
	}

	infos, err := der.Sequence(v, 1, state.limits.MaxContentInfos)
	if err != nil {
		return nil, derError(err)
	}

	parser := identityParser{state: state, options: options, archive: archive}

	if err := parser.contentInfos(infos); err != nil {
		return nil, err
	}

	if archive != nil && len(parser.keys) == 0 && len(parser.certs) == 0 {
		for _, bag := range archive.result.Bags {
			if bag.CRL != nil || len(bag.SecretDER) > 0 {
				return nil, state.ctx.Err()
			}
		}
	}

	if len(parser.keys) == 0 || len(parser.certs) == 0 {
		return nil, ErrFormat
	}

	identities, err := parser.identities()
	if err != nil {
		return nil, err
	}

	if err := state.ctx.Err(); err != nil {
		return nil, err
	}

	return identities, nil
}

func contentInfo(v asn1.RawValue) (asn1.ObjectIdentifier, asn1.RawValue, error) {
	const contentInfoFields = 2 // content type OID and explicit content

	f, err := der.Sequence(v, contentInfoFields, contentInfoFields)
	if err != nil {
		return nil, asn1.RawValue{}, ErrFormat
	}

	var oid asn1.ObjectIdentifier
	if !der.Is(f[0], asn1.ClassUniversal, asn1.TagOID, false) || der.Decode(f[0], &oid) != nil {
		return nil, asn1.RawValue{}, ErrFormat
	}

	content, err := der.Explicit(f[1], 0)
	if err != nil {
		return nil, asn1.RawValue{}, ErrFormat
	}

	return oid, content, nil
}

func decryptSafeContents(state *passwordState, v asn1.RawValue) ([]byte, error) {
	const encryptedDataFields = 2 // version and encryptedContentInfo

	f, err := der.Sequence(v, encryptedDataFields, encryptedDataFields)
	if err != nil {
		return nil, ErrFormat
	}

	version, err := integer(f[0])
	if err != nil || version != pkcs12EncryptedDataVersion {
		return nil, ErrFormat
	}

	info, err := der.Sequence(f[1], encryptedContentInfoFields, encryptedContentInfoFields)
	if err != nil || !der.OIDEqual(info[0], oidData()) || !der.Is(info[2], asn1.ClassContextSpecific, 0, false) {
		return nil, ErrFormat
	}

	return decryptPBES2(state, info[1], info[2].Bytes, state.limits.MaxContainerBytes)
}

type identityParser struct {
	archive *archiveState
	state   *passwordState
	options PKCS12ParseOptions
	keys    []privateBag
	certs   []*x509.Certificate
	certIDs [][]byte
	bags    int
	depth   int
}

func (p *identityParser) contentInfos(infos []asn1.RawValue) error {
	for _, info := range infos {
		oid, content, err := contentInfo(info)
		if err != nil {
			return err
		}

		switch {
		case oid.Equal(oidData()):
			if !der.Is(content, asn1.ClassUniversal, asn1.TagOctetString, false) {
				return ErrFormat
			}

			if err := p.safeContents(content.Bytes); err != nil {
				return err
			}
		case oid.Equal(oidEnvelope()):
			if p.archive == nil || p.archive.options.Recipient == nil {
				return ErrPolicy
			}

			if err := p.enveloped(info.FullBytes); err != nil {
				return err
			}
		case oid.Equal(oidEncryptedData()):
			plain, err := decryptSafeContents(p.state, content)
			if err != nil {
				return err
			}

			err = p.safeContents(plain)
			clear(plain[:cap(plain)])

			if err != nil {
				return err
			}
		default:
			return ErrPolicy
		}
	}

	return nil
}

func (p *identityParser) identities() ([]*PKCS12Identity, error) {
	output := make([]*PKCS12Identity, 0, len(p.keys))
	for _, bag := range p.keys {
		if err := p.state.ctx.Err(); err != nil {
			return nil, err
		}

		item, err := matchIdentity(bag.key, p.certs, bag.id, p.certIDs)
		if err != nil {
			return nil, err
		}

		output = append(output, item)
	}

	return output, nil
}

func (p *identityParser) safeContents(raw []byte) error {
	if err := p.state.ctx.Err(); err != nil {
		return err
	}

	p.depth++
	defer func() { p.depth-- }()

	if p.depth > p.state.limits.MaxASN1Depth {
		return ErrLimit
	}

	if p.options.AllowBER {
		normalized, err := normalizePKCS12BER(p.state, raw, safeContentsForm)
		if err != nil {
			return err
		}
		defer clear(normalized)

		raw = normalized
	}

	v, err := readDER(raw, p.state.limits.MaxContainerBytes, p.state.limits)
	if err != nil {
		return err
	}

	bags, err := der.Sequence(v, 0, p.state.limits.MaxBags)
	if err != nil {
		return derError(err)
	}

	if len(bags) > p.state.limits.MaxBags-p.bags {
		return ErrLimit
	}

	p.bags += len(bags)
	for _, bag := range bags {
		if err := p.parseSafeBag(bag); err != nil {
			return err
		}
	}

	return p.state.ctx.Err()
}

func (p *identityParser) parseSafeBag(bag asn1.RawValue) error {
	const certificateBagFields = 2 // certificate type OID and explicit value

	f, err := der.Sequence(bag, 2, safeBagMaximumFields)
	if err != nil {
		return ErrFormat
	}

	value, err := der.Explicit(f[1], 0)
	if err != nil {
		return ErrFormat
	}

	var id []byte

	if p.archive != nil {
		var handled bool

		id, handled, err = p.archive.readBag(f, value, p.state.limits)
		if err != nil || handled {
			return err
		}
	} else if len(f) == safeBagMaximumFields {
		id, err = bagID(f[2])
		if err != nil {
			return err
		}
	}

	switch {
	case der.OIDEqual(f[0], oidShroudedKeyBag()), der.OIDEqual(f[0], oidKeyBag()):
		return p.privateBag(value, id, der.OIDEqual(f[0], oidShroudedKeyBag()))
	case der.OIDEqual(f[0], oidSafeContentsBag()):
		if !p.options.AllowNestedSafeContents {
			return ErrPolicy
		}

		return p.safeContents(value.FullBytes)
	case der.OIDEqual(f[0], oidCertBag()):
		if len(p.certs) >= p.state.limits.MaxCertificates {
			return ErrLimit
		}

		cert, err := der.Sequence(value, certificateBagFields, certificateBagFields)
		if err != nil || !der.OIDEqual(cert[0], oidX509Cert()) {
			return ErrFormat
		}

		data, err := der.Explicit(cert[1], 0)
		if err != nil || !der.Is(data, asn1.ClassUniversal, asn1.TagOctetString, false) {
			return ErrFormat
		}

		c, err := ParseCertificate(data.Bytes, p.state.limits)
		if err != nil {
			return err
		}

		if !bytes.Equal(c.Raw, data.Bytes) {
			return ErrFormat
		}

		for _, prior := range p.certs {
			if bytes.Equal(prior.Raw, c.Raw) {
				return ErrFormat
			}
		}

		p.certs = append(p.certs, c)
		p.certIDs = append(p.certIDs, id)
	default:
		return ErrPolicy
	}

	return nil
}

func (p *identityParser) privateBag(value asn1.RawValue, id []byte, shrouded bool) error {
	var (
		err error
		key crypto.Signer
	)
	if shrouded {
		key, err = decryptPrivateInfo(p.state, value.FullBytes)
	} else {
		key, err = parseDecryptedPrivate(p.state, value.FullBytes)
	}

	if err != nil {
		return err
	}

	public, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		return ErrFormat
	}

	for _, prior := range p.keys {
		if bytes.Equal(public, prior.public) || len(id) > 0 && bytes.Equal(id, prior.id) {
			return ErrFormat
		}
	}

	p.keys = append(p.keys, privateBag{key: key, id: id, public: public})

	return nil
}

type privateBag struct {
	key    crypto.Signer
	id     []byte
	public []byte
}

func oidData() asn1.ObjectIdentifier { return asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1} }

func oidEncryptedData() asn1.ObjectIdentifier {
	return asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 6}
}

func oidShroudedKeyBag() asn1.ObjectIdentifier {
	return asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 10, 1, 2}
}

func oidCertBag() asn1.ObjectIdentifier {
	return asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 10, 1, 3}
}

func oidX509Cert() asn1.ObjectIdentifier {
	return asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 22, 1}
}

func oidLocalKeyID() asn1.ObjectIdentifier { return asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 21} }

func oidKeyBag() asn1.ObjectIdentifier {
	return asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 10, 1, 1}
}

func oidFriendlyName() asn1.ObjectIdentifier {
	return asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 20}
}

func bagID(attributes asn1.RawValue) ([]byte, error) {
	// The supported bag metadata has localKeyId/friendlyName, each single-valued.
	const (
		maximumBagAttributes = 2
		bagAttributeFields   = 2
		bagAttributeValues   = 1
	)

	// BMPString excludes UTF-16 surrogate code points.
	const (
		bmpSurrogateFirst = 0xd800
		bmpSurrogateLast  = 0xdfff
	)

	fields, err := der.SetFields(attributes, asn1.ClassUniversal, asn1.TagSet, maximumBagAttributes)
	if err != nil {
		return nil, ErrFormat
	}

	var id []byte

	nameSeen, idSeen := false, false

	for _, attr := range fields {
		f, err := der.Sequence(attr, bagAttributeFields, bagAttributeFields)
		if err != nil {
			return nil, ErrFormat
		}

		values, err := der.SetFields(f[1], asn1.ClassUniversal, asn1.TagSet, bagAttributeValues)
		if err != nil || len(values) != bagAttributeValues {
			return nil, ErrFormat
		}

		value := values[0]

		switch {
		case der.OIDEqual(f[0], oidLocalKeyID()):
			if idSeen || !der.Is(value, asn1.ClassUniversal, asn1.TagOctetString, false) || len(value.Bytes) == 0 || len(value.Bytes) > maximumLocalKeyIDBytes {
				return nil, ErrFormat
			}

			idSeen = true
			id = bytes.Clone(value.Bytes)
		case der.OIDEqual(f[0], oidFriendlyName()):
			if nameSeen || !der.Is(value, asn1.ClassUniversal, asn1.TagBMPString, false) || len(value.Bytes) > maximumFriendlyNameBytes || len(value.Bytes)%bmpCodeUnitBytes != 0 {
				return nil, ErrFormat
			}

			for i := 0; i < len(value.Bytes); i += bmpCodeUnitBytes {
				r := uint16(value.Bytes[i])<<bitsPerOctet | uint16(value.Bytes[i+1])
				if r >= bmpSurrogateFirst && r <= bmpSurrogateLast {
					return nil, ErrFormat
				}
			}

			nameSeen = true
		default:
			return nil, ErrPolicy
		}
	}

	return id, nil
}

func matchIdentity(key crypto.Signer, certs []*x509.Certificate, keyID []byte, certIDs [][]byte) (*PKCS12Identity, error) {
	public, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		return nil, ErrFormat
	}

	out := &PKCS12Identity{PrivateKey: key}

	for i, c := range certs {
		certificatePublic, err := x509.MarshalPKIXPublicKey(c.PublicKey)
		if err != nil {
			return nil, ErrFormat
		}

		matches := bytes.Equal(public, certificatePublic)

		idMatches := len(keyID) > 0 && len(certIDs[i]) > 0 && bytes.Equal(keyID, certIDs[i])
		if idMatches && !matches {
			return nil, ErrFormat
		}

		if matches {
			if out.Certificate != nil || len(keyID) > 0 && len(certIDs[i]) > 0 && !idMatches {
				return nil, ErrFormat
			}

			out.Certificate = c
		} else {
			out.ExtraCertificates = append(out.ExtraCertificates, c)
		}
	}

	if out.Certificate == nil {
		return nil, ErrFormat
	}

	return out, nil
}

func dataInfo(contents []byte) []byte {
	return der.Seq(der.OID(oidData()), der.Ctx(0, der.Octets(contents)))
}

func safeBag(oid asn1.ObjectIdentifier, value, attributes []byte) []byte {
	parts := [][]byte{der.OID(oid), der.Ctx(0, value)}
	if attributes != nil {
		parts = append(parts, attributes)
	}

	return der.Seq(parts...)
}

func preparePKCS12(ctx context.Context, identity PKCS12Identity, password []byte, options PKCS12Options, limits Limits) (derParts, error) {
	if len(password) == 0 {
		return nil, ErrPolicy
	}

	var err error

	options.Encryption, err = normalizeEncryption(options.Encryption)
	if err != nil {
		return nil, err
	}

	options.PBMAC1, err = normalizePBMAC1(options)
	if err != nil {
		return nil, err
	}

	state, err := newPasswordState(ctx, password, limits)
	if err != nil {
		return nil, err
	}
	defer state.close()

	if !validPKCS12Password(state.password) {
		return nil, ErrPolicy
	}

	if options.ClassicMAC {
		bmp, err := bmpPassword(state.password)
		clear(bmp)

		if err != nil {
			return nil, err
		}
	}

	if identity.Certificate == nil {
		return nil, ErrPolicy
	}

	if !pkcs12ExportFits(1+len(identity.ExtraCertificates), state.limits) {
		return nil, ErrLimit
	}

	private, key, err := privateEncoding(identity.PrivateKey, state.limits)
	if err != nil {
		return nil, err
	}
	defer clear(private)

	certs := make([]*x509.Certificate, 0, 1+len(identity.ExtraCertificates))
	seen := make(map[[sha256.Size]byte]struct{})
	totalBytes := len(private)
	certificateLimits := state.limits
	certificateLimits.MaxInputBytes = state.limits.MaxCertificateBytes

	for _, c := range append([]*x509.Certificate{identity.Certificate}, identity.ExtraCertificates...) {
		if c == nil {
			return nil, ErrPolicy
		}

		if len(c.Raw) > state.limits.MaxContainerBytes-totalBytes {
			return nil, ErrLimit
		}

		totalBytes += len(c.Raw)

		parsed, err := ParseCertificate(c.Raw, certificateLimits)
		if err != nil {
			return nil, err
		}

		fingerprint := sha256.Sum256(parsed.Raw)

		if _, exists := seen[fingerprint]; exists {
			return nil, ErrFormat
		}

		seen[fingerprint] = struct{}{}

		certs = append(certs, parsed)
	}

	matched, err := matchIdentity(key, certs, nil, make([][]byte, len(certs)))
	if err != nil || matched.Certificate != certs[0] {
		return nil, ErrFormat
	}

	id := sha256.Sum256(certs[0].Raw)
	attributes := der.Set(der.Seq(der.OID(oidLocalKeyID()), der.Set(der.Octets(id[:]))))

	var certBags []derParts

	for i, c := range certs {
		var attrs []byte
		if i == 0 {
			attrs = attributes
		}

		value := frameDER(encodedSequenceTag, derParts{der.OID(oidX509Cert())}, frameDER(encodedContext0Tag, frameDER(asn1.TagOctetString, derParts{c.Raw})))
		certBags = append(certBags, frameDER(encodedSequenceTag, derParts{der.OID(oidCertBag())}, frameDER(encodedContext0Tag, value), derParts{attrs}))
	}

	certContents := frameDER(encodedSequenceTag, certBags...)

	certAlg, certCipher, err := encryptPBES2Parts(state, certContents, options.Encryption)
	if err != nil {
		return nil, err
	}

	certInfo := frameDER(encodedSequenceTag, derParts{der.OID(oidEncryptedData())}, frameDER(encodedContext0Tag, frameDER(encodedSequenceTag, derParts{der.Int(pkcs12EncryptedDataVersion)}, frameDER(encodedSequenceTag, derParts{der.OID(oidData()), certAlg}, frameDER(encodedPrimitiveContext0Tag, derParts{certCipher})))))

	keyAlg, keyCipher, err := encryptPBES2(state, private, options.Encryption)
	if err != nil {
		return nil, err
	}

	keyInfo := frameDER(encodedSequenceTag, derParts{keyAlg}, frameDER(asn1.TagOctetString, derParts{keyCipher}))
	keyBag := frameDER(encodedSequenceTag, derParts{der.OID(oidShroudedKeyBag())}, frameDER(encodedContext0Tag, keyInfo), derParts{attributes})
	keyContents := frameDER(encodedSequenceTag, keyBag)
	keyContentInfo := frameDER(encodedSequenceTag, derParts{der.OID(oidData())}, frameDER(encodedContext0Tag, frameDER(asn1.TagOctetString, keyContents)))
	authSafe := frameDER(encodedSequenceTag, certInfo, keyContentInfo)

	mac, err := encodePKCS12MACParts(state, authSafe, options)
	if err != nil {
		return nil, err
	}

	out := frameDER(encodedSequenceTag, derParts{der.Int(pkcs12Version)}, frameDER(encodedSequenceTag, derParts{der.OID(oidData())}, frameDER(encodedContext0Tag, frameDER(asn1.TagOctetString, authSafe))), derParts{mac})
	if out.size() > state.limits.MaxContainerBytes {
		return nil, ErrLimit
	}

	if err := state.ctx.Err(); err != nil {
		return nil, err
	}

	return out, nil
}

func pkcs12ExportFits(certificates int, limits Limits) bool {
	return certificates <= limits.MaxCertificates && certificates < limits.MaxBags && limits.MaxContentInfos >= 2 &&
		limits.MaxASN1Depth >= pkcs12AuthenticatedSafeDepth && limits.MaxASN1Nodes >= pkcs12AuthenticatedSafeNodes &&
		certificates <= (limits.MaxASN1Nodes-pkcs12CertificateSafeFixedNodes)/pkcs12NodesPerCertificateBag
}

// derParts holds a small list of DER headers and borrowed payload segments.
// It is operation-local; only complete returned byte slices own a flat encoding.
type derParts [][]byte

func (p derParts) size() int {
	length := 0
	for _, part := range p {
		length += len(part)
	}

	return length
}

func (p derParts) write(ctx context.Context, dst io.Writer) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}

	if buffer, ok := dst.(*bytes.Buffer); ok {
		buffer.Grow(p.size())
	}

	writer := &streamio.Writer{Context: ctx, Target: dst, Limit: int64(p.size()), LimitError: ErrLimit}
	for _, part := range p {
		for len(part) > 0 {
			chunk := part[:min(len(part), exportChunkBytes)]
			if _, err := writer.Write(chunk); err != nil {
				return writer.Written, errors.Join(err, ctx.Err())
			}

			part = part[len(chunk):]
		}
	}

	return writer.Written, ctx.Err()
}

func (p derParts) bytes(ctx context.Context) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	output := bytes.NewBuffer(make([]byte, 0, p.size()))
	if _, err := p.write(ctx, output); err != nil {
		return nil, err
	}

	return output.Bytes(), nil
}

func frameDER(tag byte, values ...derParts) derParts {
	var parts derParts
	for _, value := range values {
		parts = append(parts, value...)
	}

	return append(derParts{der.Header(tag, parts.size())}, parts...)
}
