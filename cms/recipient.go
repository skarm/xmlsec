package cms

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math/big"

	"github.com/skarm/xmlsec/internal/der"
	"github.com/skarm/xmlsec/internal/nilcheck"
	"github.com/skarm/xmlsec/internal/signature"
	"github.com/skarm/xmlsec/internal/x509cert"
	"github.com/skarm/xmlsec/internal/x509name"
)

// ErrDecryption reports a failed key recovery or content decryption. Keep
// decryption and its results private when processing content from other parties.
var ErrDecryption = errors.New("CMS decryption failed")

const (
	keyTransportIssuerVersion    = 0
	keyTransportSKIVersion       = 2
	keyTransportRecipientFields  = 4
	recipientIssuerSerialFields  = 2
	maximumEncryptedKeyBytes     = 2048 // 16384-bit RSA modulus
	minimumEncryptedKeyBytes     = 256  // 2048-bit RSA modulus
	maximumRecipientRSAExponent  = 1<<31 - 1
	recipientSKITag              = 0
	rsaoaepHashTag               = 0
	rsaoaepMGFTag                = 1
	rsaoaepPSourceTag            = 2
	rsaoaepMaximumParameterCount = 3
)

// KeyTransportRecipient identifies a CMS recipient. The caller
// selects and authenticates CertificateDER before use. For RSA, the certificate must
// have an RSA key of 2048 to 16384 bits and permit key encipherment if it
// includes a key usage extension.
type KeyTransportRecipient struct {
	// KEK selects a pre-shared AES key instead of a certificate.
	KEK            *KEK
	CertificateDER []byte
	// KeyAgreement selects ephemeral-static ECDH with SHA-256 and AES-256 wrap.
	KeyAgreement bool
	// UseSubjectKeyID uses the certificate's nonempty subject key identifier.
	// The zero value uses issuer and serial number.
	UseSubjectKeyID bool
}

// KeyTransportKey supplies a KEK or a certificate and its RSA or ECDH key.
// The caller selects the recipient and authenticates CertificateDER before
// use. PrivateKey must support SHA-256 RSA-OAEP with MGF1-SHA256 and the empty
// label. A provider must return key material in caller-owned storage. Context
// is checked before and after the provider's synchronous calls.
type KeyTransportKey struct {
	KEK            *KEK
	AgreementKey   *ecdh.PrivateKey
	CertificateDER []byte
	PrivateKey     crypto.Decrypter
}

type keyTransportRecipient struct {
	kekID, point, ukm []byte
	wrapSize          int
	issuer            []byte
	serial            *big.Int
	ski               []byte
	encrypted         []byte
}

type keyTransportRecipients []keyTransportRecipient

type keyTransportBinding struct {
	cert       *x509.Certificate
	identifier keyTransportRecipient
}

func oidRSAOAEP() asn1.ObjectIdentifier { return asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 7} }

func oidPSpecified() asn1.ObjectIdentifier { return asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 9} }

func marshalKeyTransportRecipients(ctx context.Context, recipients []KeyTransportRecipient, key []byte, l Limits) (encoded []byte, allVersionZero bool, err error) {
	if len(recipients) == 0 || len(recipients) > l.MaxCertificates {
		return nil, false, ErrPolicy
	}

	encodedRecipients := make([][]byte, 0, len(recipients))
	bindings := make([]keyTransportBinding, 0, len(recipients))
	allVersionZero = true
	seenKEK := map[string]bool{}

	for _, recipient := range recipients {
		if err := ctx.Err(); err != nil {
			return nil, false, err
		}

		if k := recipient.KEK; k != nil {
			if len(recipient.CertificateDER) != 0 || recipient.KeyAgreement || recipient.UseSubjectKeyID || len(k.ID) > maximumSubjectKeyIDBytes || seenKEK[string(k.ID)] {
				return nil, false, ErrPolicy
			}

			info, err := encodeKEK(k, key)
			if err != nil {
				return nil, false, err
			}

			encodedRecipients = append(encodedRecipients, info)
			seenKEK[string(k.ID)] = true
			allVersionZero = false

			continue
		}

		cert, public, ec, err := recipient.certificateKeys()
		if err != nil {
			return nil, false, err
		}

		identity, version, err := marshalRecipientIdentity(cert, recipient.UseSubjectKeyID)
		if err != nil {
			return nil, false, err
		}

		binding, err := checkKeyTransportBinding(ctx, cert, recipient.UseSubjectKeyID, bindings)
		if err != nil {
			return nil, false, err
		}

		bindings = append(bindings, binding)
		allVersionZero = allVersionZero && version == keyTransportIssuerVersion

		if ec != nil {
			info, err := encodeAgreement(ec, identity, key, recipient.UseSubjectKeyID)
			if err != nil {
				return nil, false, err
			}

			encodedRecipients = append(encodedRecipients, info)
			allVersionZero = false

			continue
		}

		wrapped, err := rsa.EncryptOAEPWithOptions(rand.Reader, public, key, keyTransportOAEPOptions())
		if err != nil {
			return nil, false, ErrPolicy
		}

		encodedRecipients = append(encodedRecipients, der.Seq(der.Int(version), identity, marshalRecipientOAEP(), der.Octets(wrapped)))
	}

	if err := ctx.Err(); err != nil {
		return nil, false, err
	}

	return der.Set(encodedRecipients...), allVersionZero, nil
}

// Reject inputs that would select multiple recipients for the same certificate.
func checkKeyTransportBinding(ctx context.Context, cert *x509.Certificate, ski bool, prior []keyTransportBinding) (keyTransportBinding, error) {
	binding := keyTransportBinding{cert: cert}
	if ski {
		binding.identifier.ski = cert.SubjectKeyId
	} else {
		binding.identifier.issuer = cert.RawIssuer
		binding.identifier.serial = cert.SerialNumber
	}

	if _, err := binding.identifier.matches(ctx, cert); err != nil {
		if cancelled := ctx.Err(); cancelled != nil {
			return keyTransportBinding{}, cancelled
		}

		return keyTransportBinding{}, ErrCertificate
	}

	for _, earlier := range prior {
		if err := ctx.Err(); err != nil {
			return keyTransportBinding{}, err
		}

		left, err := earlier.identifier.matches(ctx, cert)
		if err != nil || left {
			if cancelled := ctx.Err(); cancelled != nil {
				return keyTransportBinding{}, cancelled
			}

			return keyTransportBinding{}, ErrPolicy
		}

		right, err := binding.identifier.matches(ctx, earlier.cert)
		if err != nil || right {
			if cancelled := ctx.Err(); cancelled != nil {
				return keyTransportBinding{}, cancelled
			}

			return keyTransportBinding{}, ErrPolicy
		}
	}

	return binding, nil
}

func marshalRecipientIdentity(cert *x509.Certificate, ski bool) ([]byte, int, error) {
	if ski {
		if len(cert.SubjectKeyId) == 0 || len(cert.SubjectKeyId) > maximumSubjectKeyIDBytes {
			return nil, 0, ErrCertificate
		}

		return der.Wrap(asn1.ClassContextSpecific, recipientSKITag, false, cert.SubjectKeyId), keyTransportSKIVersion, nil
	}

	if cert.SerialNumber == nil || cert.SerialNumber.Sign() <= 0 || cert.SerialNumber.BitLen() > maximumSerialBits {
		return nil, 0, ErrCertificate
	}

	serial, err := asn1.Marshal(cert.SerialNumber)
	if err != nil {
		return nil, 0, ErrCertificate
	}

	return der.Seq(cert.RawIssuer, serial), keyTransportIssuerVersion, nil
}

func parseKeyTransportRecipients(field asn1.RawValue, l Limits) (keyTransportRecipients, error) {
	fields, err := der.SetFields(field, asn1.ClassUniversal, asn1.TagSet, l.MaxCertificates)
	if errors.Is(err, der.ErrLimit) {
		return nil, ErrPolicy
	}

	if err != nil || len(fields) == 0 {
		return nil, ErrSyntax
	}

	recipients := make(keyTransportRecipients, 0, len(fields))
	seen := make(map[string]bool, len(fields))

	for _, value := range fields {
		if len(recipients) >= l.MaxCertificates {
			return nil, ErrPolicy
		}

		if der.Is(value, 2, 1, true) {
			base, entries, err := parseAgreement(value, l.MaxCertificates-len(recipients))
			if err != nil {
				return nil, err
			}

			for _, entry := range entries {
				recipient, identity, err := parseAgreementEntry(base, entry)
				if err != nil {
					return nil, err
				}

				if seen[string(identity)] {
					return nil, ErrSyntax
				}

				seen[string(identity)] = true

				recipients = append(recipients, recipient)
			}

			continue
		}

		recipient, identity, err := parseKeyTransportRecipient(value)
		if err != nil {
			return nil, err
		}

		if seen[string(identity)] {
			return nil, ErrSyntax
		}

		seen[string(identity)] = true

		recipients = append(recipients, recipient)
	}

	return recipients, nil
}

func parseKeyTransportRecipient(value asn1.RawValue) (keyTransportRecipient, []byte, error) {
	if der.Is(value, 2, 2, true) {
		return parseKEK(value)
	}

	if value.Class == asn1.ClassContextSpecific && value.IsCompound {
		return keyTransportRecipient{}, nil, ErrUnsupported
	}

	fields, err := der.Sequence(value, keyTransportRecipientFields, keyTransportRecipientFields)
	if err != nil {
		return keyTransportRecipient{}, nil, ErrSyntax
	}

	var version int
	if err := der.Decode(fields[0], &version); err != nil {
		return keyTransportRecipient{}, nil, ErrSyntax
	}

	recipient, err := parseRecipientIdentity(fields[1], version)
	if err != nil {
		return keyTransportRecipient{}, nil, err
	}

	if err := checkRecipientOAEP(fields[2]); err != nil {
		return keyTransportRecipient{}, nil, err
	}

	wrapped := fields[3]
	if !der.Is(wrapped, asn1.ClassUniversal, asn1.TagOctetString, false) || len(wrapped.Bytes) < minimumEncryptedKeyBytes || len(wrapped.Bytes) > maximumEncryptedKeyBytes {
		return keyTransportRecipient{}, nil, ErrSyntax
	}

	recipient.encrypted = wrapped.Bytes

	return recipient, fields[1].FullBytes, nil
}

func parseRecipientIdentity(identity asn1.RawValue, version int) (keyTransportRecipient, error) {
	if der.Is(identity, asn1.ClassContextSpecific, recipientSKITag, false) {
		if version != keyTransportSKIVersion || len(identity.Bytes) == 0 || len(identity.Bytes) > maximumSubjectKeyIDBytes {
			return keyTransportRecipient{}, ErrSyntax
		}

		return keyTransportRecipient{ski: identity.Bytes}, nil
	}

	parts, err := der.Sequence(identity, recipientIssuerSerialFields, recipientIssuerSerialFields)

	var serial *big.Int
	if err != nil || version != keyTransportIssuerVersion || !der.Is(parts[0], asn1.ClassUniversal, asn1.TagSequence, true) ||
		len(parts[1].Bytes) > maximumSerialBits/8+1 || der.Decode(parts[1], &serial) != nil || serial == nil || serial.Sign() <= 0 || serial.BitLen() > maximumSerialBits {
		return keyTransportRecipient{}, ErrSyntax
	}

	return keyTransportRecipient{issuer: parts[0].FullBytes, serial: serial}, nil
}

func keyTransportCertificate(certificate []byte) (*x509.Certificate, *rsa.PublicKey, error) {
	cert, err := x509cert.ParseDefault(certificate)
	if err != nil {
		return nil, nil, ErrCertificate
	}

	public, ok := cert.PublicKey.(*rsa.PublicKey)
	if !ok || !validRecipientRSAKey(public) {
		return nil, nil, ErrCertificate
	}

	if cert.KeyUsage&x509.KeyUsageKeyEncipherment == 0 {
		for _, extension := range cert.Extensions {
			if extension.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 15}) {
				return nil, nil, ErrCertificate
			}
		}
	}

	return cert, public, nil
}

func validRecipientRSAKey(public *rsa.PublicKey) bool {
	return signature.Key(public) == nil && public.N.Bit(0) == 1 && public.E <= maximumRecipientRSAExponent
}

func (r keyTransportRecipients) allVersionZero() bool {
	for _, recipient := range r {
		if recipient.ski != nil || recipient.kekID != nil || recipient.point != nil {
			return false
		}
	}

	return true
}

func (r keyTransportRecipients) unwrap(ctx context.Context, key KeyTransportKey, expectedKeySize int) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	if key.KEK != nil || key.AgreementKey != nil {
		return r.unwrapAlternative(ctx, key, expectedKeySize)
	}

	if nilcheck.IsNil(key.PrivateKey) {
		return nil, ErrDecryption
	}

	cert, public, err := keyTransportCertificate(key.CertificateDER)
	if err != nil {
		return nil, ErrDecryption
	}

	wrapped, err := r.forCertificate(ctx, cert)
	if err != nil {
		return nil, err
	}

	if len(wrapped) != public.Size() {
		return nil, ErrDecryption
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	provided, ok := key.PrivateKey.Public().(*rsa.PublicKey)
	if !ok || !validRecipientRSAKey(provided) || !public.Equal(provided) {
		return nil, ErrDecryption
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	clearKey, err := key.PrivateKey.Decrypt(rand.Reader, bytes.Clone(wrapped), keyTransportOAEPOptions())
	if cancelled := ctx.Err(); cancelled != nil {
		clear(clearKey)
		return nil, cancelled
	}

	if err != nil || len(clearKey) == 0 || expectedKeySize > 0 && len(clearKey) != expectedKeySize {
		clear(clearKey)
		return nil, ErrDecryption
	}

	return clearKey, nil
}

func (r keyTransportRecipients) forCertificate(ctx context.Context, cert *x509.Certificate) ([]byte, error) {
	var wrapped []byte

	for _, recipient := range r {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		if recipient.kekID != nil || recipient.point != nil {
			continue
		}

		match, err := recipient.matches(ctx, cert)
		if err != nil {
			return nil, err
		}

		if match {
			if wrapped != nil {
				return nil, ErrDecryption
			}

			wrapped = recipient.encrypted
		}
	}

	return wrapped, nil
}

func (r keyTransportRecipient) matches(ctx context.Context, cert *x509.Certificate) (bool, error) {
	if r.ski != nil {
		return bytes.Equal(r.ski, cert.SubjectKeyId), nil
	}

	if cert.SerialNumber == nil || r.serial.Cmp(cert.SerialNumber) != 0 {
		return false, nil
	}

	match, err := x509name.EqualOrExact(ctx, r.issuer, cert.RawIssuer)
	if err != nil {
		if cancelled := ctx.Err(); cancelled != nil {
			return false, cancelled
		}

		return false, ErrDecryption
	}

	return match, nil
}

func keyTransportOAEPOptions() *rsa.OAEPOptions {
	return &rsa.OAEPOptions{Hash: crypto.SHA256, MGFHash: crypto.SHA256}
}

func marshalRecipientOAEP() []byte {
	hash, _ := signature.DigestAlgorithm(crypto.SHA256)
	hashDER := signature.EncAlgorithm(hash)
	params := der.Seq(der.Ctx(rsaoaepHashTag, hashDER), der.Ctx(rsaoaepMGFTag, der.Seq(der.OID(signature.MGF1()), hashDER)))

	return der.Seq(der.OID(oidRSAOAEP()), params)
}

func checkRecipientOAEP(value asn1.RawValue) error {
	algorithm, err := signature.Algorithm(value)
	if err != nil {
		return ErrSyntax
	}

	if !algorithm.Algorithm.Equal(oidRSAOAEP()) {
		return ErrUnsupported
	}

	params, err := der.Sequence(algorithm.Parameters, 0, rsaoaepMaximumParameterCount)
	if err != nil {
		return ErrSyntax
	}

	// Omitted or explicitly selected SHA-1 parameters are outside this profile.
	hasHash, hasMask := false, false

	previous := -1
	for _, parameter := range params {
		if parameter.Tag <= previous || parameter.Tag > rsaoaepPSourceTag {
			return ErrSyntax
		}

		previous = parameter.Tag

		inner, err := der.Explicit(parameter, parameter.Tag)
		if err != nil {
			return ErrSyntax
		}

		id, err := signature.Algorithm(inner)
		if err != nil {
			return ErrSyntax
		}

		if err := checkRecipientOAEPParameter(parameter.Tag, id); err != nil {
			return err
		}

		hasHash = hasHash || parameter.Tag == rsaoaepHashTag
		hasMask = hasMask || parameter.Tag == rsaoaepMGFTag
	}

	if !hasHash || !hasMask {
		return ErrUnsupported
	}

	return nil
}

func checkRecipientOAEPParameter(tag int, id pkix.AlgorithmIdentifier) error {
	switch tag {
	case rsaoaepPSourceTag:
		if !id.Algorithm.Equal(oidPSpecified()) || !der.Is(id.Parameters, asn1.ClassUniversal, asn1.TagOctetString, false) || len(id.Parameters.Bytes) != 0 {
			return ErrUnsupported
		}

		return nil
	case rsaoaepMGFTag:
		if !id.Algorithm.Equal(signature.MGF1()) {
			return ErrUnsupported
		}

		maskHash, err := signature.Algorithm(id.Parameters)
		if err != nil {
			return ErrSyntax
		}

		id = maskHash
	}

	hash, err := signature.Hash(id, false)
	if err != nil || hash != crypto.SHA256 {
		return ErrUnsupported
	}

	return nil
}

func (recipient KeyTransportRecipient) certificateKeys() (*x509.Certificate, *rsa.PublicKey, *ecdh.PublicKey, error) {
	if recipient.KeyAgreement {
		c, k, e := agreementCertificate(recipient.CertificateDER)
		return c, nil, k, e
	}

	c, k, e := keyTransportCertificate(recipient.CertificateDER)

	return c, k, nil, e
}
