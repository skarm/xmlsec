package pki

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"math/big"

	"github.com/skarm/xmlsec/internal/der"
	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/signature"
)

// OCSPTarget identifies a certificate and the issuer that signed it.
type OCSPTarget struct {
	CertificateDER []byte
	IssuerDER      []byte
}

// OCSPCertID identifies a certificate in an OCSP request. Its byte slices and
// serial number are independent of the parsed request.
type OCSPCertID struct {
	Hash           crypto.Hash
	IssuerNameHash []byte
	IssuerKeyHash  []byte
	SerialNumber   *big.Int
}

// OCSPRequestOptions controls creation of an RFC 6960 request.
type OCSPRequestOptions struct {
	// Signer and SignerCertificateDER enable signing when supplied together.
	Signer crypto.Signer
	// AcceptableResponses must include id-pkix-ocsp-basic when nonempty.
	AcceptableResponses []asn1.ObjectIdentifier
	// PreferredSignatures lists DER PreferredSignatureAlgorithm sequences in preference order.
	PreferredSignatures [][]byte
	// Nonce is optional. When supplied, it contains 32 to 128 bytes generated
	// by the caller with a cryptographically strong random source.
	Nonce                []byte
	SignerCertificateDER []byte
	// AdditionalCertificatesDER supplies optional untrusted certificate hints.
	// With the signing certificate, at most eight certificates may be embedded.
	AdditionalCertificatesDER [][]byte
	// RequestorNameDER optionally selects an encoded GeneralName from the signing
	// certificate's subject or subject alternative names. The default uses the subject.
	RequestorNameDER []byte
	// NonceSize generates a fresh crypto/rand nonce of 32 to 128 bytes.
	// Zero leaves generation disabled. Mutually exclusive with Nonce.
	NonceSize int
	// Hash selects the CertID digest. Zero selects SHA-256.
	Hash crypto.Hash
	// SignatureHash selects the request signature digest. Zero selects SHA-256.
	SignatureHash crypto.Hash
	// IncludeServiceLocator copies each certificate issuer and optional AIA into its request.
	IncludeServiceLocator bool
	// RSAPSS selects fixed-parameter RSA-PSS for an RSA signer.
	RSAPSS bool
	// OmitSignerCertificate keeps the signing certificate out of the unsigned
	// certificate hints. It still supplies the identity used to sign.
	OmitSignerCertificate bool
}

// OCSPRequestMessage retains the original bounded RFC 6960 request. Its
// identifiers, name and certificate hints are untrusted input.
type OCSPRequestMessage struct {
	negotiation             ocspNegotiation
	locators                [][2][]byte
	ids                     []certID
	nonce                   []byte
	raw                     []byte
	tbs                     []byte
	requestorName           asn1.RawValue
	singleRequestExtensions bool
	signature               *ocspRequestSignature
}

type ocspRequestSignature struct {
	algorithm    pkix.AlgorithmIdentifier
	value        []byte
	certificates [][]byte
}

const (
	ocspRequestVersionTag    = 0
	ocspRequestorNameTag     = 1
	ocspRequestExtensionsTag = 2
)

// ParseOCSPRequestMessage parses one complete DER request, up to 64 KiB, with
// one to 64 distinct CertIDs. It retains the exact signed bytes and does not
// verify the signature or grant the requester permission to query a responder.
func ParseOCSPRequestMessage(raw []byte) (*OCSPRequestMessage, error) {
	if len(raw) > maximumOCSPRequestBytes {
		return nil, fmt.Errorf("%w: OCSP request bytes: %w", ErrEvidence, ErrLimit)
	}

	owned := bytes.Clone(raw)

	value, err := der.Read(owned, maximumOCSPRequestBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: OCSP request: %w", ErrEvidence, err)
	}

	fields, err := der.Sequence(value, 1, 2)
	if err != nil {
		return nil, ErrEvidence
	}

	request := &OCSPRequestMessage{raw: owned, tbs: fields[0].FullBytes}
	if err := request.parseTBS(fields[0]); err != nil {
		return nil, err
	}

	if len(fields) == 2 {
		if len(request.requestorName.FullBytes) == 0 {
			return nil, fmt.Errorf("%w: signed OCSP request requires requestorName", ErrEvidence)
		}

		request.signature, err = parseOCSPRequestSignature(fields[1])
		if err != nil {
			return nil, err
		}
	}

	return request, nil
}

func (r *OCSPRequestMessage) parseTBS(value asn1.RawValue) error {
	fields, err := der.Sequence(value, 1, 4)
	if err != nil {
		return ErrEvidence
	}

	if fields[0].Class == asn1.ClassContextSpecific && fields[0].Tag == ocspRequestVersionTag {
		version, err := der.Explicit(fields[0], ocspRequestVersionTag)

		var number int
		if err != nil || der.Decode(version, &number) != nil || number <= 0 {
			return ErrEvidence // DER omits the default v1 value.
		}

		return ErrUnsupported
	}

	if fields[0].Class == asn1.ClassContextSpecific && fields[0].Tag == ocspRequestorNameTag {
		name, err := der.Explicit(fields[0], ocspRequestorNameTag)
		if err != nil {
			return ErrEvidence
		}

		if _, err := parseCRLGeneralName(context.Background(), name); err != nil {
			return fmt.Errorf("%w: requestorName: %w", ErrEvidence, err)
		}

		r.requestorName = name
		fields = fields[1:]
	}

	if len(fields) < 1 || len(fields) > 2 {
		return ErrEvidence
	}

	if err := r.parseRequestList(fields[0]); err != nil {
		return err
	}

	if len(fields) == 2 {
		extensions, err := requestExtensions(fields[1], ocspRequestExtensionsTag)
		if err != nil {
			return err
		}

		if err := r.negotiation.parse(extensions); err != nil {
			return err
		}

		r.nonce, err = nonceFrom(extensions, true)

		return err
	}

	return nil
}

func (r *OCSPRequestMessage) parseRequestList(value asn1.RawValue) error {
	entries, err := der.Sequence(value, 1, maximumOCSPEntries)
	if err != nil {
		return fmt.Errorf("%w: OCSP request list: %w", ErrEvidence, err)
	}

	r.ids = make([]certID, 0, len(entries))
	for _, entry := range entries {
		fields, err := der.Sequence(entry, 1, 2)
		if err != nil {
			return ErrEvidence
		}

		id, err := parseCertID(fields[0])
		if err != nil {
			return err
		}

		if containsOCSPCertID(r.ids, id) {
			return fmt.Errorf("%w: duplicate OCSP request CertID", ErrEvidence)
		}

		r.ids = append(r.ids, id)
		r.locators = append(r.locators, [2][]byte{})

		if len(fields) == 2 {
			extensions, err := requestExtensions(fields[1], 0)
			if err != nil {
				return err
			}

			if _, err := nonceFrom(extensions, false); err != nil {
				return err
			}

			r.locators[len(r.ids)-1], err = parseLocator(extensions)
			if err != nil {
				return err
			}

			r.singleRequestExtensions = true
		}
	}

	return nil
}

func requestExtensions(value asn1.RawValue, tag int) ([]pkix.Extension, error) {
	inner, err := der.Explicit(value, tag)
	if err != nil {
		return nil, ErrEvidence
	}

	return extensions(inner)
}

func containsOCSPCertID(ids []certID, proposed certID) bool {
	for _, id := range ids {
		if sameCertID(id, proposed) {
			return true
		}
	}

	return false
}

func parseOCSPRequestSignature(value asn1.RawValue) (*ocspRequestSignature, error) {
	inner, err := der.Explicit(value, 0)
	if err != nil {
		return nil, ErrEvidence
	}

	fields, err := der.Sequence(inner, 2, 3)
	if err != nil {
		return nil, ErrEvidence
	}

	algorithm, err := signature.Algorithm(fields[0])
	if err != nil {
		return nil, ErrEvidence
	}

	var bits asn1.BitString
	if der.Decode(fields[1], &bits) != nil || bits.BitLength == 0 || bits.BitLength%certificateOctetBits != 0 {
		return nil, ErrEvidence
	}

	sig := &ocspRequestSignature{algorithm: algorithm, value: bits.Bytes}
	if len(fields) == 3 {
		value, err := der.Explicit(fields[2], 0)
		if err != nil {
			return nil, ErrEvidence
		}

		certificates, err := der.Sequence(value, 0, maximumOCSPEmbeddedCertificates)
		if err != nil {
			return nil, fmt.Errorf("%w: OCSP request certificates: %w", ErrEvidence, err)
		}

		for _, certificate := range certificates {
			if _, err := parseBorrowedCertificate(certificate.FullBytes); err != nil {
				return nil, fmt.Errorf("%w: OCSP request certificate hint: %w", ErrEvidence, err)
			}

			sig.certificates = append(sig.certificates, certificate.FullBytes)
		}
	}

	return sig, nil
}

// CertIDs returns owned copies of the request entries in wire order.
func (r *OCSPRequestMessage) CertIDs() []OCSPCertID {
	if r == nil {
		return nil
	}

	ids := make([]OCSPCertID, len(r.ids))
	for i, id := range r.ids {
		hash, _ := signature.Hash(id.alg, true)
		ids[i] = OCSPCertID{Hash: hash, IssuerNameHash: bytes.Clone(id.name), IssuerKeyHash: bytes.Clone(id.key), SerialNumber: new(big.Int).Set(id.serial)}
	}

	return ids
}

// Nonce returns an owned copy of the nonce, or nil when absent.
func (r *OCSPRequestMessage) Nonce() []byte {
	if r == nil {
		return nil
	}

	return bytes.Clone(r.nonce)
}

// DER returns an owned copy of the original request.
func (r *OCSPRequestMessage) DER() []byte {
	if r == nil {
		return nil
	}

	return bytes.Clone(r.raw)
}

// Signed reports whether the request contains a structurally valid Signature.
func (r *OCSPRequestMessage) Signed() bool { return r != nil && r.signature != nil }

// RequestorNameDER returns an owned copy of the asserted GeneralName, or nil
// when absent. A name from an unsigned request carries no signing identity.
func (r *OCSPRequestMessage) RequestorNameDER() []byte {
	if r == nil {
		return nil
	}

	return bytes.Clone(r.requestorName.FullBytes)
}

// SignerCertificates returns owned copies of the untrusted certificates
// embedded in the unsigned certificate-hint field of the request signature.
func (r *OCSPRequestMessage) SignerCertificates() [][]byte {
	if !r.Signed() || len(r.signature.certificates) == 0 {
		return nil
	}

	certificates := make([][]byte, len(r.signature.certificates))
	for i, raw := range r.signature.certificates {
		certificates[i] = bytes.Clone(raw)
	}

	return certificates
}

// VerifySignature checks the exact request signature and asserted name against
// the explicit certificate. The caller must independently establish certificate
// trust, validity and authorization for the request.
func (r *OCSPRequestMessage) VerifySignature(ctx context.Context, requesterCertificateDER []byte) error {
	if ctx == nil || len(requesterCertificateDER) == 0 {
		return ErrPolicy
	}

	if err := ctx.Err(); err != nil {
		return err
	}

	if !r.Signed() {
		return fmt.Errorf("%w: unsigned OCSP request", ErrEvidence)
	}

	certificate, err := parseBorrowedCertificate(requesterCertificateDER)
	if err != nil {
		return err
	}

	if err := matchOCSPRequestorName(ctx, r.requestorName, certificate); err != nil {
		return err
	}

	if _, _, err := signature.Details(r.signature.algorithm); err != nil {
		return fmt.Errorf("%w: OCSP request signature algorithm: %w", ErrUnsupported, err)
	}

	if err := ctx.Err(); err != nil {
		return err
	}

	if err := signature.Verify(certificate.PublicKey, r.signature.algorithm, r.tbs, r.signature.value); err != nil {
		return fmt.Errorf("%w: OCSP request signature: %w", ErrEvidence, err)
	}

	return ctx.Err()
}

func matchOCSPRequestorName(ctx context.Context, raw asn1.RawValue, certificate *x509.Certificate) error {
	name, err := parseCRLGeneralName(ctx, raw)
	if err != nil {
		return fmt.Errorf("%w: requestorName: %w", ErrEvidence, err)
	}

	if name.tag == lexicon.GeneralNameDirectory {
		if bytes.Equal(name.value, der.Seq()) {
			return fmt.Errorf("%w: empty directoryName in requestorName", ErrEvidence)
		}

		subject, err := crlDirectoryName(ctx, certificate.RawSubject)
		if err != nil {
			return err
		}

		if equalCRLGeneralName(name, subject) {
			return nil
		}
	}

	for _, extension := range certificate.Extensions {
		if !extension.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 17}) {
			continue
		}

		value, err := der.Read(extension.Value, certificateDERBytes)
		if err != nil {
			return fmt.Errorf("%w: subject alternative names: %w", ErrCertificate, err)
		}

		names, err := parseGeneralNames(ctx, value, false)
		if err != nil {
			return fmt.Errorf("%w: subject alternative names: %w", ErrCertificate, err)
		}

		for _, alternative := range names {
			if equalCRLGeneralName(name, alternative) {
				return nil
			}
		}
	}

	return fmt.Errorf("%w: requestorName does not identify the requester certificate", ErrEvidence)
}

// CreateOCSPRequestMessage creates a bounded request for one to 64 distinct
// certificate/issuer pairs. It includes a signature only when explicitly configured.
func CreateOCSPRequestMessage(ctx context.Context, targets []OCSPTarget, options OCSPRequestOptions) ([]byte, error) {
	if ctx == nil {
		return nil, ErrPolicy
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	if len(targets) < 1 || len(targets) > maximumOCSPEntries {
		return nil, fmt.Errorf("%w: OCSP targets", ErrPolicy)
	}

	if options.Signer == nil && (len(options.SignerCertificateDER) != 0 || len(options.AdditionalCertificatesDER) != 0 || len(options.RequestorNameDER) != 0 || options.SignatureHash != 0 || options.RSAPSS || options.OmitSignerCertificate) {
		return nil, fmt.Errorf("%w: OCSP request signature options require a signer", ErrPolicy)
	}

	if options.NonceSize != 0 {
		if len(options.Nonce) != 0 || options.NonceSize < minimumOCSPRequestNonceBytes || options.NonceSize > maximumOCSPNonceBytes {
			return nil, ErrPolicy
		}

		options.Nonce = make([]byte, options.NonceSize)
		if _, err := rand.Read(options.Nonce); err != nil {
			return nil, err
		}
	}

	if len(options.Nonce) > 0 && len(options.Nonce) < minimumOCSPRequestNonceBytes || len(options.Nonce) > maximumOCSPNonceBytes {
		return nil, fmt.Errorf("%w: OCSP request nonce length", ErrPolicy)
	}

	if err := checkOCSPTargetSizes(len(targets), func(i int) OCSPTarget { return targets[i] }); err != nil {
		return nil, err
	}

	entries, err := encodeOCSPRequestEntries(ctx, targets, options.Hash, options.IncludeServiceLocator)
	if err != nil {
		return nil, err
	}

	tbs := [][]byte{entries}

	hints, err := requestHints(options)
	if err != nil {
		return nil, err
	}

	if len(hints) > 0 {
		tbs = append(tbs, hints)
	}

	if options.Signer == nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		raw := der.Seq(der.Seq(tbs...))
		if len(raw) > maximumOCSPRequestBytes {
			return nil, ErrLimit
		}

		return raw, nil
	}

	return signOCSPRequest(ctx, tbs, options)
}

func encodeOCSPRequestEntries(ctx context.Context, targets []OCSPTarget, hash crypto.Hash, locator bool) ([]byte, error) {
	ids := make([]certID, 0, len(targets))

	remaining := maximumOCSPRequestBytes

	entries := make([][]byte, 0, len(targets))
	for _, target := range targets {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		certificate, err := parseBorrowedCertificate(target.CertificateDER)
		if err != nil {
			return nil, err
		}

		issuer, err := parseBorrowedCertificate(target.IssuerDER)
		if err != nil {
			return nil, err
		}

		id, err := makeCertID(ctx, certificate, issuer, hash)
		if err != nil {
			return nil, err
		}

		if containsOCSPCertID(ids, id) {
			return nil, fmt.Errorf("%w: duplicate OCSP target", ErrPolicy)
		}

		ids = append(ids, id)

		var ext []byte

		if locator {
			var aia []byte

			for _, e := range certificate.Extensions {
				if e.Id.Equal(asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 1}) {
					aia = e.Value
				}
			}

			if len(certificate.RawIssuer)+len(aia) > remaining {
				return nil, ErrLimit
			}

			value := der.Seq(certificate.RawIssuer, aia)
			if _, err := parseLocator([]pkix.Extension{{Id: ocspOID(locatorID), Value: value}}); err != nil {
				return nil, err
			}

			ext = der.Ctx(0, der.Seq(ocspExtension(locatorID, value)))
		}

		raw := der.Seq(encodeCertID(id), ext)

		remaining -= len(raw)
		if remaining < 0 {
			return nil, ErrLimit
		}

		entries = append(entries, raw)
	}

	return der.Seq(entries...), nil
}

func signOCSPRequest(ctx context.Context, tbsFields [][]byte, options OCSPRequestOptions) ([]byte, error) {
	if len(options.SignerCertificateDER) == 0 {
		return nil, fmt.Errorf("%w: OCSP requester certificate required", ErrPolicy)
	}

	if !options.OmitSignerCertificate && len(options.SignerCertificateDER) >= maximumOCSPRequestBytes {
		return nil, fmt.Errorf("%w: OCSP request certificate bytes: %w", ErrPolicy, ErrLimit)
	}

	certificate, err := parseCertificate(options.SignerCertificateDER)
	if err != nil {
		return nil, err
	}

	nameDER := options.RequestorNameDER
	if len(nameDER) == 0 {
		nameDER = der.Ctx(lexicon.GeneralNameDirectory, certificate.RawSubject)
	}

	name, err := der.Read(nameDER, maximumOCSPRequestBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: requestorName: %w", ErrPolicy, err)
	}

	if err := matchOCSPRequestorName(ctx, name, certificate); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrPolicy, err)
	}

	tbs := der.Seq(append([][]byte{der.Ctx(ocspRequestorNameTag, nameDER)}, tbsFields...)...)

	certificates, err := encodeOCSPRequestCertificates(ctx, certificate, options, len(tbs))
	if err != nil {
		return nil, err
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	if err := signature.MatchCertificate(options.Signer, certificate); err != nil {
		return nil, err
	}

	if options.SignatureHash == 0 {
		options.SignatureHash = crypto.SHA256
	}

	if _, rsaKey := certificate.PublicKey.(*rsa.PublicKey); options.RSAPSS && !rsaKey {
		return nil, ErrPolicy
	}

	algorithm, err := signature.Select(certificate.PublicKey, options.SignatureHash, options.RSAPSS)
	if err != nil {
		return nil, fmt.Errorf("%w: OCSP request signature algorithm: %w", ErrPolicy, err)
	}

	value, err := signature.Sign(ctx, options.Signer, algorithm, tbs)
	if err != nil {
		return nil, err
	}

	bits, err := asn1.Marshal(asn1.BitString{Bytes: value, BitLength: len(value) * certificateOctetBits})
	if err != nil {
		return nil, err
	}

	sig := der.Ctx(0, der.Seq(signature.EncAlgorithm(algorithm), bits, certificates))

	encoded := der.Seq(tbs, sig)
	if len(encoded) > maximumOCSPRequestBytes {
		return nil, fmt.Errorf("%w: OCSP request bytes: %w", ErrPolicy, ErrLimit)
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	return encoded, nil
}

func encodeOCSPRequestCertificates(ctx context.Context, certificate *x509.Certificate, options OCSPRequestOptions, tbsBytes int) ([]byte, error) {
	count := len(options.AdditionalCertificatesDER)
	if !options.OmitSignerCertificate {
		count++
	}

	if count > maximumOCSPEmbeddedCertificates {
		return nil, fmt.Errorf("%w: OCSP request certificate count: %w", ErrPolicy, ErrLimit)
	}

	size := tbsBytes
	certificates := make([][]byte, 0, count)

	if !options.OmitSignerCertificate {
		size += len(certificate.Raw)
		certificates = append(certificates, certificate.Raw)
	}

	for _, raw := range options.AdditionalCertificatesDER {
		if len(raw) > maximumOCSPRequestBytes-size {
			return nil, fmt.Errorf("%w: OCSP request certificate bytes: %w", ErrPolicy, ErrLimit)
		}

		size += len(raw)
	}

	if size > maximumOCSPRequestBytes {
		return nil, fmt.Errorf("%w: OCSP request bytes: %w", ErrPolicy, ErrLimit)
	}

	for _, raw := range options.AdditionalCertificatesDER {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		certificate, err := parseBorrowedCertificate(raw)
		if err != nil {
			return nil, err
		}

		certificates = append(certificates, certificate.Raw)
	}

	if len(certificates) == 0 {
		return nil, nil
	}

	return der.Ctx(0, der.Seq(certificates...)), nil
}
