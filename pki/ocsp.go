package pki

import (
	"bytes"
	"context"
	"crypto"
	"crypto/fips140"
	"crypto/subtle"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"math/big"
	"time"

	"github.com/skarm/xmlsec/evidence"
	"github.com/skarm/xmlsec/internal/der"
	"github.com/skarm/xmlsec/internal/signature"
	"github.com/skarm/xmlsec/internal/x509name"
)

// certificateOctetBits converts encoded certificate and evidence byte widths to bits.
const certificateOctetBits = 8

const (
	// Caps certificate serial numbers used in OCSP requests and revocation entries, in bits.
	maxCertificateSerialBits = 160
	maximumOCSPExtensions    = 32
	// Maximum encoded nonce value accepted by the OCSP request/response profile, in bytes.
	maximumOCSPNonceBytes        = 128
	maximumOCSPPublicKeyDERBytes = 1 << 20
	maximumOCSPRequestBytes      = 1 << 16
	minimumOCSPRequestNonceBytes = 32
)

// OCSPOptions selects offline response checks at an explicit verification time.
// The caller must authenticate the issuer separately. SHA-1 CertID and ResponderID
// hashes serve as identifiers and do not select a SHA-1 signature algorithm.
type OCSPOptions struct {
	// AllowLegacySHA1Signatures enables verification only, outside FIPS mode.
	// DSA additionally requires an exact issuer-scoped responder pin.
	AllowLegacySHA1Signatures bool
	// Sources optionally binds untrusted acquisition metadata to exact supplied
	// response/certificate/CRL bytes, with at most 1024 observations totaling
	// 8 MiB. It never establishes trust or freshness.
	Sources []*evidence.Observation
	// Authorities supplies at most 8 explicit issuer-scoped signing pins, totaling at most
	// 8 MiB. Nil permits only the issuer or its delegated responder.
	Authorities []OCSPAuthority
	// ExpectedNonce requires an exact response nonce match when nonempty.
	// At most 128 bytes are accepted.
	ExpectedNonce []byte
	// MaxAge bounds evidence age. Zero selects 24 hours. The maximum is 30 days.
	MaxAge time.Duration
	// ClockSkew permits time tolerance up to ten minutes. Zero permits none. Negative
	// values are rejected.
	ClockSkew time.Duration
	// MaxBytes bounds response DER. Zero selects 1 MiB. The maximum is 8 MiB.
	MaxBytes int
	// ResponderCRLs supplies offline revocation data for delegated responders. At most 32
	// CRLs totaling 8 MiB are accepted. No evidence is fetched automatically.
	ResponderCRLs [][]byte
}

// OCSPStatus is the status asserted for a certificate by an authenticated OCSP response.
type OCSPStatus string

const (
	// OCSPGood identifies an authenticated good certificate-status assertion.
	OCSPGood OCSPStatus = "good"
	// OCSPRevoked identifies an authenticated revocation assertion.
	OCSPRevoked OCSPStatus = "revoked"
	// OCSPUnknown identifies an unknown certificate-status assertion.
	OCSPUnknown OCSPStatus = "unknown"
)

// OCSPAuthorization identifies why the response signer was authorized.
type OCSPAuthorization string

const (
	// OCSPAuthorityIssuer identifies the actual certificate issuer.
	OCSPAuthorityIssuer OCSPAuthorization = "issuer"
	// OCSPAuthorityDelegated identifies an issuer-authorized delegated signer.
	OCSPAuthorityDelegated OCSPAuthorization = "delegated"
	// OCSPAuthorityLocal identifies an explicit issuer-scoped local signing pin.
	OCSPAuthorityLocal OCSPAuthorization = "local-configuration"
)

// OCSPReport records response signature, freshness and certificate status outcomes.
// Diagnostic assertions can remain available after a failed check; accepting a
// response requires a successful verification result.
type OCSPReport struct {
	// InvalidityDate is the optional CRL entry date for a revoked certificate.
	InvalidityDate time.Time `json:"invalidity_date,omitzero"`
	// ArchiveCutoff is the optional retention boundary for this certificate.
	ArchiveCutoff time.Time `json:"archive_cutoff,omitzero"`
	// CRLReference contains signed hints when HasCRLReference is true.
	CRLReference    OCSPCRLReference `json:"crl_reference,omitzero"`
	HasCRLReference bool             `json:"has_crl_reference,omitempty"`
	// ExtendedRevoked reports support for the extended revoked definition.
	ExtendedRevoked bool `json:"extended_revoked,omitempty"`
	// NeverIssued reports the RFC 6960 marker. Status remains OCSPRevoked.
	NeverIssued bool `json:"never_issued,omitempty"`
	evidence    []*VerifiedEvidence
	// Signature records the response signature check outcome.
	Signature Status `json:"signature"`
	// Status records the certificate status asserted by the selected response entry.
	Status OCSPStatus `json:"certificate_status,omitempty"`
	// ProducedAt is the response's asserted production time.
	ProducedAt time.Time
	// RevokedAt is the asserted revocation time when Status is OCSPRevoked.
	RevokedAt time.Time
	// ThisUpdate is the selected entry's asserted status update time.
	ThisUpdate time.Time
	// NextUpdate is the asserted next update time, or zero when omitted.
	NextUpdate time.Time
	// RevocationReason is the selected entry's reason code when supplied for a revoked
	// certificate.
	RevocationReason int
	// Delegated reports whether an issuer-delegated responder signed the response.
	Delegated bool
	// Authorization records how the response signer was authorized.
	Authorization OCSPAuthorization
	// Error describes the verification failure, or is empty on success.
	Error string `json:"error,omitempty"`
}

// OCSPResult retains an immutable authenticated response and its authorized responder
// certificate.
type OCSPResult struct {
	response  []byte
	responder []byte
	report    OCSPReport
}

// DER returns an owned copy of the original DER encoding.
func (r *OCSPResult) DER() []byte {
	if r == nil {
		return nil
	}

	return bytes.Clone(r.response)
}

// ResponderDER returns an owned copy of the authenticated responder certificate DER.
func (r *OCSPResult) ResponderDER() []byte {
	if r == nil {
		return nil
	}

	return bytes.Clone(r.responder)
}

// Report returns the verification diagnostics.
func (r *OCSPResult) Report() OCSPReport {
	if r == nil {
		return OCSPReport{Signature: NotChecked}
	}

	return r.report
}

// OCSPRequest is an unsigned request within the supported profile. Parsing rejects
// signed requests, requestorName and unsupported extensions.
type OCSPRequest struct {
	negotiation ocspNegotiation
	id          certID
	nonce       []byte
	raw         []byte
}

// ParseOCSPRequest parses one complete bounded OCSP request without authenticating its
// origin.
func ParseOCSPRequest(b []byte) (*OCSPRequest, error) {
	// The supported unsigned profile has one TBS request and one certificate
	// request. Only TBS-level extensions are optional; their context tag is [2].
	const (
		unsignedRequestFields    = 1
		tbsRequestRequiredFields = 1
		tbsRequestMaximumFields  = 2
		requestListItems         = 1
		singleRequestFields      = 1
		requestExtensionsTag     = 2
	)

	if len(b) > maximumOCSPRequestBytes {
		return nil, ErrEvidence
	}

	b = bytes.Clone(b)

	v, e := der.Read(b, maximumOCSPRequestBytes)
	if e != nil {
		return nil, ErrEvidence
	}

	f, e := der.Sequence(v, unsignedRequestFields, unsignedRequestFields)
	if e != nil {
		return nil, ErrUnsupported
	}

	t, e := der.Sequence(f[0], tbsRequestRequiredFields, tbsRequestMaximumFields)
	if e != nil {
		return nil, ErrEvidence
	}

	list, e := der.Sequence(t[0], requestListItems, requestListItems)
	if e != nil {
		return nil, ErrUnsupported
	}

	entry, e := der.Sequence(list[0], singleRequestFields, singleRequestFields)
	if e != nil {
		return nil, ErrUnsupported
	}

	id, e := parseCertID(entry[0])
	if e != nil {
		return nil, e
	}

	r := &OCSPRequest{id: id, raw: b}

	if len(t) > tbsRequestRequiredFields {
		x, e := der.Explicit(t[1], requestExtensionsTag)
		if e != nil {
			return nil, ErrEvidence
		}

		ext, e := extensions(x)
		if e != nil {
			return nil, e
		}

		for _, x := range ext {
			if !x.Id.Equal(oidOCSPNonce()) && x.Critical {
				return nil, ErrUnsupported
			}
		}

		if err := r.negotiation.parse(ext); err != nil {
			return nil, err
		}

		r.nonce, e = nonceFrom(ext, true)
		if e != nil {
			return nil, e
		}
	}

	return r, nil
}

// DER returns an owned copy of the original DER encoding.
func (r *OCSPRequest) DER() []byte {
	if r == nil {
		return nil
	}

	return bytes.Clone(r.raw)
}

// Nonce returns an owned copy of the nonce, or nil when absent.
func (r *OCSPRequest) Nonce() []byte {
	if r == nil {
		return nil
	}

	return bytes.Clone(r.nonce)
}

// Hash returns the request hash algorithm.
func (r *OCSPRequest) Hash() crypto.Hash {
	if r == nil {
		return 0
	}

	h, _ := signature.Hash(r.id.alg, true)

	return h
}

// CreateOCSPRequest encodes a single-certificate OCSP request for the explicit issuer,
// hash and optional nonce. A supplied nonce must contain 32--128 bytes generated
// by a cryptographically strong random source (RFC 9654 section 2.1). Incoming
// requests retain support for legacy 1--31 byte nonces.
func CreateOCSPRequest(certificateDER, issuerDER []byte, h crypto.Hash, nonce []byte) ([]byte, error) {
	if len(nonce) > 0 && len(nonce) < minimumOCSPRequestNonceBytes || len(nonce) > maximumOCSPNonceBytes {
		return nil, ErrPolicy
	}

	c, e := parseBorrowedCertificate(certificateDER)
	if e != nil {
		return nil, e
	}

	issuer, e := parseBorrowedCertificate(issuerDER)
	if e != nil {
		return nil, e
	}

	id, e := makeCertID(context.Background(), c, issuer, h)
	if e != nil {
		return nil, e
	}

	f := [][]byte{der.Seq(der.Seq(encodeCertID(id)))}
	if len(nonce) > 0 {
		f = append(f, der.Ctx(2, nonceExtensions(nonce)))
	}

	return der.Seq(der.Seq(f...)), nil
}

func parseCertID(v asn1.RawValue) (certID, error) {
	// CertID consists of hashAlgorithm, issuerNameHash, issuerKeyHash and serialNumber.
	const certIDFields = 4

	f, e := der.Sequence(v, certIDFields, certIDFields)
	if e != nil {
		return certID{}, ErrEvidence
	}

	a, e := signature.Algorithm(f[0])
	if e != nil {
		return certID{}, ErrEvidence
	}

	h, e := signature.Hash(a, true)
	if e != nil {
		return certID{}, ErrUnsupported
	}

	var (
		n, k []byte
		s    *big.Int
	)
	if der.Decode(f[1], &n) != nil || der.Decode(f[2], &k) != nil || der.Decode(f[3], &s) != nil || s == nil || s.Sign() <= 0 || s.BitLen() > maxCertificateSerialBits || len(n) != h.Size() || len(k) != h.Size() {
		return certID{}, ErrEvidence
	}

	return certID{a, n, k, s}, nil
}

func extensions(v asn1.RawValue) ([]pkix.Extension, error) {
	// Extension contains extnID, optional critical, and extnValue.
	const (
		extensionMinimumFields = 2
		extensionMaximumFields = 3
	)

	fields, e := der.Sequence(v, 1, maximumOCSPExtensions)
	if e != nil {
		return nil, ErrEvidence
	}

	var out []pkix.Extension

	seen := map[string]struct{}{}

	for _, field := range fields {
		f, e := der.Sequence(field, extensionMinimumFields, extensionMaximumFields)
		if e != nil {
			return nil, ErrEvidence
		}

		var oid asn1.ObjectIdentifier
		if der.Decode(f[0], &oid) != nil {
			return nil, ErrEvidence
		}

		if _, exists := seen[oid.String()]; exists {
			return nil, ErrEvidence
		}

		seen[oid.String()] = struct{}{}
		x := pkix.Extension{Id: oid}
		i := 1

		if len(f) == extensionMaximumFields {
			if der.Decode(f[1], &x.Critical) != nil || !x.Critical {
				return nil, ErrEvidence
			}

			i++
		}

		if !der.Is(f[i], asn1.ClassUniversal, asn1.TagOctetString, false) {
			return nil, ErrEvidence
		}

		x.Value = f[i].Bytes

		out = append(out, x)
	}

	return out, nil
}

func nonceFrom(exts []pkix.Extension, allow bool) ([]byte, error) {
	var nonce []byte

	for _, e := range exts {
		if e.Id.Equal(oidOCSPNonce()) {
			if !allow || e.Critical {
				return nil, ErrUnsupported
			}

			if der.Unmarshal(e.Value, &nonce) != nil || len(nonce) < 1 || len(nonce) > maximumOCSPNonceBytes {
				return nil, ErrEvidence
			}
		} else if e.Critical {
			return nil, fmt.Errorf("%w: critical OCSP extension %s", ErrUnsupported, e.Id)
		}
	}

	return nonce, nil
}

func publicBits(c *x509.Certificate) ([]byte, error) {
	const subjectPublicKeyInfoFields = 2 // algorithm and subjectPublicKey BIT STRING

	v, e := der.Read(c.RawSubjectPublicKeyInfo, maximumOCSPPublicKeyDERBytes)
	if e != nil {
		return nil, e
	}

	f, e := der.Sequence(v, subjectPublicKeyInfoFields, subjectPublicKeyInfoFields)
	if e != nil {
		return nil, e
	}

	var b asn1.BitString
	if der.Decode(f[1], &b) != nil || b.BitLength%certificateOctetBits != 0 {
		return nil, ErrCertificate
	}

	return b.Bytes, nil
}

func makeCertID(ctx context.Context, c, issuer *x509.Certificate, h crypto.Hash) (certID, error) {
	if h == 0 {
		h = crypto.SHA256
	}

	// CertID hashes identify the issuer, but the FIPS runtime still forbids
	// invoking SHA-1. Reject the requested algorithm before entering that primitive.
	if h == crypto.SHA1 && fips140.Enabled() {
		return certID{}, ErrPolicy
	}

	a, e := signature.DigestAlgorithm(h)
	if e != nil {
		return certID{}, ErrPolicy
	}

	equal, err := x509name.EqualOrExact(ctx, c.RawIssuer, issuer.RawSubject)
	if err != nil {
		return certID{}, fmt.Errorf("%w: issuer name: %w", ErrCertificate, err)
	}

	if c.SerialNumber == nil || c.SerialNumber.Sign() <= 0 || c.SerialNumber.BitLen() > maxCertificateSerialBits || !equal || c.CheckSignatureFrom(issuer) != nil {
		return certID{}, ErrCertificate
	}

	bits, e := publicBits(issuer)
	if e != nil {
		return certID{}, e
	}

	n, _ := signature.Sum(h, c.RawIssuer)
	k, _ := signature.Sum(h, bits)

	return certID{a, n, k, new(big.Int).Set(c.SerialNumber)}, nil
}

func encodeCertID(c certID) []byte {
	s, _ := asn1.Marshal(c.serial)
	return der.Seq(signature.EncAlgorithm(c.alg), der.Octets(c.name), der.Octets(c.key), s)
}

func nonceExtensions(b []byte) []byte {
	if len(b) == 0 {
		return nil
	}

	return der.Seq(der.Seq(der.OID(oidOCSPNonce()), der.Octets(der.Octets(b))))
}

func oidOCSPBasic() asn1.ObjectIdentifier {
	return asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 1}
}

func oidOCSPNonce() asn1.ObjectIdentifier {
	return asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 2}
}

func oidOCSPNoCheck() asn1.ObjectIdentifier {
	return asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 5}
}

type certID struct {
	alg    pkix.AlgorithmIdentifier
	name   []byte
	key    []byte
	serial *big.Int
}

func sameCertID(a, b certID) bool {
	ha, ea := signature.Hash(a.alg, true)
	hb, eb := signature.Hash(b.alg, true)

	return ea == nil && eb == nil && ha == hb && a.serial.Cmp(b.serial) == 0 && subtle.ConstantTimeCompare(a.name, b.name) == 1 && subtle.ConstantTimeCompare(a.key, b.key) == 1
}
