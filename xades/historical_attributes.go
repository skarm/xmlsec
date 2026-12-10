package xades

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"fmt"
	"slices"
	"time"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/historical"
	"github.com/skarm/xmlsec/internal/nilcheck"
	"github.com/skarm/xmlsec/pki"
)

const (
	defaultHistoricalAttributes = 32
	maximumHistoricalAttributes = 128
	maximumAttributeAuthorities = 16
	maximumNoRevocationLifetime = 7 * 24 * time.Hour
	maximumHolderIssuers        = 16
)

// HistoricalSignerAttributeKind identifies the third-party assertion's carrier.
type HistoricalSignerAttributeKind string

const (
	HistoricalX509AttributeCertificate  HistoricalSignerAttributeKind = "x509-attribute-certificate"
	HistoricalOtherAttributeCertificate HistoricalSignerAttributeKind = "other-attribute-certificate"
	HistoricalSignedAssertion           HistoricalSignerAttributeKind = "signed-assertion"
)

// HistoricalAttributeInput gives an application authority verifier the exact
// authenticated carrier, an owned copy of the validated signer certificate, and
// the workflow's best-signature-time bound. It comes from authenticated evidence
// or the explicit verification time. It does not assert an exact signing time.
type HistoricalAttributeInput struct {
	Kind                 HistoricalSignerAttributeKind
	Element              document.Element
	SignerCertificateDER []byte
	ValidationTime       time.Time
}

// HistoricalAttributeVerifier validates an explicitly supported third-party
// assertion or non-X.509 attribute certificate. Implementations check the exact
// supplied value's signature, authority, holder binding to the signer, time,
// revocation and application constraints. Implementations must be offline,
// concurrency safe, bounded and honor cancellation.
type HistoricalAttributeVerifier interface {
	VerifyHistoricalAttribute(context.Context, HistoricalAttributeInput) error
}

// HistoricalAttributeVerifierFunc adapts an application authority verifier.
type HistoricalAttributeVerifierFunc func(context.Context, HistoricalAttributeInput) error

func (f HistoricalAttributeVerifierFunc) VerifyHistoricalAttribute(ctx context.Context, input HistoricalAttributeInput) error {
	return f(ctx, input)
}

// HistoricalAttributeCertificateInput identifies an exact native RFC 5755
// attribute certificate for application checks after issuer and holder binding.
// Der byte slices are owned by this invocation.
type HistoricalAttributeCertificateInput struct {
	CertificateDER          []byte
	AuthorityCertificateDER []byte
	SignerCertificateDER    []byte
	ValidationTime          time.Time
}

// HistoricalAttributeAuthority configures an explicitly trusted attribute
// issuer. PKI verifies the pinned issuer's own certificate at the relevant time.
// Its authenticated revocation status must be valid.
type HistoricalAttributeAuthority struct {
	CertificateDER []byte
	PKI            *pki.Verifier
	Evidence       pki.Evidence
	// HolderIssuerCertificates pins acceptable public-key issuer certificates for
	// Holder.baseCertificateID. A Holder referencing a SHA-2 certificate digest
	// instead binds the signer's entire authenticated certificate DER directly.
	HolderIssuerCertificates [][]byte
	// AllowedAttributeOIDs selects every allowed RFC 5755 attribute type.
	AllowedAttributeOIDs []asn1.ObjectIdentifier
	// MaxNoRevocationLifetime permits explicitly marked noRevAvail attributes
	// for at most this interval. Zero disables noRevAvail. Maximum seven days.
	MaxNoRevocationLifetime time.Duration
	// CheckRevocation verifies offline AC status for certificates that require
	// revocation checking. The callback must bind authority, AC serial, scope
	// and the supplied validation time. A nil callback rejects such certificates.
	CheckRevocation func(context.Context, HistoricalAttributeCertificateInput) error
	// Authorize enforces domain-specific constraints. An unqualified RFC 5755 Role
	// URI has a native syntax check. Other types and role authority qualifiers require
	// this callback to also validate their syntax and meaning.
	Authorize func(context.Context, HistoricalAttributeCertificateInput) error
}

// HistoricalSignerAttributePolicy selects independent checks for certified
// attributes and signed assertions. When selected, every present third-party
// attribute is checked under its exact configured authority policy. Ordinary
// claimed roles remain signed claims.
type HistoricalSignerAttributePolicy struct {
	Authorities             []HistoricalAttributeAuthority
	OtherCertificates       HistoricalAttributeVerifier
	SignedAssertions        HistoricalAttributeVerifier
	RequireCertifiedRoles   bool
	RequireSignedAssertions bool
	// MaxAttributes bounds total third-party attributes. Zero selects 32; maximum 128.
	MaxAttributes int
}

// HistoricalSignerAttribute binds a successfully verified third-party attribute
// to the exact authenticated XML carrier and validation time.
type HistoricalSignerAttribute struct {
	Kind            HistoricalSignerAttributeKind
	Element         document.Element
	ValidationTime  time.Time
	AuthoritySHA256 [sha256.Size]byte // Native RFC 5755 issuers only.
}

// SignerAttributes returns accepted third-party attributes in document order.
func (r *HistoricalResult) SignerAttributes() []HistoricalSignerAttribute {
	if r == nil {
		return nil
	}

	return slices.Clone(r.attributes)
}

type historicalAuthority struct {
	policy     HistoricalAttributeAuthority
	cert       *x509.Certificate
	holderPins [][sha256.Size]byte
}

type historicalSignerAttributes struct {
	HistoricalSignerAttributePolicy
	authorities []historicalAuthority
}

func snapshotHistoricalAttributePolicy(input *HistoricalSignerAttributePolicy) (*historicalSignerAttributes, error) {
	if input == nil {
		return nil, nil
	}

	p := &historicalSignerAttributes{HistoricalSignerAttributePolicy: *input}
	if p.MaxAttributes == 0 {
		p.MaxAttributes = defaultHistoricalAttributes
	}

	if p.MaxAttributes < 1 || p.MaxAttributes > maximumHistoricalAttributes || len(p.Authorities) > maximumAttributeAuthorities ||
		(p.OtherCertificates != nil && nilcheck.IsNil(p.OtherCertificates)) || (p.SignedAssertions != nil && nilcheck.IsNil(p.SignedAssertions)) ||
		len(p.Authorities) == 0 && p.OtherCertificates == nil && p.SignedAssertions == nil ||
		p.RequireCertifiedRoles && len(p.Authorities) == 0 && p.OtherCertificates == nil || p.RequireSignedAssertions && p.SignedAssertions == nil {
		return nil, ErrProfile
	}

	for _, inputAuthority := range p.Authorities {
		authority, err := snapshotHistoricalAuthority(inputAuthority)
		if err != nil {
			return nil, err
		}

		for _, existing := range p.authorities {
			if bytes.Equal(authority.cert.Raw, existing.cert.Raw) {
				return nil, fmt.Errorf("%w: duplicate attribute authority", ErrProfile)
			}
		}

		p.authorities = append(p.authorities, authority)
	}

	p.Authorities = nil

	return p, nil
}

func snapshotHistoricalAuthority(a HistoricalAttributeAuthority) (historicalAuthority, error) {
	if a.PKI == nil || len(a.AllowedAttributeOIDs) == 0 || len(a.AllowedAttributeOIDs) > maximumAttributeCertificateAttributes ||
		len(a.HolderIssuerCertificates) > maximumHolderIssuers || a.MaxNoRevocationLifetime < 0 || a.MaxNoRevocationLifetime > maximumNoRevocationLifetime ||
		a.MaxNoRevocationLifetime == 0 && a.CheckRevocation == nil {
		return historicalAuthority{}, ErrProfile
	}

	if err := a.PKI.CheckEvidenceLimits(context.Background(), a.Evidence); err != nil {
		return historicalAuthority{}, err
	}

	c, err := cert(a.CertificateDER)
	if err != nil || c.IsCA || c.KeyUsage&x509.KeyUsageDigitalSignature == 0 || len(c.Subject.Names) == 0 {
		return historicalAuthority{}, ErrProfile
	}

	a.CertificateDER = c.Raw
	a.Evidence = pki.Evidence{
		Sources: slices.Clone(a.Evidence.Sources), Intermediates: cloneDERValues(a.Evidence.Intermediates),
		CRLs: cloneDERValues(a.Evidence.CRLs), OCSPResponses: cloneDERValues(a.Evidence.OCSPResponses),
	}

	var pins [][sha256.Size]byte

	for _, raw := range a.HolderIssuerCertificates {
		issuer, err := cert(raw)
		if err != nil || !issuer.IsCA || !issuer.BasicConstraintsValid {
			return historicalAuthority{}, ErrProfile
		}

		pins = append(pins, sha256.Sum256(issuer.Raw))
	}

	a.HolderIssuerCertificates = nil

	a.AllowedAttributeOIDs = slices.Clone(a.AllowedAttributeOIDs)
	for i, oid := range a.AllowedAttributeOIDs {
		encoded, err := asn1.Marshal(oid)
		if err != nil || len(encoded) > maximumAttributeOIDBytes {
			return historicalAuthority{}, ErrProfile
		}

		a.AllowedAttributeOIDs[i] = slices.Clone(oid)
	}

	return historicalAuthority{policy: a, cert: c, holderPins: pins}, nil
}

func (p *historicalSignerAttributes) verify(ctx context.Context, result *HistoricalResult) ([]HistoricalSignerAttribute, error) {
	roles, assertions := result.baseline.CertifiedRoles(), result.baseline.SignedAssertions()
	if p.RequireCertifiedRoles && len(roles) == 0 || p.RequireSignedAssertions && len(assertions) == 0 {
		return nil, fmt.Errorf("%w: required certified attributes or assertions are absent", ErrProfile)
	}

	if len(roles)+len(assertions) > p.MaxAttributes {
		return nil, historical.ErrLimit
	}

	signer, err := cert(result.basic.CertificateDER())
	if err != nil {
		return nil, err
	}

	checked := make([]HistoricalSignerAttribute, 0, len(roles)+len(assertions))

	at := result.report.BestSignatureTime()

	for _, role := range roles {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		value := role.Children()[0] // VerifyBaseline checked the exclusive choice.

		attribute, err := p.verifyRole(ctx, value, signer, result.report.state)
		if err != nil {
			return nil, err
		}

		checked = append(checked, attribute)
	}

	for _, assertion := range assertions {
		attribute, err := verifyExternalHistoricalAttribute(ctx, p.SignedAssertions, assertion, HistoricalSignedAssertion, signer.Raw, at)
		if err != nil {
			return nil, err
		}

		checked = append(checked, attribute)
	}

	return checked, ctx.Err()
}

func (p *historicalSignerAttributes) verifyRole(ctx context.Context, value document.Element, signer *x509.Certificate, state *historical.Report) (HistoricalSignerAttribute, error) {
	if value.Name() == name(nameOtherAttributeCertificate) {
		return verifyExternalHistoricalAttribute(ctx, p.OtherCertificates, value, HistoricalOtherAttributeCertificate, signer.Raw, state.Best)
	}

	digest, err := p.verifyX509AttributeCertificate(ctx, value, signer, state)
	if err != nil {
		return HistoricalSignerAttribute{}, err
	}

	return HistoricalSignerAttribute{Kind: HistoricalX509AttributeCertificate, Element: value, ValidationTime: state.Best, AuthoritySHA256: digest}, nil
}

func verifyExternalHistoricalAttribute(ctx context.Context, verifier HistoricalAttributeVerifier, element document.Element, kind HistoricalSignerAttributeKind, signer []byte, at time.Time) (HistoricalSignerAttribute, error) {
	if verifier == nil || at.IsZero() {
		return HistoricalSignerAttribute{}, fmt.Errorf("%w: no configured verifier for %s", ErrProfile, kind)
	}

	if err := ctx.Err(); err != nil {
		return HistoricalSignerAttribute{}, err
	}

	input := HistoricalAttributeInput{Kind: kind, Element: element, SignerCertificateDER: bytes.Clone(signer), ValidationTime: at}
	if err := verifier.VerifyHistoricalAttribute(ctx, input); err != nil {
		return HistoricalSignerAttribute{}, err
	}

	return HistoricalSignerAttribute{Kind: kind, Element: element, ValidationTime: at}, ctx.Err()
}
