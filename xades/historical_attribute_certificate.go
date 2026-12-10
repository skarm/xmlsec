package xades

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"math/big"
	"net/url"
	"slices"
	"time"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/der"
	"github.com/skarm/xmlsec/internal/historical"
	"github.com/skarm/xmlsec/internal/signature"
	"github.com/skarm/xmlsec/internal/uriref"
	"github.com/skarm/xmlsec/internal/x509name"
	"github.com/skarm/xmlsec/pki"
)

const (
	maximumAttributeOIDBytes    = 128
	maximumAttributeSerialBytes = 20
	acBaseCertificateID         = 0
	acObjectDigestInfo          = 2
	acPublicKeyCertificate      = 1
	acDirectoryName             = 4
	acNoRevAvail                = "2.5.29.56"
	acTargetInformation         = "2.5.29.55"
	acAuthorityInfoAccess       = "1.3.6.1.5.5.7.1.1"
	acAuthorityKeyIdentifier    = "2.5.29.35"
	acCRLDistributionPoints     = "2.5.29.31"
	acAAControls                = "1.3.6.1.5.5.7.1.6"
	acRoleOID                   = "2.5.4.72"
	acRoleAuthority             = 0
	acRoleName                  = 1
	acURI                       = 6
	maximumACAuthorityKeyID     = 64
	maximumACRoleURIBytes       = 4096
)

type historicalAttributeCertificate struct {
	encoded, signed, signature []byte
	issuer                     []byte
	holder                     asn1.RawValue
	method                     pkix.AlgorithmIdentifier
	notBefore, notAfter        time.Time
	attributes                 []asn1.ObjectIdentifier
	authorityKeyID             []byte
	noRevAvail                 bool
	needsValuePolicy           bool
}

func parseHistoricalAttributeCertificate(raw []byte) (historicalAttributeCertificate, error) {
	a := historicalAttributeCertificate{encoded: raw}

	value, err := der.Read(raw, maximumCertificateBytes)
	if err != nil {
		return a, err
	}

	outer, err := der.Sequence(value, 3, 3)
	if err != nil {
		return a, ErrProfile
	}

	// The selected v2 profile has seven mandatory fields and extensions only.
	// IssuerUniqueID is excluded because public-key issuer UIDs are unsupported.
	fields, err := der.Sequence(outer[0], 7, 8)
	if err != nil || !bytes.Equal(fields[3].FullBytes, outer[1].FullBytes) {
		return a, ErrProfile
	}

	var version int
	if der.Decode(fields[0], &version) != nil || version != 1 {
		return a, ErrProfile
	}

	holder, err := der.Sequence(fields[1], 1, 1)
	if err != nil {
		return a, ErrProfile
	}

	if !der.Is(holder[0], asn1.ClassContextSpecific, acBaseCertificateID, true) && !der.Is(holder[0], asn1.ClassContextSpecific, acObjectDigestInfo, true) {
		return a, ErrProfile
	}

	a.holder = holder[0]

	a.issuer, err = acIssuer(fields[2])
	if err != nil {
		return a, err
	}

	a.method, err = signature.Algorithm(outer[1])
	if err != nil {
		return a, err
	}

	if hash, _, err := signature.Details(a.method); err != nil || hash == crypto.SHA1 {
		return a, ErrProfile
	}

	if _, err := acSerial(fields[4]); err != nil {
		return a, err
	}

	a.notBefore, a.notAfter, err = acValidity(fields[5])
	if err != nil {
		return a, err
	}

	if err := a.parseAttributes(fields[6]); err != nil {
		return a, err
	}

	if len(fields) == 8 {
		if err := a.parseExtensions(fields[7]); err != nil {
			return a, err
		}
	}

	if !der.Is(outer[2], asn1.ClassUniversal, asn1.TagBitString, false) || len(outer[2].Bytes) < 2 || outer[2].Bytes[0] != 0 {
		return a, ErrProfile
	}

	a.signed, a.signature = outer[0].FullBytes, outer[2].Bytes[1:]

	return a, nil
}

func acIssuer(value asn1.RawValue) ([]byte, error) {
	if !der.Is(value, asn1.ClassContextSpecific, 0, true) {
		return nil, ErrProfile
	}

	fields, err := der.ChildrenLimit(value, 1)
	if err != nil || len(fields) != 1 {
		return nil, ErrProfile
	}

	return acDirectoryNameValue(fields[0])
}

func acDirectoryNameValue(value asn1.RawValue) ([]byte, error) {
	names, err := der.Sequence(value, 1, 1)
	if err != nil || !der.Is(names[0], asn1.ClassContextSpecific, acDirectoryName, true) {
		return nil, ErrProfile
	}

	fields, err := der.ChildrenLimit(names[0], 1)
	if err != nil || len(fields) != 1 || !der.Is(fields[0], asn1.ClassUniversal, asn1.TagSequence, true) || len(fields[0].Bytes) == 0 {
		return nil, ErrProfile
	}

	return fields[0].FullBytes, nil
}

func acSerial(value asn1.RawValue) (*big.Int, error) {
	var serial *big.Int
	if len(value.Bytes) > maximumAttributeSerialBytes || der.Decode(value, &serial) != nil || serial == nil || serial.Sign() <= 0 {
		return nil, ErrProfile
	}

	return serial, nil
}

func acValidity(value asn1.RawValue) (time.Time, time.Time, error) {
	fields, err := der.Sequence(value, 2, 2)
	if err != nil {
		return time.Time{}, time.Time{}, ErrProfile
	}

	var from, to time.Time
	for i, target := range []*time.Time{&from, &to} {
		// RFC 5755 requires seconds and Z with no fractional seconds.
		if !der.Is(fields[i], asn1.ClassUniversal, asn1.TagGeneralizedTime, false) || len(fields[i].Bytes) != len("20060102150405Z") || der.Decode(fields[i], target) != nil {
			return time.Time{}, time.Time{}, ErrProfile
		}
	}

	if to.Before(from) {
		return time.Time{}, time.Time{}, ErrProfile
	}

	return from, to, nil
}

func acOID(value asn1.RawValue) (asn1.ObjectIdentifier, error) {
	var oid asn1.ObjectIdentifier
	if len(value.FullBytes) > maximumAttributeOIDBytes || der.Decode(value, &oid) != nil {
		return nil, ErrProfile
	}

	return oid, nil
}

func (a *historicalAttributeCertificate) parseAttributes(value asn1.RawValue) error {
	fields, err := der.Sequence(value, 1, maximumAttributeCertificateAttributes)
	if err != nil {
		return err
	}

	a.attributes = make([]asn1.ObjectIdentifier, 0, len(fields))

	seen := make(map[string]bool, len(fields))
	for _, field := range fields {
		pair, err := der.Sequence(field, 2, 2)
		if err != nil {
			return err
		}

		oid, err := acOID(pair[0])
		if err != nil || seen[oid.String()] {
			return ErrProfile
		}

		seen[oid.String()] = true
		a.attributes = append(a.attributes, oid)

		if err := a.parseAttributeValues(oid, pair[1]); err != nil {
			return err
		}
	}

	return nil
}

func (a *historicalAttributeCertificate) parseAttributeValues(oid asn1.ObjectIdentifier, value asn1.RawValue) error {
	values, err := der.SetFields(value, asn1.ClassUniversal, asn1.TagSet, maximumAttributeCertificateValues)
	if err != nil || len(values) == 0 {
		return ErrProfile
	}

	if oid.String() != acRoleOID {
		a.needsValuePolicy = true

		return nil
	}

	for _, encoded := range values {
		qualified, err := parseACRole(encoded)
		if err != nil {
			return err
		}

		a.needsValuePolicy = a.needsValuePolicy || qualified
	}

	return nil
}

func parseACRole(value asn1.RawValue) (bool, error) {
	fields, err := der.Sequence(value, 1, 2)
	if err != nil {
		return false, err
	}

	qualified := len(fields) == 2
	if qualified && (!der.Is(fields[0], asn1.ClassContextSpecific, acRoleAuthority, true) || len(fields[0].Bytes) == 0) {
		return false, ErrProfile
	}

	role, err := der.Explicit(fields[len(fields)-1], acRoleName)
	if err != nil || !der.Is(role, asn1.ClassContextSpecific, acURI, false) || len(role.Bytes) == 0 || len(role.Bytes) > maximumACRoleURIBytes {
		return false, ErrProfile
	}

	uri := string(role.Bytes)
	if uriref.Validate(uri) != nil {
		return false, ErrProfile
	}

	parsed, err := url.Parse(uri)
	if err != nil || !parsed.IsAbs() {
		return false, ErrProfile
	}

	return qualified, nil
}

func (a *historicalAttributeCertificate) parseExtensions(value asn1.RawValue) error {
	fields, err := der.Sequence(value, 1, maximumAttributeCertificateExtensions)
	if err != nil {
		return err
	}

	seen := make(map[string]bool, len(fields))
	for _, field := range fields {
		var ext pkix.Extension
		if der.Decode(field, &ext) != nil || seen[ext.Id.String()] || !validACExtension(field, ext) {
			return ErrProfile
		}

		seen[ext.Id.String()] = true
		if ext.Id.String() == acAuthorityKeyIdentifier {
			a.authorityKeyID, err = parseACAuthorityKeyID(ext.Value)
			if err != nil {
				return err
			}
		}
	}

	a.noRevAvail = seen[acNoRevAvail]
	if a.noRevAvail && (seen[acCRLDistributionPoints] || seen[acAuthorityInfoAccess]) {
		return ErrProfile
	}

	return nil
}

func parseACAuthorityKeyID(raw []byte) ([]byte, error) {
	value, err := der.Read(raw, maximumACAuthorityKeyID+8)
	if err != nil {
		return nil, err
	}

	fields, err := der.Sequence(value, 1, 1)
	if err != nil || !der.Is(fields[0], asn1.ClassContextSpecific, 0, false) || len(fields[0].Bytes) == 0 || len(fields[0].Bytes) > maximumACAuthorityKeyID {
		return nil, ErrProfile
	}

	return fields[0].Bytes, nil
}

func validACExtension(raw asn1.RawValue, ext pkix.Extension) bool {
	fields, err := der.Sequence(raw, 2, 3)
	if err != nil || len(fields) == 3 && !ext.Critical {
		return false // An explicit false violates DER DEFAULT omission.
	}

	switch ext.Id.String() {
	case acNoRevAvail:
		return !ext.Critical && bytes.Equal(ext.Value, []byte{asn1.TagNull, 0})
	case acTargetInformation, acAAControls:
		return false // This profile does not select targeted or delegated attributes.
	default:
		return !ext.Critical
	}
}

func (p *historicalSignerAttributes) verifyX509AttributeCertificate(ctx context.Context, element document.Element, signer *x509.Certificate, state *historical.Report) ([sha256.Size]byte, error) {
	raw, err := decodeElementBase64(ctx, element, maximumRoleCertificateLexicalBytes, maximumCertificateBytes)
	if err != nil {
		return [sha256.Size]byte{}, err
	}

	a, err := parseHistoricalAttributeCertificate(raw)
	if err != nil {
		return [sha256.Size]byte{}, err
	}

	if state.Best.IsZero() || state.Best.Before(a.notBefore) || state.Best.After(a.notAfter) {
		return [sha256.Size]byte{}, fmt.Errorf("%w: attribute certificate validity", ErrProfile)
	}

	authority, err := p.findAttributeAuthority(ctx, a)
	if err != nil {
		return [sha256.Size]byte{}, err
	}

	if err := verifyAttributeHolder(ctx, a.holder, signer, state, authority.holderPins); err != nil {
		return [sha256.Size]byte{}, err
	}

	if err := authority.verify(ctx, a, signer, state.Best); err != nil {
		return [sha256.Size]byte{}, err
	}

	return sha256.Sum256(authority.cert.Raw), nil
}

func (p *historicalSignerAttributes) findAttributeAuthority(ctx context.Context, a historicalAttributeCertificate) (*historicalAuthority, error) {
	var chosen *historicalAuthority

	for i := range p.authorities {
		issuer := &p.authorities[i]

		equal, err := x509name.Equal(ctx, a.issuer, issuer.cert.RawSubject)
		if err != nil {
			return nil, err
		}

		if !equal || len(a.authorityKeyID) != 0 && !bytes.Equal(a.authorityKeyID, issuer.cert.SubjectKeyId) || signature.Verify(issuer.cert.PublicKey, a.method, a.signed, a.signature) != nil {
			continue
		}

		if chosen != nil {
			return nil, fmt.Errorf("%w: ambiguous attribute authority", ErrProfile)
		}

		chosen = issuer
	}

	if chosen == nil {
		return nil, fmt.Errorf("%w: attribute certificate issuer or signature", ErrProfile)
	}

	return chosen, ctx.Err()
}

func verifyAttributeHolder(ctx context.Context, holder asn1.RawValue, signer *x509.Certificate, state *historical.Report, pins [][sha256.Size]byte) error {
	if holder.Tag == acObjectDigestInfo {
		return verifyAttributeHolderDigest(holder, signer)
	}

	fields, err := der.ChildrenLimit(holder, 2)
	if err != nil || len(fields) != 2 {
		return ErrProfile
	}

	issuer, err := acDirectoryNameValue(fields[0])
	if err != nil {
		return err
	}

	serial, err := acSerial(fields[1])
	if err != nil {
		return err
	}

	// Use the chosen certificate chain to distinguish different issuers with
	// the same DN and serial namespace. Never use an embedded untrusted issuer.
	chain := state.Current.ChainDER()
	if state.Past != nil {
		chain = state.Past.Path().ChainDER()
	}

	equal, err := x509name.Equal(ctx, issuer, signer.RawIssuer)
	if err != nil {
		return err
	}

	if !equal || serial.Cmp(signer.SerialNumber) != 0 || len(chain) < 2 || !slices.Contains(pins, sha256.Sum256(chain[1])) {
		return fmt.Errorf("%w: attribute holder does not bind to authenticated signer", ErrProfile)
	}

	return nil
}

func verifyAttributeHolderDigest(holder asn1.RawValue, signer *x509.Certificate) error {
	fields, err := der.ChildrenLimit(holder, 3)
	if err != nil || len(fields) != 3 {
		return ErrProfile
	}

	var target asn1.Enumerated
	if der.Decode(fields[0], &target) != nil || target != acPublicKeyCertificate {
		return ErrProfile
	}

	digestAlgorithm, err := signature.Algorithm(fields[1])
	if err != nil {
		return err
	}

	algorithm, err := signature.Hash(digestAlgorithm, false)
	if err != nil {
		return err
	}

	if !der.Is(fields[2], asn1.ClassUniversal, asn1.TagBitString, false) || len(fields[2].Bytes) != algorithm.Size()+1 || fields[2].Bytes[0] != 0 {
		return ErrProfile
	}

	h := algorithm.New()
	_, _ = h.Write(signer.Raw)

	if !bytes.Equal(h.Sum(nil), fields[2].Bytes[1:]) {
		return fmt.Errorf("%w: attribute holder certificate digest", ErrProfile)
	}

	return nil
}

func (a *historicalAuthority) verify(ctx context.Context, value historicalAttributeCertificate, signer *x509.Certificate, at time.Time) error {
	if value.needsValuePolicy && a.policy.Authorize == nil {
		return fmt.Errorf("%w: attribute type or authority qualifier requires application validation", ErrProfile)
	}

	for _, oid := range value.attributes {
		if !slices.ContainsFunc(a.policy.AllowedAttributeOIDs, oid.Equal) {
			return fmt.Errorf("%w: attribute authority not authorized for %s", ErrProfile, oid)
		}
	}

	result, _, err := a.policy.PKI.Verify(ctx, a.cert.Raw, at, a.policy.Evidence)
	if err != nil {
		return err
	}

	if result.RevocationStatus() != pki.Valid {
		return fmt.Errorf("%w: attribute authority revocation status unavailable", ErrProfile)
	}

	if err := rejectAttributeAuthorityDelegation(result.ChainDER()); err != nil {
		return err
	}

	input := func() HistoricalAttributeCertificateInput {
		return HistoricalAttributeCertificateInput{CertificateDER: bytes.Clone(value.encoded), AuthorityCertificateDER: bytes.Clone(a.cert.Raw), SignerCertificateDER: bytes.Clone(signer.Raw), ValidationTime: at}
	}

	if err := a.checkRevocation(ctx, value, input); err != nil {
		return err
	}

	if err := ctx.Err(); err != nil {
		return err
	}

	if a.policy.Authorize != nil {
		if err := a.policy.Authorize(ctx, input()); err != nil {
			return err
		}
	}

	return ctx.Err()
}

func rejectAttributeAuthorityDelegation(chain [][]byte) error {
	for _, raw := range chain {
		certificate, err := cert(raw)
		if err != nil {
			return err
		}

		for _, extension := range certificate.Extensions {
			if extension.Id.String() == acAAControls {
				return fmt.Errorf("%w: unsupported attribute authority delegation controls", ErrProfile)
			}
		}
	}

	return nil
}

func (a *historicalAuthority) checkRevocation(ctx context.Context, value historicalAttributeCertificate, input func() HistoricalAttributeCertificateInput) error {
	if value.noRevAvail {
		if a.policy.MaxNoRevocationLifetime == 0 || value.notAfter.Sub(value.notBefore) > a.policy.MaxNoRevocationLifetime {
			return fmt.Errorf("%w: noRevAvail not authorized", ErrProfile)
		}

		return nil
	}

	if a.policy.CheckRevocation == nil {
		return fmt.Errorf("%w: offline attribute certificate status is missing", ErrProfile)
	}

	return a.policy.CheckRevocation(ctx, input())
}
