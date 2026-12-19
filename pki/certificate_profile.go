package pki

import (
	"bytes"
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"

	"github.com/skarm/xmlsec/internal/der"
)

const (
	oidAuthorityAccess     = "1.3.6.1.5.5.7.1.1"
	oidSubjectAccess       = "1.3.6.1.5.5.7.1.11"
	oidSubjectNames        = "2.5.29.17"
	oidDirectoryAttributes = "2.5.29.9"
	oidCertificatePolicies = "2.5.29.32"
)

// Check fields which crypto/x509 does not expose or only partially decodes.
// No access description is dereferenced during validation.
func certificateProfile(ctx context.Context, c *x509.Certificate) error {
	if c.SerialNumber == nil || c.SerialNumber.Sign() <= 0 || c.SerialNumber.BitLen() > maxCertificateSerialBits || len(c.RawIssuer) <= 2 || c.NotAfter.Before(c.NotBefore) {
		return ErrCertificate
	}

	emptySubject := len(c.RawSubject) == 2
	for _, ext := range c.Extensions {
		if err := ctx.Err(); err != nil {
			return err
		}

		if err := certificateExtension(ctx, c, ext); err != nil {
			return fmt.Errorf("%w: extension %s: %w", ErrCertificate, ext.Id, err)
		}

		if ext.Critical && ext.Id.String() == oidSubjectNames {
			emptySubject = false
		}
	}

	if emptySubject {
		return ErrCertificate
	}

	return nil
}

func certificateExtension(ctx context.Context, c *x509.Certificate, e pkix.Extension) error {
	switch e.Id.String() {
	case oidAuthorityAccess, oidSubjectAccess:
		return validateAccess(ctx, e)
	case oidSubjectNames, oidIssuerAltName:
		v, err := der.Read(e.Value, certificateDERBytes)
		if err != nil {
			return err
		}

		_, err = parseGeneralNames(ctx, v, false)

		return err
	case oidDirectoryAttributes, oidCertificatePolicies:
		return validatePolicyOrAttributes(e)
	case oidAuthorityKeyIdentifier:
		if e.Critical {
			return ErrCertificate
		}

		_, err := parseCRLAuthority(ctx, e.Value)

		return err
	case "2.5.29.14":
		if e.Critical || len(c.SubjectKeyId) == 0 {
			return ErrCertificate
		}
	case "2.5.29.15":
		if c.KeyUsage == 0 || c.KeyUsage&x509.KeyUsageCertSign != 0 && !c.IsCA {
			return ErrCertificate
		}
	case "2.5.29.19":
		if !c.IsCA && (c.MaxPathLen > 0 || c.MaxPathLenZero) {
			return ErrCertificate
		}
	case "2.5.29.33":
		return validatePolicyMappings(c)
	case "2.5.29.30", "2.5.29.36", "2.5.29.54":
		if !c.IsCA {
			return ErrCertificate
		}
	case "2.5.29.37":
		if len(c.ExtKeyUsage)+len(c.UnknownExtKeyUsage) == 0 {
			return ErrCertificate
		}
	case oidFreshestCRL:
		if e.Critical {
			return ErrCertificate
		}

		_, err := parseCRLDistributionPoints(ctx, e.Value)

		return err
	}

	return nil
}

func validateAccess(ctx context.Context, e pkix.Extension) error {
	if e.Critical {
		return ErrEvidence
	}

	v, err := der.Read(e.Value, certificateDERBytes)
	if err != nil {
		return ErrEvidence
	}

	descriptions, err := der.Sequence(v, 1, 256)
	if err != nil {
		return ErrEvidence
	}

	for _, d := range descriptions {
		fields, err := der.Sequence(d, 2, 2)
		if err != nil || !der.Is(fields[0], 0, asn1.TagOID, false) {
			return ErrEvidence
		}

		if _, err := parseCRLGeneralName(ctx, fields[1]); err != nil {
			return err
		}
	}

	return nil
}

func validatePolicyOrAttributes(e pkix.Extension) error {
	attributes := e.Id.String() == oidDirectoryAttributes
	if attributes && e.Critical {
		return ErrCertificate
	}

	v, err := der.Read(e.Value, certificateDERBytes)
	if err != nil {
		return err
	}

	list, err := der.Sequence(v, 1, 256)
	if err != nil {
		return err
	}

	seen := map[string]bool{}

	for _, item := range list {
		fields, err := der.Sequence(item, 1, 2)
		if err != nil || !der.Is(fields[0], 0, asn1.TagOID, false) {
			return ErrCertificate
		}

		if attributes {
			if len(fields) != 2 {
				return ErrCertificate
			}

			values, err := der.SetFields(fields[1], 0, asn1.TagSet, 256)
			if err != nil || len(values) == 0 {
				return ErrCertificate
			}

			continue
		}

		id := string(fields[0].Bytes)
		if seen[id] {
			return ErrCertificate
		}

		seen[id] = true
		if len(fields) == 2 {
			if err := validateQualifiers(fields[1], e.Critical || id == anyPolicyKey); err != nil {
				return err
			}
		}
	}

	return nil
}

func validateQualifiers(v asn1.RawValue, strict bool) error {
	list, err := der.Sequence(v, 1, 256)
	if err != nil {
		return err
	}

	for _, q := range list {
		f, err := der.Sequence(q, 2, 2)
		if err != nil || !der.Is(f[0], 0, asn1.TagOID, false) {
			return ErrCertificate
		}

		switch {
		case der.OIDEqual(f[0], asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 2, 1}):
			if !der.Is(f[1], 0, asn1.TagIA5String, false) || !validCRLURI(string(f[1].Bytes)) {
				return ErrCertificate
			}
		case der.OIDEqual(f[0], asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 2, 2}):
			if err := validateUserNotice(f[1]); err != nil {
				return err
			}
		case strict:
			return ErrUnsupported
		}
	}

	return nil
}

// Match self-issued certificates using the same normalized name relation
// used during path construction. Keep signed bytes unchanged.
func selfIssued(c *x509.Certificate) bool {
	if bytes.Equal(c.RawIssuer, c.RawSubject) {
		return true
	}

	a, err := canonicalNameKey(context.Background(), c.RawIssuer)
	if err != nil {
		return false
	}

	b, err := canonicalNameKey(context.Background(), c.RawSubject)

	return err == nil && a == b
}

func validatePolicyMappings(c *x509.Certificate) error {
	if !c.IsCA || len(c.PolicyMappings) == 0 || len(c.PolicyMappings) > 256 {
		return ErrCertificate
	}

	for _, m := range c.PolicyMappings {
		if policyKey(m.IssuerDomainPolicy) == anyPolicyKey || policyKey(m.SubjectDomainPolicy) == anyPolicyKey {
			return ErrCertificate
		}
	}

	return nil
}

// UserNotice contains an optional NoticeReference followed by optional text.
// Accept overlong display text on input as required for legacy notices.
func validateUserNotice(v asn1.RawValue) error {
	fields, err := der.Sequence(v, 0, 2)
	if err != nil || len(fields) == 0 {
		return err
	}

	if der.Is(fields[0], 0, asn1.TagSequence, true) {
		ref, err := der.Sequence(fields[0], 2, 2)
		if err != nil || !displayText(ref[0]) {
			return ErrCertificate
		}

		nums, err := der.Sequence(ref[1], 0, 256)
		if err != nil {
			return err
		}

		for _, n := range nums {
			if !der.Is(n, 0, asn1.TagInteger, false) {
				return ErrCertificate
			}
		}

		fields = fields[1:]
	}

	if len(fields) > 1 || len(fields) == 1 && !displayText(fields[0]) {
		return ErrCertificate
	}

	return nil
}

func displayText(v asn1.RawValue) bool {
	if v.Class != 0 || v.IsCompound || len(v.Bytes) == 0 {
		return false
	}

	switch v.Tag {
	case asn1.TagUTF8String, asn1.TagIA5String, asn1.TagBMPString, der.TagVisibleString:
		return true
	}

	return false
}

// PolicyQualifier describes a signed certificatePolicies qualifier. Depth zero
// is the target. ValueDER is an owned copy of the complete qualifier value.
type PolicyQualifier struct {
	Depth              int
	Critical           bool
	Policy, Identifier x509.OID
	ValueDER           []byte
}

func checkQualifiers(ctx context.Context, chain []*x509.Certificate, p PathPolicy) error {
	for i, c := range chain {
		if i+1 == len(chain) {
			break
		}

		for _, e := range c.Extensions {
			if e.Id.String() != oidCertificatePolicies {
				continue
			}

			v, err := der.Read(e.Value, certificateDERBytes)
			if err != nil {
				return err
			}

			for policy := range der.ValidatedChildren(v) {
				f, err := der.Sequence(policy, 1, 2)
				if err != nil {
					return err
				}

				if len(f) == 1 {
					continue
				}

				if err := checkPolicyValues(ctx, p, i, e.Critical, f); err != nil {
					return err
				}
			}
		}
	}

	return ctx.Err()
}

func checkPolicyValues(ctx context.Context, p PathPolicy, i int, critical bool, f []asn1.RawValue) error {
	for qualifier := range der.ValidatedChildren(f[1]) {
		if err := ctx.Err(); err != nil {
			return err
		}

		q, err := der.Sequence(qualifier, 2, 2)
		if err != nil {
			return err
		}

		info := PolicyQualifier{Depth: i, Critical: critical, ValueDER: bytes.Clone(q[1].FullBytes)}
		if info.Policy.UnmarshalBinary(f[0].Bytes) != nil || info.Identifier.UnmarshalBinary(q[0].Bytes) != nil {
			return ErrCertificate
		}

		if err := p.CheckQualifier(ctx, info); err != nil {
			return err
		}
	}

	return nil
}
