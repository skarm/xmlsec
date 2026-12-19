package cms

import (
	"bytes"
	"context"
	"encoding/asn1"

	"github.com/skarm/xmlsec/internal/der"
	"github.com/skarm/xmlsec/internal/signature"
	"github.com/skarm/xmlsec/internal/x509crl"
)

// BagChoice is an unauthenticated CMS choice, including the original implicit
// tag. Tag is -1 for a CRL, otherwise the context-specific tag number.
// Format identifies an OtherCertificateFormat or OtherRevocationInfoFormat.
type BagChoice struct {
	Tag    int
	Format asn1.ObjectIdentifier
	DER    []byte
}

func cloneChoices(in []BagChoice) []BagChoice {
	out := make([]BagChoice, len(in))
	for i, c := range in {
		out[i] = BagChoice{c.Tag, append(asn1.ObjectIdentifier(nil), c.Format...), bytes.Clone(c.DER)}
	}

	return out
}

// ExtraCertificates returns extended (0), attribute v1 (1), attribute v2 (2)
// and other (3) choices for inspection only. Their signatures are unchecked.
func (s *SignedData) ExtraCertificates() []BagChoice {
	if s == nil {
		return nil
	}

	return cloneChoices(s.extraCertificates)
}

// RevocationChoices returns untrusted CRLs and other (1) revocation data.
// TrustOptions.UseEmbeddedRevocation opts into verification of these inputs.
func (s *SignedData) RevocationChoices() []BagChoice {
	if s == nil {
		return nil
	}

	return cloneChoices(s.revocations)
}

func (c *BagChoice) parseOther(v asn1.RawValue) bool {
	f, err := der.ChildrenLimit(v, 2)
	return err == nil && len(f) == 2 && der.Decode(f[0], &c.Format) == nil
}

func (s *SignedData) parseRevocations(ctx context.Context, v asn1.RawValue) error {
	fields, err := der.SetFields(v, asn1.ClassContextSpecific, 1, maximumEvidenceCRLs)
	if err != nil || len(fields) == 0 {
		return ErrSyntax
	}

	for _, f := range fields {
		if err := ctx.Err(); err != nil {
			return err
		}

		c := BagChoice{Tag: -1, DER: f.FullBytes}
		if der.Is(f, asn1.ClassContextSpecific, 1, true) {
			if !c.parseOther(f) {
				return ErrSyntax
			}

			c.Tag = 1
			s.bagVersion = 5
		} else if !der.Is(f, 0, asn1.TagSequence, true) {
			return ErrSyntax
		} else if _, err := x509crl.ParseEvidence(c.DER, len(c.DER)); err != nil {
			return ErrSyntax
		}

		s.revocations = append(s.revocations, c)
	}

	return nil
}

func (s *SignedData) addCertificateChoice(v asn1.RawValue) bool {
	if !v.IsCompound || v.Tag < 0 || v.Tag > 3 {
		return false
	}

	c := BagChoice{Tag: v.Tag, DER: v.FullBytes}
	if v.Tag == 3 {
		if !c.parseOther(v) {
			return false
		}
	} else if !validSignedChoice(v) {
		return false
	}

	versions := [...]int{1, 3, 4, 5}
	s.bagVersion = max(s.bagVersion, versions[v.Tag])
	s.extraCertificates = append(s.extraCertificates, c)

	return true
}

// Inspect the signed envelope only. RFC 5652 section 12.2 defines the
// AttributeCertificateVersion1 module imported in 12.1 (erratum 6546).
// Its DEFAULT v1 is absent in DER, whereas v2 carries INTEGER 1.
func validSignedChoice(v asn1.RawValue) bool {
	f, err := der.ChildrenLimit(v, 3)
	if err != nil || len(f) != 3 || !der.Is(f[2], 0, asn1.TagBitString, false) || len(f[2].Bytes) < 2 {
		return false
	}

	if _, err := signature.Algorithm(f[1]); err != nil {
		return false
	}

	info, err := der.Sequence(f[0], 3, 9)
	if err != nil {
		return false
	}

	if v.Tag == 0 {
		return len(info) == 3 && bytes.Equal(info[0].FullBytes, der.Int(0)) && der.Is(info[1], 0, asn1.TagSequence, true) && der.Is(info[2], 0, asn1.TagSet, true)
	}

	return validAttributeInfo(v.Tag, info, f[1])
}

func validAttributeInfo(tag int, info []asn1.RawValue, algorithm asn1.RawValue) bool {
	if tag == 2 {
		if !bytes.Equal(info[0].FullBytes, der.Int(1)) {
			return false
		}

		info = info[1:]
		if !der.Is(info[0], 0, asn1.TagSequence, true) {
			return false
		}
	} else {
		subject, err := der.Explicit(info[0], info[0].Tag)
		if err != nil || info[0].Tag > 1 || !der.Is(subject, 0, asn1.TagSequence, true) || len(subject.Bytes) == 0 {
			return false
		}
	}

	if len(info) < 6 || len(info) > 8 || len(info[0].Bytes) == 0 || len(info[1].Bytes) == 0 || !(der.Is(info[1], 0, asn1.TagSequence, true) || tag == 2 && der.Is(info[1], 2, 0, true)) {
		return false
	}

	validity, err := der.Sequence(info[4], 2, 2)
	if err != nil || !der.Is(validity[0], 0, asn1.TagGeneralizedTime, false) || !der.Is(validity[1], 0, asn1.TagGeneralizedTime, false) {
		return false
	}

	tail := info[6:]
	if len(tail) > 0 && der.Is(tail[0], 0, asn1.TagBitString, false) {
		tail = tail[1:]
	}

	return (len(tail) == 0 || len(tail) == 1 && der.Is(tail[0], 0, asn1.TagSequence, true)) && bytes.Equal(info[2].FullBytes, algorithm.FullBytes) && der.Is(info[3], 0, asn1.TagInteger, false) && der.Is(info[5], 0, asn1.TagSequence, true)
}

func (e *signedDataEncoder) addChoices(ctx context.Context, o SignOptions) error {
	if len(o.CertificateChoicesDER) > e.limits.MaxCertificates-len(e.certs) || o.OmitCertificates && len(o.CertificateChoicesDER) > 0 || len(o.RevocationChoicesDER) > maximumEvidenceCRLs {
		return ErrPolicy
	}

	remaining := e.limits.MaxBytes
	for _, group := range [][][]byte{e.certs, o.CertificateChoicesDER, o.RevocationChoicesDER} {
		for _, raw := range group {
			if len(raw) == 0 || len(raw) > remaining {
				return ErrPolicy
			}

			remaining -= len(raw)
		}
	}

	var bag SignedData

	for _, raw := range o.CertificateChoicesDER {
		if err := ctx.Err(); err != nil {
			return err
		}

		value, err := der.Read(bytes.Clone(raw), e.limits.MaxBytes)
		if err != nil || value.Class != asn1.ClassContextSpecific || !bag.addCertificateChoice(value) || !e.certSeen.add(value.FullBytes) {
			return ErrSyntax
		}

		e.certs = append(e.certs, value.FullBytes)
	}

	if len(o.RevocationChoicesDER) > 0 {
		for _, raw := range o.RevocationChoicesDER {
			if _, err := der.Read(raw, e.limits.MaxBytes); err != nil {
				return ErrSyntax
			}
		}

		e.revocations = der.Set(o.RevocationChoicesDER...)
		e.revocations[0] = 0xa1 // IMPLICIT [1] RevocationInfoChoices.

		value, err := der.Read(e.revocations, e.limits.MaxBytes)
		if err != nil {
			return ErrSyntax
		}

		if err := bag.parseRevocations(ctx, value); err != nil {
			return err
		}
	}

	e.bagVersion = bag.bagVersion

	return nil
}
