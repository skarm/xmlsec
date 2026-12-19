package cms

import (
	"bytes"
	"context"
	"encoding/asn1"

	"github.com/skarm/xmlsec/internal/der"
)

// originatorVersion checks the IMPLICIT [0] OriginatorInfo and derives the
// outer version without using the bag for authentication or key selection.
func originatorVersion(ctx context.Context, raw []byte, l Limits, auth bool) (int, error) {
	if len(raw) == 0 {
		return 0, nil
	}

	v, err := der.Read(raw, l.MaxBytes)
	if err != nil || !der.Is(v, asn1.ClassContextSpecific, 0, true) {
		return 0, ErrSyntax
	}

	fields, err := der.ChildrenLimit(v, 2)
	if err != nil {
		return 0, ErrSyntax
	}

	bag := SignedData{limits: l}
	if len(fields) > 0 && der.Is(fields[0], asn1.ClassContextSpecific, 0, true) {
		if _, err := bag.parseCertificateBag(ctx, fields[0], l); err != nil {
			return 0, err
		}

		fields = fields[1:]
	}

	if len(fields) > 0 {
		if len(fields) != 1 {
			return 0, ErrSyntax
		}

		if err := bag.parseRevocations(ctx, fields[0]); err != nil {
			return 0, err
		}
	}

	if auth {
		switch bag.bagVersion {
		case 5:
			return 3, nil
		case 4:
			return 1, nil
		default:
			return 0, nil
		}
	}

	return max(2, bag.bagVersion-1), nil
}

func parseUnprotected(v asn1.RawValue, l Limits) ([]Attribute, error) {
	if len(v.FullBytes) > maximumAttributeBytes {
		return nil, ErrPolicy
	}

	attrs, err := parseAttributes(v, encryptedContentUnprotectedTag, l.MaxAttributes)
	if err != nil || len(attrs) == 0 {
		return nil, ErrSyntax
	}

	for _, a := range attrs {
		if a.OID.Equal(oidCountersignature()) {
			return nil, ErrSyntax
		}
	}

	return attrs, nil
}

func unprotectedDER(attrs []Attribute, l Limits) ([]byte, error) {
	if len(attrs) == 0 {
		return nil, nil
	}

	raw, err := encodeAttributeSet(attrs, l.MaxAttributes, unsignedAttributesTag)
	if err != nil || len(raw) > maximumAttributeBytes {
		return nil, ErrPolicy
	}

	raw[0] = encodedContext0Tag + encryptedContentUnprotectedTag

	return raw, nil
}

// UnprotectedAttributes returns a private copy of unauthenticated metadata.
func (d *EncryptedData) UnprotectedAttributes() []Attribute {
	if d == nil {
		return nil
	}

	return cloneAttributes(d.data.unprotected)
}

// UnprotectedAttributes returns a private copy of unauthenticated metadata.
func (d *EnvelopedData) UnprotectedAttributes() []Attribute {
	if d == nil {
		return nil
	}

	return cloneAttributes(d.data.unprotected)
}

// OriginatorInfoDER returns untrusted, implicitly tagged originator metadata.
func (d *EnvelopedData) OriginatorInfoDER() []byte {
	if d == nil {
		return nil
	}

	return bytes.Clone(d.originator)
}

// OriginatorInfoDER returns untrusted, implicitly tagged originator metadata.
func (a *AuthenticatedData) OriginatorInfoDER() []byte {
	if a == nil {
		return nil
	}

	return bytes.Clone(a.originator)
}
