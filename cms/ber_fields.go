package cms

import (
	"bytes"
	"context"
	"encoding/asn1"
	"slices"

	"github.com/skarm/xmlsec/internal/ber"
	"github.com/skarm/xmlsec/internal/der"
)

// Keep DER islands byte-for-byte, including those nested in countersignatures.
// Normalizing their signed bytes before verification would authenticate a
// different representation from the one supplied by the caller.
type berRole uint8

const (
	plainField berRole = iota
	opaqueDER
	signerSet
	signerField
	unsignedSet
	unsignedAttribute
	signedBag
	originatorBag
	implicitSet
)

func bodyRole(t asn1.ObjectIdentifier, i, index, last int, tag byte) berRole {
	switch {
	case t.Equal(oidSignedData()):
		if i == last {
			return signerSet
		}

		if i > index {
			return signedBag
		}
	case t.Equal(oidAuthenticatedData()):
		if i == 1 && tag == 0xa0 {
			return originatorBag
		}

		if i == index+1 && tag == 0xa2 {
			return opaqueDER
		}

		if i == last && tag == 0xa3 {
			return implicitSet
		}
	case t.Equal(oidEnvelopedData()), t.Equal(oidEncryptedData()):
		if i == 1 && tag == 0xa0 {
			return originatorBag
		}

		if i > index {
			return implicitSet
		}
	}

	return plainField
}

func childRole(v ber.Value, role berRole, i int) berRole {
	switch role {
	case signerSet:
		return signerField
	case signerField:
		if i == 3 && v.Children[i].Tag == 0xa0 {
			return opaqueDER
		}

		if i >= 4 && v.Children[i].Tag == 0xa1 {
			return unsignedSet
		}
	case unsignedSet:
		return unsignedAttribute
	case unsignedAttribute:
		if i == 1 {
			if v.Children[0].Tag == asn1.TagOID && bytes.Equal(der.Wrap(0, asn1.TagOID, false, v.Children[0].Body), der.OID(oidCountersignature())) {
				return signerSet
			}
			// Unsigned time-stamp tokens and private attribute values may themselves be signed.
			return signedBag
		}
	case signedBag:
		return opaqueDER
	case originatorBag:
		return signedBag
	}

	return plainField
}

func normalizeField(ctx context.Context, v ber.Value, role berRole, limit int) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	if role == opaqueDER || v.Tag&31 == 31 {
		return v.Full, nil
	}

	if v.Tag == 0x24 {
		var out bytes.Buffer
		if err := ber.AppendOctets(ctx, v, &out, limit); err != nil {
			return nil, cmsBERError(err)
		}

		return der.Octets(out.Bytes()), nil
	}

	if v.Tag&0x20 == 0 {
		if len(v.Full) == len(der.Header(v.Tag, len(v.Body)))+len(v.Body) {
			return v.Full, nil
		}

		return append(der.Header(v.Tag, len(v.Body)), v.Body...), nil
	}

	parts := make([][]byte, len(v.Children))
	size := 0
	changed := false

	for i, child := range v.Children {
		part, err := normalizeField(ctx, child, childRole(v, role, i), limit)
		if err != nil {
			return nil, err
		}

		if len(part) > limit-size {
			return nil, ErrPolicy
		}

		size += len(part)
		parts[i] = part
		changed = changed || !bytes.Equal(part, child.Full)
	}

	if v.Tag == encodedSetTag || role == implicitSet || role == signedBag || role == unsignedSet {
		if !slices.IsSortedFunc(parts, bytes.Compare) {
			slices.SortFunc(parts, bytes.Compare)

			changed = true
		}
	}

	header := der.Header(v.Tag, size)
	if len(header) > limit-size {
		return nil, ErrPolicy
	}

	if !changed && len(v.Full) == len(header)+size && bytes.HasPrefix(v.Full, header) {
		return v.Full, nil
	}

	out := make([]byte, 0, len(header)+size)

	out = append(out, header...)
	for _, p := range parts {
		out = append(out, p...)
	}

	return out, nil
}
