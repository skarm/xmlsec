package keys

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"

	"github.com/skarm/xmlsec/cms"
	"github.com/skarm/xmlsec/internal/der"
)

// ArchiveOptions explicitly selects authenticated PFX import with additional
// bags. Set SignerDER and Trust together to require public-key integrity.
// Otherwise a valid password MAC is mandatory. The two modes never fall back.
type ArchiveOptions struct {
	Parse     PKCS12ParseOptions
	SignerDER []byte
	Trust     *cms.TrustOptions
	// Recipient decrypts inner EnvelopedData only after outer authentication.
	Recipient *cms.KeyTransportKey
}

// Archive contains all identities and bag metadata in traversal order.
// CRLs and bag attributes are untrusted. Clear secret values after use.
type Archive struct {
	Identities []*PKCS12Identity
	Bags       []Bag
}

// Bag preserves the type and original DER attribute SET for each bag.
// SecretDER contains the complete value identified by SecretType.
type Bag struct {
	Type          asn1.ObjectIdentifier
	AttributesDER []byte
	CRL           *x509.RevocationList
	SecretType    asn1.ObjectIdentifier
	SecretDER     []byte
}

type archiveState struct {
	options ArchiveOptions
	result  Archive
}

func oidEnvelope() asn1.ObjectIdentifier { return asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 3} }

func oidCRLBag() asn1.ObjectIdentifier {
	return asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 10, 1, 4}
}

func oidSecretBag() asn1.ObjectIdentifier {
	return asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 10, 1, 5}
}

func oidX509CRL() asn1.ObjectIdentifier { return asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 23, 1} }

// ParsePKCS12Archive accepts DER containers. Public integrity requires one
// attached data signature from an exact, explicitly trusted signer.
func ParsePKCS12Archive(ctx context.Context, data, password []byte, o ArchiveOptions, limits Limits) (*Archive, error) {
	if o.Parse.AllowBER || o.Parse.CertificateSHA256 != [sha256.Size]byte{} || (o.Trust == nil) != (len(o.SignerDER) == 0) {
		return nil, ErrPolicy
	}

	state, err := newPasswordState(ctx, password, limits)
	if err != nil {
		return nil, err
	}
	defer state.close()

	if !validPKCS12Password(password) {
		return nil, ErrPolicy
	}

	state.legacyPBE = o.Parse.AllowLegacyPBE
	state.allowLegacy = o.Parse.AllowLegacy
	state.allowNonDefaultMACKeyLength = o.Parse.AllowNonDefaultMACKeyLength

	n := pfxRequiredFields
	if o.Trust != nil {
		n--
	}

	f, err := archiveFields(data, state.limits, n)
	if err != nil {
		return nil, err
	}

	a := archiveState{options: o}

	var safe []byte
	if o.Trust != nil {
		safe, err = a.verifySigned(ctx, f[1].FullBytes)
		if err != nil {
			return nil, err
		}
		defer clear(safe)
	} else {
		safe, err = archiveData(f[1])
		if err != nil {
			return nil, err
		}

		if err = verifyPKCS12MAC(state, f[2], safe); err != nil {
			return nil, err
		}
	}

	a.result.Identities, err = parseAuthenticatedSafe(state, safe, o.Parse, &a)
	if err != nil {
		for _, b := range a.result.Bags {
			clear(b.SecretDER)
			clear(b.AttributesDER)
		}

		return nil, err
	}

	return &a.result, nil
}

func archiveFields(data []byte, l Limits, n int) ([]asn1.RawValue, error) {
	v, err := readDER(data, min(l.MaxInputBytes, l.MaxContainerBytes), l)
	if err != nil {
		return nil, err
	}

	f, err := der.Sequence(v, n, n)
	if err != nil {
		return nil, ErrFormat
	}

	if version, e := integer(f[0]); e != nil || version != pkcs12Version {
		return nil, ErrFormat
	}

	return f, nil
}

func archiveData(info asn1.RawValue) ([]byte, error) {
	oid, value, err := contentInfo(info)
	if err != nil || !oid.Equal(oidData()) || !der.Is(value, 0, asn1.TagOctetString, false) {
		return nil, ErrFormat
	}

	return value.Bytes, nil
}

// InspectUnauthenticatedPKCS12 returns only untrusted content type OIDs
// from a version 3 data PFX without MacData. It never imports keys.
func InspectUnauthenticatedPKCS12(data []byte, limits Limits) ([]asn1.ObjectIdentifier, error) {
	l, err := normalizeLimits(limits)
	if err != nil {
		return nil, err
	}

	f, err := archiveFields(data, l, 2)
	if err != nil {
		return nil, err
	}

	raw, err := archiveData(f[1])
	if err != nil {
		return nil, err
	}

	v, err := readDER(raw, l.MaxContainerBytes, l)
	if err != nil {
		return nil, err
	}

	infos, err := der.Sequence(v, 1, l.MaxContentInfos)
	if err != nil {
		return nil, derError(err)
	}

	out := make([]asn1.ObjectIdentifier, len(infos))
	for i, info := range infos {
		oid, _, err := contentInfo(info)
		if err != nil {
			return nil, err
		}

		out[i] = oid
	}

	return out, nil
}

func (a *archiveState) verifySigned(ctx context.Context, raw []byte) ([]byte, error) {
	signed, err := cms.Parse(ctx, raw, cms.Limits{})
	if err != nil || signed.Detached() || signed.SignerCount() != 1 {
		return nil, ErrFormat
	}

	verified, err := signed.VerifyWithTrust(ctx, [][]byte{a.options.SignerDER}, cms.VerifyOptions{ExpectedContentType: cms.DataOID()}, *a.options.Trust)
	if err != nil {
		return nil, err
	}

	return verified.Content(), nil
}

func (p *identityParser) enveloped(raw []byte) error {
	env, err := cms.ParseEnvelopedData(p.state.ctx, raw, cms.Limits{})
	if err != nil || env.Detached() || !env.ContentType().Equal(oidData()) {
		return ErrFormat
	}

	plain, err := env.DecryptUnauthenticated(p.state.ctx, *p.archive.options.Recipient, nil)
	if err != nil {
		return err
	}
	defer clear(plain[:cap(plain)])

	return p.safeContents(plain)
}

func (a *archiveState) readBag(f []asn1.RawValue, v asn1.RawValue, l Limits) ([]byte, bool, error) {
	var b Bag
	if der.Decode(f[0], &b.Type) != nil {
		return nil, false, ErrFormat
	}

	var id []byte

	if len(f) == safeBagMaximumFields {
		var err error

		id, err = archiveID(f[2])
		if err != nil {
			return nil, false, err
		}

		b.AttributesDER = f[2].FullBytes
	}

	extra := b.Type.Equal(oidCRLBag()) || b.Type.Equal(oidSecretBag())
	if extra {
		fields, err := der.Sequence(v, 2, 2)
		if err != nil {
			return nil, false, ErrFormat
		}

		value, err := der.Explicit(fields[1], 0)
		if err != nil {
			return nil, false, ErrFormat
		}

		if b.Type.Equal(oidCRLBag()) {
			if !der.OIDEqual(fields[0], oidX509CRL()) || !der.Is(value, 0, asn1.TagOctetString, false) {
				return nil, false, ErrFormat
			}

			b.CRL, err = ParseCRL(value.Bytes, l)
			if err != nil {
				return nil, false, err
			}

			if !bytes.Equal(b.CRL.Raw, value.Bytes) {
				return nil, false, ErrFormat
			}
		} else {
			if der.Decode(fields[0], &b.SecretType) != nil {
				return nil, false, ErrFormat
			}

			b.SecretDER = bytes.Clone(value.FullBytes)
		}
	}

	b.AttributesDER = bytes.Clone(b.AttributesDER)
	a.result.Bags = append(a.result.Bags, b)

	return id, extra, nil
}

func archiveID(set asn1.RawValue) ([]byte, error) {
	const maxAttrs = 64

	fields, err := der.SetFields(set, 0, asn1.TagSet, maxAttrs)
	if err != nil {
		return nil, ErrFormat
	}

	seen := map[string]bool{}

	var id []byte

	for _, field := range fields {
		parts, err := der.Sequence(field, 2, 2)

		var oid asn1.ObjectIdentifier
		if err != nil || der.Decode(parts[0], &oid) != nil || seen[oid.String()] {
			return nil, ErrFormat
		}

		seen[oid.String()] = true

		values, err := der.SetFields(parts[1], 0, asn1.TagSet, maxAttrs)
		if err != nil || len(values) == 0 {
			return nil, ErrFormat
		}

		if oid.Equal(oidLocalKeyID()) || oid.Equal(oidFriendlyName()) {
			val, err := bagID(asn1.RawValue{Class: 0, Tag: asn1.TagSet, IsCompound: true, Bytes: field.FullBytes})
			if err != nil {
				return nil, err
			}

			if oid.Equal(oidLocalKeyID()) {
				id = val
			}
		}
	}

	return id, nil
}
