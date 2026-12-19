package pki

import (
	"bytes"
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"time"

	"github.com/skarm/xmlsec/internal/der"
	"github.com/skarm/xmlsec/internal/signature"
	"github.com/skarm/xmlsec/internal/x509name"
)

const (
	crlRefID      = 3
	responsesID   = 4
	locatorID     = 7
	preferencesID = 8
	extendedID    = 9
)

func ocspOID(n int) asn1.ObjectIdentifier {
	return asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, n}
}

func ocspExtension(n int, value []byte) []byte {
	return der.Seq(der.OID(ocspOID(n)), der.Octets(value))
}

// OCSPCRLReference is a signed hint, never a source of trust or network
// requests. Number is a non-negative decimal integer, empty when absent.
type OCSPCRLReference struct {
	URL    string
	Number string
	Time   time.Time
}

func parseCRLReference(raw []byte) (OCSPCRLReference, error) {
	var ref OCSPCRLReference

	v, err := der.Read(raw, maximumOCSPRequestBytes)
	if err != nil {
		return ref, ErrEvidence
	}

	fields, err := der.Sequence(v, 0, 3)
	if err != nil {
		return ref, ErrEvidence
	}

	last := -1

	for _, f := range fields {
		inner, err := der.Explicit(f, f.Tag)
		if err != nil || f.Tag <= last {
			return ref, ErrEvidence
		}

		last = f.Tag
		switch f.Tag {
		case 0:
			if !der.Is(inner, 0, asn1.TagIA5String, false) || len(inner.Bytes) == 0 {
				return ref, ErrEvidence
			}

			ref.URL = string(inner.Bytes)
		case 1:
			var n *big.Int
			if len(inner.Bytes) > 21 || der.Decode(inner, &n) != nil || n.Sign() < 0 || n.BitLen() > 160 {
				return ref, ErrEvidence
			}

			ref.Number = n.String()
		case 2:
			ref.Time, err = generalized(inner)
			if err != nil {
				return ref, err
			}
		default:
			return ref, ErrEvidence
		}
	}

	return ref, nil
}

func (ref OCSPCRLReference) encode() ([]byte, error) {
	var fields [][]byte

	if ref.URL != "" {
		if len(ref.URL) > 4096 {
			return nil, ErrPolicy
		}

		fields = append(fields, der.Ctx(0, der.Wrap(0, asn1.TagIA5String, false, []byte(ref.URL))))
	}

	if ref.Number != "" {
		if len(ref.Number) > 49 {
			return nil, ErrPolicy
		}

		n, ok := new(big.Int).SetString(ref.Number, 10)
		if !ok {
			return nil, ErrPolicy
		}

		b, _ := asn1.Marshal(n)
		fields = append(fields, der.Ctx(1, b))
	}

	if !ref.Time.IsZero() {
		b, err := genTime(ref.Time)
		if err != nil {
			return nil, err
		}

		fields = append(fields, der.Ctx(2, b))
	}

	raw := der.Seq(fields...)
	if _, err := parseCRLReference(raw); err != nil {
		return nil, ErrPolicy
	}

	return ocspExtension(crlRefID, raw), nil
}

type ocspNegotiation struct {
	types       []asn1.ObjectIdentifier
	preferences []asn1.RawValue
}

func (n *ocspNegotiation) parse(ext []pkix.Extension) error {
	for _, e := range ext {
		types := e.Id.Equal(ocspOID(responsesID))
		if !types && !e.Id.Equal(ocspOID(preferencesID)) {
			continue
		}

		v, err := der.Read(e.Value, maximumOCSPRequestBytes)
		if err != nil {
			return ErrEvidence
		}

		fields, err := der.Sequence(v, 1, maximumOCSPExtensions)
		if err != nil {
			return ErrEvidence
		}

		if err := n.add(fields, types); err != nil {
			return err
		}
	}

	if len(n.types) > 0 {
		for _, oid := range n.types {
			if oid.Equal(oidOCSPBasic()) {
				return nil
			}
		}

		return ErrUnsupported
	}

	return nil
}

// PreferredSignatures returns the ordered DER PreferredSignatureAlgorithm values.
func (r *OCSPRequestMessage) PreferredSignatures() [][]byte {
	if r == nil || len(r.negotiation.preferences) == 0 {
		return nil
	}

	out := make([][]byte, 0, len(r.negotiation.preferences))
	for _, p := range r.negotiation.preferences {
		out = append(out, bytes.Clone(p.FullBytes))
	}

	return out
}

// AcceptableResponses returns the requested response types, or nil if omitted.
func (r *OCSPRequestMessage) AcceptableResponses() []asn1.ObjectIdentifier {
	if r == nil || len(r.negotiation.types) == 0 {
		return nil
	}

	out := make([]asn1.ObjectIdentifier, 0, len(r.negotiation.types))
	for _, id := range r.negotiation.types {
		out = append(out, append(asn1.ObjectIdentifier(nil), id...))
	}

	return out
}

// ServiceLocator returns the untrusted issuer Name and optional authority
// information access sequence in DER. No destination is contacted.
func (r *OCSPRequestMessage) ServiceLocator(index int) (issuer, aia []byte) {
	if r == nil || index < 0 || index >= len(r.locators) {
		return nil, nil
	}

	l := r.locators[index]

	return bytes.Clone(l[0]), bytes.Clone(l[1])
}

func parseLocator(ext []pkix.Extension) ([2][]byte, error) {
	var out [2][]byte

	for _, e := range ext {
		if !e.Id.Equal(ocspOID(locatorID)) {
			continue
		}

		v, err := der.Read(e.Value, maximumOCSPRequestBytes)
		if err != nil {
			return out, ErrEvidence
		}

		fields, err := der.Sequence(v, 1, 2)
		if err != nil {
			return out, ErrEvidence
		}

		if _, err := x509name.Key(context.Background(), fields[0].FullBytes); err != nil {
			return out, ErrEvidence
		}

		out[0] = fields[0].FullBytes
		if len(fields) == 2 {
			access, err := der.Sequence(fields[1], 1, maximumOCSPExtensions)
			if err != nil {
				return out, ErrEvidence
			}

			for _, a := range access {
				parts, err := der.Sequence(a, 2, 2)
				if err != nil || !der.Is(parts[0], 0, asn1.TagOID, false) {
					return out, ErrEvidence
				}

				if _, err := parseCRLGeneralName(context.Background(), parts[1]); err != nil {
					return out, ErrEvidence
				}
			}

			out[1] = fields[1].FullBytes
		}
	}

	return out, nil
}

func requestHints(o OCSPRequestOptions) ([]byte, error) {
	var fields [][]byte
	if len(o.Nonce) > 0 {
		fields = append(fields, ocspExtension(2, der.Octets(o.Nonce)))
	}

	if len(o.AcceptableResponses) > maximumOCSPExtensions || len(o.PreferredSignatures) > maximumOCSPExtensions {
		return nil, ErrPolicy
	}

	if len(o.AcceptableResponses) > 0 {
		for _, id := range o.AcceptableResponses {
			if len(id) > 64 {
				return nil, ErrPolicy
			}
		}

		raw, err := asn1.Marshal(o.AcceptableResponses)
		if err != nil {
			return nil, ErrPolicy
		}

		fields = append(fields, ocspExtension(responsesID, raw))
	}

	if len(o.PreferredSignatures) > 0 {
		for _, p := range o.PreferredSignatures {
			v, err := der.Read(p, 2048)
			if err != nil || !der.Is(v, 0, asn1.TagSequence, true) {
				return nil, ErrPolicy
			}
		}

		fields = append(fields, ocspExtension(preferencesID, der.Seq(o.PreferredSignatures...)))
	}

	if len(fields) == 0 {
		return nil, nil
	}

	raw := der.Seq(fields...)

	v, err := der.Read(raw, maximumOCSPRequestBytes)
	if err != nil {
		return nil, ErrPolicy
	}

	ext, err := extensions(v)

	var n ocspNegotiation
	if err != nil || n.parse(ext) != nil {
		return nil, ErrPolicy
	}

	return der.Ctx(ocspRequestExtensionsTag, raw), nil
}

// Explicit responder settings take precedence over unauthenticated hints.
func (n ocspNegotiation) selectSignature(c *x509.Certificate, o *OCSPBatchResponseOptions) {
	if len(n.preferences) == 0 || o.Hash != 0 || o.RSAPSS {
		return
	}

	v, err := der.Read(c.RawSubjectPublicKeyInfo, maximumOCSPPublicKeyDERBytes)
	if err != nil {
		return
	}

	key, err := der.Sequence(v, 2, 2)
	if err != nil {
		return
	}

	for _, p := range n.preferences {
		parts, _ := der.Sequence(p, 1, 2)
		if len(parts) == 2 && !bytes.Equal(parts[1].FullBytes, key[0].FullBytes) {
			continue
		}

		a, _ := signature.Algorithm(parts[0])

		h, _, err := signature.Details(a)
		if err != nil {
			continue
		}

		pss := a.Algorithm.Equal(signature.PSS())

		chosen, err := signature.Select(c.PublicKey, h, pss)
		if err == nil && chosen.Algorithm.Equal(a.Algorithm) {
			o.Hash = h
			o.RSAPSS = pss

			return
		}
	}
}

func (n *ocspNegotiation) add(fields []asn1.RawValue, types bool) error {
	for _, f := range fields {
		if types {
			var oid asn1.ObjectIdentifier
			if der.Decode(f, &oid) != nil {
				return ErrEvidence
			}

			n.types = append(n.types, oid)
		} else {
			parts, err := der.Sequence(f, 1, 2)
			if err != nil {
				return ErrEvidence
			}

			for _, part := range parts {
				if _, err := signature.Algorithm(part); err != nil {
					return ErrEvidence
				}
			}

			n.preferences = append(n.preferences, f)
		}
	}

	return nil
}
