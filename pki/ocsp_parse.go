package pki

import (
	"bytes"
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"time"

	"github.com/skarm/xmlsec/internal/der"
	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/signature"
)

const (
	generalizedTimeBytes            = 15
	maximumOCSPEmbeddedCertificates = 8
	maximumOCSPEntries              = 64
	reasonAACompromise              = 10
	reasonUnused                    = 7
)

type singleResponse struct {
	invalidity        time.Time
	hasEntryExtension bool
	hasReason         bool
	crl               OCSPCRLReference
	hasCRL            bool
	id                certID
	status            OCSPStatus
	this              time.Time
	next              time.Time
	revoked           time.Time
	archiveCutoff     time.Time
	reason            int
}

func (s *singleResponse) parseStatus(v asn1.RawValue) error {
	switch {
	case der.Is(v, asn1.ClassContextSpecific, 0, false) && len(v.Bytes) == 0:
		s.status = OCSPGood
	case der.Is(v, asn1.ClassContextSpecific, 2, false) && len(v.Bytes) == 0:
		s.status = OCSPUnknown
	case der.Is(v, asn1.ClassContextSpecific, 1, true):
		s.status = OCSPRevoked

		return s.parseRevokedInfo(v)
	default:
		return ErrEvidence
	}

	return nil
}

func (s *singleResponse) parseRevokedInfo(v asn1.RawValue) error {
	fields, err := der.Children(v)
	if err != nil || len(fields) < 1 || len(fields) > 2 {
		return ErrEvidence
	}

	s.revoked, err = generalized(fields[0])
	if err != nil {
		return err
	}

	if len(fields) == 1 {
		return nil
	}

	reason, err := der.Explicit(fields[1], 0)

	var code asn1.Enumerated
	if err != nil || der.Decode(reason, &code) != nil || !validReason(int(code)) {
		return ErrEvidence
	}

	s.hasReason = true
	s.reason = int(code)

	return nil
}

func (s *singleResponse) parseOptionalFields(fields []asn1.RawValue) error {
	i := 0
	if i < len(fields) && der.Is(fields[i], asn1.ClassContextSpecific, 0, true) {
		next, err := der.Explicit(fields[i], 0)
		if err != nil {
			return err
		}

		s.next, err = generalized(next)
		if err != nil {
			return err
		}

		i++
	}

	if i < len(fields) {
		x, err := der.Explicit(fields[i], 1)
		if err != nil {
			return err
		}

		ext, err := extensions(x)
		if err != nil {
			return err
		}

		if _, err := nonceFrom(ext, false); err != nil {
			return err
		}

		if err := s.parseSingleExtensions(ext); err != nil {
			return err
		}

		i++
	}

	if i != len(fields) {
		return ErrEvidence
	}

	return nil
}

func validReason(r int) bool { return r >= 0 && r <= reasonAACompromise && r != reasonUnused }

func generalized(v asn1.RawValue) (time.Time, error) {
	var t time.Time
	// RFC 6960 section 4.2.2.1 applies RFC 5280 section 4.1.2.5.2:
	// UTC, seconds present, and no fractional seconds. encoding/asn1 also
	// accepts BER time forms; successful decoding alone is insufficient.
	if !der.Is(v, asn1.ClassUniversal, asn1.TagGeneralizedTime, false) || len(v.Bytes) != generalizedTimeBytes || der.Decode(v, &t) != nil || t.Year() < 1 || string(v.Bytes) != t.UTC().Format(lexicon.ASN1GeneralizedTimeLayout) {
		return t, ErrEvidence
	}

	return t, nil
}

type parsedOCSP struct {
	extended bool
	tbs      []byte
	alg      pkix.AlgorithmIdentifier
	sig      []byte
	rid      asn1.RawValue
	produced time.Time
	entries  []singleResponse
	certs    []*x509.Certificate
	nonce    []byte
}

func (p *parsedOCSP) parseCertificates(v asn1.RawValue) error {
	x, err := der.Explicit(v, 0)
	if err != nil {
		return ErrEvidence
	}

	certificates, err := der.Sequence(x, 1, maximumOCSPEmbeddedCertificates)
	if err != nil {
		return ErrEvidence
	}

	for _, certificate := range certificates {
		c, err := parseBorrowedCertificate(certificate.FullBytes)
		if err != nil {
			return err
		}

		p.certs = append(p.certs, c)
	}

	return nil
}

func (p *parsedOCSP) parseResponseData(v asn1.RawValue) error {
	// The supported v1 ResponseData omits its default version; extensions are optional.
	const (
		responseDataRequiredFields = 3
		responseDataMaximumFields  = 4
	)

	fields, err := der.Sequence(v, responseDataRequiredFields, responseDataMaximumFields)
	if err != nil {
		return ErrEvidence
	}

	p.rid = fields[0]
	if !der.Is(p.rid, asn1.ClassContextSpecific, 1, true) && !der.Is(p.rid, asn1.ClassContextSpecific, 2, true) {
		return ErrUnsupported
	}

	p.produced, err = generalized(fields[1])
	if err != nil {
		return err
	}

	if err := p.parseEntries(fields[2]); err != nil {
		return err
	}

	if len(fields) == responseDataMaximumFields {
		return p.parseResponseExtensions(fields[3])
	}

	return nil
}

func (p *parsedOCSP) parseEntries(v asn1.RawValue) error {
	entries, err := der.Sequence(v, 1, maximumOCSPEntries)
	if err != nil {
		return ErrEvidence
	}

	for _, entry := range entries {
		s, err := parseSingle(entry)
		if err != nil {
			return err
		}

		p.entries = append(p.entries, s)
	}

	return nil
}

func (p *parsedOCSP) parseResponseExtensions(v asn1.RawValue) error {
	x, err := der.Explicit(v, 1)
	if err != nil {
		return ErrEvidence
	}

	ext, err := extensions(x)
	if err != nil {
		return err
	}

	for _, e := range ext {
		if e.Id.Equal(ocspOID(extendedID)) {
			if !bytes.Equal(e.Value, asn1.NullBytes) {
				return ErrEvidence
			}

			p.extended = true
		}
	}

	p.nonce, err = nonceFrom(ext, true)

	return err
}

func parseSingle(v asn1.RawValue) (singleResponse, error) {
	// CertID, certStatus and thisUpdate precede optional nextUpdate and extensions.
	const (
		singleResponseRequiredFields = 3
		singleResponseMaximumFields  = 5
	)

	fields, err := der.Sequence(v, singleResponseRequiredFields, singleResponseMaximumFields)
	if err != nil {
		return singleResponse{}, ErrEvidence
	}

	id, err := parseCertID(fields[0])
	if err != nil {
		return singleResponse{}, err
	}

	s := singleResponse{id: id}
	if err := s.parseStatus(fields[1]); err != nil {
		return s, err
	}

	s.this, err = generalized(fields[2])
	if err != nil {
		return s, err
	}

	if err := s.parseOptionalFields(fields[singleResponseRequiredFields:]); err != nil {
		return s, err
	}

	return s, nil
}

func parseOCSP(b []byte, maximum int) (parsedOCSP, error) {
	data, err := ocspResponseBytes(b, maximum)
	if err != nil {
		return parsedOCSP{}, err
	}

	p, responseData, err := parseBasicOCSP(data, maximum)
	if err != nil {
		return p, err
	}

	if err := p.parseResponseData(responseData); err != nil {
		return p, err
	}

	return p, nil
}

// ocspResponseBytes validates the outer status before decoding BasicOCSPResponse.
func ocspResponseBytes(b []byte, maximum int) ([]byte, error) {
	// OCSPResponseStatus uses encoded ENUMERATED values; 4 is unassigned and
	// unauthorized (6) is the last defined status. Only successful carries a body.
	const (
		responseStatusSuccessful   = 0
		responseStatusUnassigned   = 4
		responseStatusUnauthorized = 6
		responseMinimumFields      = 1 // responseStatus alone on failure
		responseMaximumFields      = 2 // successful response adds responseBytes
		responseBytesFields        = 2 // responseType OID and response OCTET STRING
	)

	v, err := der.Read(b, maximum)
	if err != nil {
		return nil, ErrEvidence
	}

	fields, err := der.Sequence(v, responseMinimumFields, responseMaximumFields)
	if err != nil {
		return nil, ErrEvidence
	}

	var status asn1.Enumerated
	if der.Decode(fields[0], &status) != nil || status < 0 || status > responseStatusUnauthorized || status == responseStatusUnassigned {
		return nil, ErrEvidence
	}

	if status != responseStatusSuccessful {
		if len(fields) != responseMinimumFields {
			return nil, ErrEvidence
		}

		return nil, fmt.Errorf("%w: %w", ErrUnavailable, OCSPResponseError(status))
	}

	if len(fields) != responseMaximumFields {
		return nil, ErrEvidence
	}

	x, err := der.Explicit(fields[1], 0)
	if err != nil {
		return nil, ErrEvidence
	}

	response, err := der.Sequence(x, responseBytesFields, responseBytesFields)
	if err != nil || !der.OIDEqual(response[0], oidOCSPBasic()) {
		return nil, ErrUnsupported
	}

	if !der.Is(response[1], asn1.ClassUniversal, asn1.TagOctetString, false) {
		return nil, ErrEvidence
	}

	return response[1].Bytes, nil
}

func parseBasicOCSP(data []byte, maximum int) (parsedOCSP, asn1.RawValue, error) {
	// BasicOCSPResponse has data, algorithm and signature fields, plus optional certificates.
	const (
		basicResponseRequiredFields = 3
		basicResponseMaximumFields  = 4
	)

	v, err := der.Read(data, maximum)
	if err != nil {
		return parsedOCSP{}, asn1.RawValue{}, ErrEvidence
	}

	fields, err := der.Sequence(v, basicResponseRequiredFields, basicResponseMaximumFields)
	if err != nil {
		return parsedOCSP{}, asn1.RawValue{}, ErrEvidence
	}

	algorithm, err := signature.Algorithm(fields[1])
	if err != nil {
		return parsedOCSP{}, asn1.RawValue{}, err
	}

	var bits asn1.BitString
	if der.Decode(fields[2], &bits) != nil || bits.BitLength%certificateOctetBits != 0 || len(bits.Bytes) == 0 {
		return parsedOCSP{}, asn1.RawValue{}, ErrEvidence
	}

	p := parsedOCSP{tbs: fields[0].FullBytes, alg: algorithm, sig: bits.Bytes}
	if len(fields) == basicResponseMaximumFields {
		if err := p.parseCertificates(fields[3]); err != nil {
			return p, asn1.RawValue{}, err
		}
	}

	return p, fields[0], nil
}

func (s *singleResponse) parseSingleExtensions(ext []pkix.Extension) error {
	var err error

	for _, extension := range ext {
		if extension.Id.String() == oidInvalidityDate || extension.Id.String() == oidReasonCode {
			if err := s.parseEntryMetadata(extension); err != nil {
				return err
			}

			continue
		}

		if extension.Id.Equal(ocspOID(crlRefID)) {
			s.crl, err = parseCRLReference(extension.Value)
			if err != nil {
				return err
			}

			s.hasCRL = true

			continue
		}

		if !extension.Id.Equal(asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 6}) {
			continue
		}

		if extension.Critical {
			return ErrEvidence
		}

		value, err := der.Read(extension.Value, maxScalarExtensionBytes)
		if err != nil {
			return ErrEvidence
		}

		s.archiveCutoff, err = generalized(value)
		if err != nil {
			return err
		}
	}

	return nil
}

// RFC 6960 section 4.4.5 permits CRL entry metadata in singleExtensions.
// It cannot turn a good or unknown assertion into a revoked assertion.
func (s *singleResponse) parseEntryMetadata(ext pkix.Extension) error {
	if s.status != OCSPRevoked {
		return ErrEvidence
	}

	var (
		entry crlEntry
		list  parsedCRL
	)
	if err := list.parseEntryExtension(context.Background(), &entry, ext); err != nil {
		return err
	}

	s.hasEntryExtension = true
	if ext.Id.String() == oidReasonCode {
		if s.hasReason && s.reason != entry.reason {
			return ErrEvidence
		}

		s.reason = entry.reason
	} else {
		s.invalidity = entry.invalidity
	}

	return nil
}
