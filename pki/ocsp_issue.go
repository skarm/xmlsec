package pki

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"io"
	"time"

	"github.com/skarm/xmlsec/internal/der"
	"github.com/skarm/xmlsec/internal/nilcheck"
	"github.com/skarm/xmlsec/internal/signature"
	"github.com/skarm/xmlsec/internal/streamio"
)

// Complete constructed identifier octets for streamed OCSP response framing.
const (
	ocspSequenceTag  = 0x30
	ocspExplicit0Tag = 0xa0
)

const (
	// Hard byte ceiling for supported OCSP response encodings.
	maximumOCSPResponseBytes = 8 << 20
	maximumOCSPTimeYear      = 9999
	ocspOutputChunkBytes     = 32 << 10
)

const (
	generalizedTimeEncoding = "generalized"
)

// OCSPResponseTemplate supplies caller-asserted certificate status and UTC times
// at whole-second precision. Encoding does not determine whether a certificate is
// revoked.
type OCSPResponseTemplate struct {
	// InvalidityDate is the optional CRL entry date for a revoked certificate.
	InvalidityDate time.Time `json:"invalidity_date,omitzero"`
	// ArchiveCutoff is the optional retention boundary for this certificate.
	ArchiveCutoff time.Time `json:"archive_cutoff,omitzero"`
	// ProducedAt is the required response production time.
	ProducedAt time.Time
	// ThisUpdate is the required time at which the asserted certificate status was known.
	ThisUpdate time.Time
	// NextUpdate is omitted when zero, subject to the verifier's freshness policy.
	NextUpdate time.Time
	// RevokedAt is required when Status is OCSPRevoked.
	RevokedAt    time.Time
	CRLReference *OCSPCRLReference
	// Status is the certificate status asserted by the issuer of this response.
	Status OCSPStatus
	// RevocationReason applies only to OCSPRevoked; zero omits the reason.
	RevocationReason int
	// Hash defaults to SHA-256 for RSA and ECDSA. Leave zero for Ed25519.
	Hash            crypto.Hash
	ExtendedRevoked bool
	// RSAPSS selects fixed-parameter RSA-PSS for an RSA key.
	RSAPSS bool
}

// CreateOCSPResponse is an encoder, not a CA: the caller supplies status/time.
func CreateOCSPResponse(ctx context.Context, requestDER, certificateDER, issuerDER, responderDER []byte, signer crypto.Signer, t OCSPResponseTemplate) ([]byte, error) {
	parts, err := prepareOCSPResponse(ctx, requestDER, certificateDER, issuerDER, responderDER, signer, t)
	if err != nil {
		return nil, err
	}

	size, err := ocspResponseSize(parts)
	if err != nil {
		return nil, err
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	output := bytes.NewBuffer(make([]byte, 0, size))
	if _, err := writeOCSPResponse(ctx, output, parts, size); err != nil {
		return nil, err
	}

	return output.Bytes(), nil
}

// WriteOCSPResponse signs caller-supplied status/time and emits DER directly to
// dst without copying an embedded responder certificate into nested encodings.
// Input certificates are limited to 1 MiB each and response DER to 8 MiB.
// Signature/provider checks precede output. The caller owns dst; a write or
// cancellation error may leave partial output and returns its actual byte count.
func WriteOCSPResponse(ctx context.Context, dst io.Writer, requestDER, certificateDER, issuerDER, responderDER []byte, signer crypto.Signer, t OCSPResponseTemplate) (int64, error) {
	if nilcheck.IsNil(dst) {
		return 0, ErrPolicy
	}

	parts, err := prepareOCSPResponse(ctx, requestDER, certificateDER, issuerDER, responderDER, signer, t)
	if err != nil {
		return 0, err
	}

	size, err := ocspResponseSize(parts)
	if err != nil {
		return 0, err
	}

	return writeOCSPResponse(ctx, dst, parts, size)
}

func genTime(t time.Time) ([]byte, error) {
	t = t.UTC()
	if t.IsZero() || t.Year() < 1 || t.Year() > maximumOCSPTimeYear || t.Nanosecond() != 0 {
		return nil, ErrPolicy
	}

	return asn1.MarshalWithParams(t, generalizedTimeEncoding)
}

func ocspResponseSize(parts [][]byte) (int, error) {
	size := 0
	for _, part := range parts {
		if len(part) > maximumOCSPResponseBytes-size {
			return 0, ErrPolicy
		}

		size += len(part)
	}

	return size, nil
}

func writeOCSPResponse(ctx context.Context, dst io.Writer, parts [][]byte, size int) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}

	if buffer, ok := dst.(*bytes.Buffer); ok {
		buffer.Grow(size)
	}

	writer := &streamio.Writer{Context: ctx, Target: dst, Limit: int64(size), LimitError: ErrPolicy}

	for _, part := range parts {
		for len(part) > 0 {
			chunk := part[:min(len(part), ocspOutputChunkBytes)]
			if _, err := writer.Write(chunk); err != nil {
				return writer.Written, errors.Join(err, ctx.Err())
			}

			part = part[len(chunk):]
		}
	}

	return writer.Written, ctx.Err()
}

func prepareOCSPResponse(ctx context.Context, requestDER, certificateDER, issuerDER, responderDER []byte, signer crypto.Signer, t OCSPResponseTemplate) ([][]byte, error) {
	if ctx == nil {
		return nil, ErrPolicy
	}

	if e := ctx.Err(); e != nil {
		return nil, e
	}

	r, e := ParseOCSPRequest(requestDER)
	if e != nil {
		return nil, e
	}

	c, e := parseBorrowedCertificate(certificateDER)
	if e != nil {
		return nil, e
	}

	issuer, e := parseBorrowedCertificate(issuerDER)
	if e != nil {
		return nil, e
	}

	responder, e := parseCertificate(responderDER)
	if e != nil {
		return nil, e
	}

	if e = signature.MatchCertificate(signer, responder); e != nil {
		return nil, e
	}

	h, _ := signature.Hash(r.id.alg, true)

	want, e := makeCertID(ctx, c, issuer, h)
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	if e != nil || !sameCertID(r.id, want) {
		return nil, ErrCertificate
	}

	if !ocspIssuanceTimesValid(t.ProducedAt, t.ThisUpdate, t.NextUpdate, OCSPRFC6960) {
		return nil, ErrPolicy
	}

	entry, err := encodeOCSPResponseEntry(r.id, t)
	if err != nil {
		return nil, err
	}

	options := OCSPBatchResponseOptions{ProducedAt: t.ProducedAt, Hash: t.Hash, RSAPSS: t.RSAPSS, ExtendedRevoked: t.ExtendedRevoked}
	r.negotiation.selectSignature(responder, &options)

	return signOCSPResponse(ctx, [][]byte{entry}, r.nonce, responder, signer, !bytes.Equal(responder.Raw, issuer.Raw), options)
}

// encodeOCSPResponseEntry encodes one already matched CertID and its status.
func encodeOCSPResponseEntry(id certID, t OCSPResponseTemplate) ([]byte, error) {
	var st []byte

	switch t.Status {
	case OCSPGood:
		st = der.Wrap(asn1.ClassContextSpecific, 0, false, nil)
	case OCSPUnknown:
		st = der.Wrap(asn1.ClassContextSpecific, 2, false, nil)
	case OCSPRevoked:
		if !validReason(t.RevocationReason) || t.RevokedAt.IsZero() || t.RevokedAt.After(t.ProducedAt) {
			return nil, ErrPolicy
		}

		rt, e := genTime(t.RevokedAt)
		if e != nil {
			return nil, e
		}

		f := [][]byte{rt}

		if t.RevocationReason != 0 {
			rr, _ := asn1.Marshal(asn1.Enumerated(t.RevocationReason))
			f = append(f, der.Ctx(0, rr))
		}

		st = der.Wrap(asn1.ClassContextSpecific, 1, true, bytes.Join(f, nil))
	default:
		return nil, ErrPolicy
	}

	tu, e := genTime(t.ThisUpdate)
	if e != nil {
		return nil, e
	}

	f := [][]byte{encodeCertID(id), st, tu}

	if !t.NextUpdate.IsZero() {
		nt, e := genTime(t.NextUpdate)
		if e != nil {
			return nil, e
		}

		f = append(f, der.Ctx(0, nt))
	}

	exts, err := t.singleExtensions()
	if err != nil {
		return nil, err
	}

	if len(exts) > 0 {
		f = append(f, der.Ctx(1, der.Seq(exts...)))
	}

	return der.Seq(f...), nil
}

func (t OCSPResponseTemplate) singleExtensions() ([][]byte, error) {
	var exts [][]byte

	if !t.ArchiveCutoff.IsZero() {
		raw, err := genTime(t.ArchiveCutoff)
		if err != nil {
			return nil, err
		}

		exts = append(exts, ocspExtension(6, raw))
	}

	if !t.InvalidityDate.IsZero() {
		if t.Status != OCSPRevoked || t.ExtendedRevoked && t.RevocationReason == 6 && t.RevokedAt.Equal(time.Unix(0, 0)) {
			return nil, ErrPolicy
		}

		raw, err := genTime(t.InvalidityDate)
		if err != nil {
			return nil, err
		}

		exts = append(exts, der.Seq(der.OID(asn1.ObjectIdentifier{2, 5, 29, 24}), der.Octets(raw)))
	}

	if t.CRLReference != nil {
		if t.ExtendedRevoked && t.Status == OCSPRevoked && t.RevocationReason == 6 && t.RevokedAt.Equal(time.Unix(0, 0)) {
			return nil, ErrPolicy
		}

		ext, err := t.CRLReference.encode()
		if err != nil {
			return nil, err
		}

		exts = append(exts, ext)
	}

	return exts, nil
}

// signOCSPResponse shares the streaming envelope with the single-entry issuer.
func signOCSPResponse(ctx context.Context, entries [][]byte, nonce []byte, responder *x509.Certificate, signer crypto.Signer, embedResponder bool, options OCSPBatchResponseOptions) ([][]byte, error) {
	produced, err := genTime(options.ProducedAt)
	if err != nil {
		return nil, err
	}

	responderID, err := profileOCSPResponderID(options.Profile, responder)
	if err != nil {
		return nil, err
	}

	responseData := [][]byte{responderID, produced, der.Seq(entries...)}

	var extensions [][]byte
	if len(nonce) > 0 {
		extensions = append(extensions, ocspExtension(2, der.Octets(nonce)))
	}

	if options.ExtendedRevoked {
		extensions = append(extensions, ocspExtension(extendedID, asn1.NullBytes))
	}

	if len(extensions) > 0 {
		responseData = append(responseData, der.Ctx(1, der.Seq(extensions...)))
	}

	tbs := der.Seq(responseData...)

	algorithm, value, err := signOCSPData(ctx, signer, responder, options, tbs)
	if err != nil {
		return nil, err
	}

	signatureValue, _ := asn1.Marshal(asn1.BitString{Bytes: value, BitLength: len(value) * certificateOctetBits})

	basic := [][]byte{tbs, signature.EncAlgorithm(algorithm), signatureValue}
	if embedResponder {
		basic = append(basic, frameOCSP(ocspExplicit0Tag, frameOCSP(ocspSequenceTag, [][]byte{responder.Raw}))...)
	}

	status, _ := asn1.Marshal(asn1.Enumerated(0))
	response := frameOCSP(ocspSequenceTag, append([][]byte{der.OID(oidOCSPBasic())}, frameOCSP(asn1.TagOctetString, frameOCSP(ocspSequenceTag, basic))...))

	return frameOCSP(ocspSequenceTag, append([][]byte{status}, frameOCSP(ocspExplicit0Tag, response)...)), nil
}

func frameOCSP(tag byte, parts [][]byte) [][]byte {
	size := 0
	for _, part := range parts {
		size += len(part)
	}

	return append([][]byte{der.Header(tag, size)}, parts...)
}

func signOCSPData(ctx context.Context, signer crypto.Signer, c *x509.Certificate, o OCSPBatchResponseOptions, tbs []byte) (pkix.AlgorithmIdentifier, []byte, error) {
	var a pkix.AlgorithmIdentifier

	if pub, ok := c.PublicKey.(ed25519.PublicKey); ok {
		if o.Hash != 0 || o.RSAPSS {
			return a, nil, ErrPolicy
		}

		if err := ctx.Err(); err != nil {
			return a, nil, err
		}

		a.Algorithm = asn1.ObjectIdentifier{1, 3, 101, 112}

		sig, err := signature.SignDigest(ctx, signer, rand.Reader, tbs, crypto.Hash(0))
		if err != nil {
			return a, nil, err
		}

		if !ed25519.Verify(pub, tbs, sig) {
			return a, nil, ErrEvidence
		}

		return a, sig, ctx.Err()
	}

	if o.Hash == 0 {
		o.Hash = crypto.SHA256
	}

	a, err := signature.Select(c.PublicKey, o.Hash, o.RSAPSS)
	if err != nil {
		return a, nil, err
	}

	sig, err := signature.Sign(ctx, signer, a, tbs)

	return a, sig, err
}
