package cms

import (
	"bytes"
	"context"
	"crypto"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"io"
	"reflect"
	"sort"

	"github.com/skarm/xmlsec/internal/der"
	"github.com/skarm/xmlsec/internal/nilcheck"
	"github.com/skarm/xmlsec/internal/signature"
	"github.com/skarm/xmlsec/internal/streamio"
	"github.com/skarm/xmlsec/internal/x509cert"
)

const (
	signingAlgorithmIdentifierBytes = 4096
	signingOutputChunkBytes         = 32 << 10
)

// The standard discard writer cannot overwrite or retain source bytes. Capture
// its private type so assignment to the public io.Discard variable cannot
// make an arbitrary writer eligible for borrowing.
//
//nolint:gochecknoglobals // Immutable identity of the standard-library writer.
var standardDiscardType = func() reflect.Type {
	t := reflect.TypeOf(io.Discard)
	if t != nil && t.PkgPath() == "io" && t.Name() == "discard" {
		return t
	}

	return nil
}()

// Signer supplies a signing key, its matching certificate and additional signed
// attributes.
type Signer struct {
	// Key must match CertificateDER. Standard and adapted context-aware signers are accepted.
	Key crypto.Signer
	// CertificateDER is the signer's DER certificate. Embedding it does not establish
	// trust.
	CertificateDER []byte
	// Attributes adds signed attributes without replacing generated content,
	// digest, certificate or algorithm bindings.
	Attributes []Attribute
	// Hash defaults to SHA-256.
	Hash crypto.Hash
	// RSAPSS selects fixed-parameter RSA-PSS for an RSA key.
	RSAPSS bool
	// SubjectKeyIdentifier selects the certificate's nonempty SKI as signer identifier.
	// False selects issuer and serial number.
	SubjectKeyIdentifier bool
	// OmitCertificateBinding omits the generated ESS signing-certificate binding.
	OmitCertificateBinding bool
}

// SignOptions selects CMS content placement, embedded certificates and processing
// limits.
type SignOptions struct {
	// CertificateChoicesDER embeds untrusted non-X.509 choices with their implicit context tags.
	CertificateChoicesDER [][]byte
	// RevocationChoicesDER embeds unauthenticated CRLs or tagged other revocation information.
	RevocationChoicesDER [][]byte
	// ContentType defaults to id-data.
	ContentType asn1.ObjectIdentifier
	// ExtraCertificates embeds untrusted path-building candidates.
	ExtraCertificates [][]byte
	// Limits bounds content, certificates and container processing. Zero fields select
	// defaults.
	Limits Limits
	// Detached omits content from the container while still signing it.
	Detached bool
	// OmitCertificates omits all embedded certificates and cannot be combined
	// with ExtraCertificates.
	OmitCertificates bool
}

// Sign returns a complete DER SignedData container. Keep content unchanged
// until Sign returns. Errors return no partial output.
func Sign(ctx context.Context, content []byte, signers []Signer, o SignOptions) ([]byte, error) {
	var out bytes.Buffer
	if _, err := signReader(ctx, &out, bytes.NewReader(content), content, signers, o); err != nil {
		return nil, err
	}

	return out.Bytes(), nil
}

// SignReader signs src once and writes definite-length DER to dst. Detached
// content is hashed with bounded working storage. Embedded content is retained
// until its length and signatures are known; no full encoded container is built.
// Output starts only after src reaches EOF and the generated signatures and
// metadata have been verified. Bounded hashing does not imply early output.
// The streams remain caller-owned; a destination error may leave partial output.
func SignReader(ctx context.Context, dst io.Writer, src io.Reader, signers []Signer, o SignOptions) (int64, error) {
	return signReader(ctx, dst, src, nil, signers, o)
}

// resident is the exact source content supplied by Sign, whose private output
// buffer cannot overwrite it.
func signReader(ctx context.Context, dst io.Writer, src io.Reader, resident []byte, signers []Signer, o SignOptions) (int64, error) {
	if ctx == nil || nilcheck.IsNil(src) || nilcheck.IsNil(dst) {
		return 0, ErrPolicy
	}

	if err := ctx.Err(); err != nil {
		return 0, err
	}

	l, err := normalize(o.Limits)
	if err != nil {
		return 0, err
	}

	if len(signers) < 1 || len(signers) > l.MaxSigners || len(o.ExtraCertificates) > l.MaxCertificates || o.OmitCertificates && len(o.ExtraCertificates) > 0 {
		return 0, ErrPolicy
	}

	if len(o.ContentType) == 0 {
		o.ContentType = DataOID()
	}

	ct := der.OID(o.ContentType)
	if len(ct) == 0 {
		return 0, ErrPolicy
	}

	encoder := signedDataEncoder{contentType: ct, limits: l, certSeen: certificateSet{}, digestSeen: map[crypto.Hash]struct{}{}, version: signedDataVersion1}
	if !o.ContentType.Equal(oidData()) {
		encoder.version = signedDataVersion3
	}

	certificates, hashes, err := encoder.prepareSigners(ctx, signers)
	if err != nil {
		return 0, err
	}

	if !o.OmitCertificates {
		if err := encoder.addCertificates(ctx, o.ExtraCertificates, certificates); err != nil {
			return 0, err
		}
	}

	if err := encoder.addChoices(ctx, o); err != nil {
		return 0, err
	}

	var (
		embedded bytes.Buffer
		retain   io.Writer
	)

	if !o.Detached {
		if buffer, ok := src.(*bytes.Buffer); ok && reflect.TypeOf(dst) == standardDiscardType {
			resident = buffer.Bytes()
		}
		// An arbitrary destination may write back into the source after EOF.
		if resident == nil {
			retain = &embedded
		}

		encoder.content = resident
	}

	contentLimit := l.MaxContentBytes
	if !o.Detached {
		contentLimit = min(contentLimit, l.MaxBytes)
	}

	digests, _, err := hashContent(ctx, src, hashes, contentLimit, retain)
	if err != nil {
		return 0, err
	}

	if retain != nil {
		encoder.content = embedded.Bytes()
	}

	encoder.contentDigests = digests
	for i, s := range signers {
		if err := encoder.addSigner(ctx, s, certificates[i]); err != nil {
			return 0, err
		}
	}

	// Verify generated metadata and signatures against the digests already read.
	detached := o
	detached.Detached = true
	detached.OmitCertificates = true

	sort.Slice(encoder.certs, func(i, j int) bool { return bytes.Compare(encoder.certs[i], encoder.certs[j]) < 0 })
	sort.Slice(encoder.infos, func(i, j int) bool { return bytes.Compare(encoder.infos[i], encoder.infos[j]) < 0 })

	var metadata bytes.Buffer

	check := encoder
	check.revocations = nil

	err = check.encodeTo(&metadata, detached)
	if err != nil {
		return 0, err
	}

	parsed, err := ParseReader(ctx, bytes.NewReader(metadata.Bytes()), l)
	if err != nil {
		return 0, err
	}

	if _, err = parsed.verifySigners(ctx, certificates, VerifyOptions{ExpectedContentType: o.ContentType}, digests); err != nil {
		return 0, err
	}

	writer := &streamio.Writer{Context: ctx, Target: dst, Limit: int64(l.MaxBytes), LimitError: ErrPolicy}
	encoder.version = max(encoder.version, encoder.bagVersion)
	err = encoder.encodeTo(writer, o)

	return writer.Written, errors.Join(err, ctx.Err())
}

type signedDataEncoder struct {
	revocations    []byte
	bagVersion     int
	content        []byte
	contentType    []byte
	contentDigests map[crypto.Hash][]byte
	limits         Limits
	infos          [][]byte
	certs          [][]byte
	digests        [][]byte
	certSeen       certificateSet
	digestSeen     map[crypto.Hash]struct{}
	version        int
}

func (e *signedDataEncoder) addSigner(ctx context.Context, s Signer, c *x509.Certificate) error {
	if s.Hash == 0 {
		s.Hash = crypto.SHA256
	}

	da, err := signature.DigestAlgorithm(s.Hash)
	if err != nil {
		return err
	}

	if _, err = signature.Hash(da, false); err != nil {
		return err
	}

	alg, err := signature.Select(c.PublicKey, s.Hash, s.RSAPSS)
	if err != nil {
		return err
	}

	digestAI, algAI := signature.EncAlgorithm(da), signature.EncAlgorithm(alg)

	signed, err := e.signedAttributes(s, c, digestAI, algAI)
	if err != nil {
		return err
	}

	value, err := signature.Sign(ctx, s.Key, alg, signed)
	if err != nil {
		return err
	}

	// The IMPLICIT [0] tag preserves the authenticated SET length and contents.
	signed[0] = encodedContext0Tag

	sid, sidVersion, err := signerIdentifier(s, c)
	if err != nil {
		return err
	}

	if sidVersion == signerSubjectKeyIDVersion {
		e.version = signedDataVersion3
	}

	e.infos = append(e.infos, der.Seq(der.Int(sidVersion), sid, digestAI, signed, algAI, der.Octets(value)))
	if _, exists := e.digestSeen[s.Hash]; !exists {
		e.digests = append(e.digests, digestAI)
		e.digestSeen[s.Hash] = struct{}{}
	}

	return nil
}

func (e *signedDataEncoder) signerCertificate(s Signer) (*x509.Certificate, error) {
	if nilcheck.IsNil(s.Key) || len(s.CertificateDER) > maximumCertificateBytes || len(s.Attributes) > e.limits.MaxAttributes {
		return nil, ErrPolicy
	}

	c, err := x509cert.ParseDefault(bytes.Clone(s.CertificateDER))
	if err != nil || c.SerialNumber == nil || c.SerialNumber.Sign() <= 0 || c.SerialNumber.BitLen() > maximumSerialBits {
		return nil, ErrCertificate
	}

	if err := signature.MatchCertificate(s.Key, c); err != nil {
		return nil, err
	}

	return c, nil
}

func (e *signedDataEncoder) signedAttributes(s Signer, c *x509.Certificate, digestAI, algAI []byte) ([]byte, error) {
	attrs := []Attribute{{oidMessageDigest(), [][]byte{der.Octets(e.contentDigests[s.Hash])}}}
	if len(e.contentType) > 0 {
		attrs = append(attrs, Attribute{oidContentType(), [][]byte{e.contentType}})
	}

	if !s.OmitCertificateBinding {
		a, err := CertificateBindingAttribute(c.Raw)
		if err != nil {
			return nil, err
		}

		attrs = append(attrs, a)
	}

	av, _ := der.Read(algAI, signingAlgorithmIdentifierBytes)
	protect := der.Seq(digestAI, der.Wrap(asn1.ClassContextSpecific, algorithmProtectionSignatureTag, true, av.Bytes))

	attrs = append(attrs, Attribute{oidAlgorithmProtect(), [][]byte{protect}})
	for _, a := range s.Attributes {
		if a.OID.Equal(oidContentType()) || a.OID.Equal(oidMessageDigest()) || a.OID.Equal(oidSigningCertificate()) || a.OID.Equal(oidSigningCertificateV2()) || a.OID.Equal(oidAlgorithmProtect()) {
			return nil, ErrPolicy
		}

		attrs = append(attrs, a)
	}

	return encodeAttributes(attrs, e.limits.MaxAttributes)
}

func (e *signedDataEncoder) addCertificates(ctx context.Context, extra [][]byte, signers []*x509.Certificate) error {
	for _, b := range extra {
		if err := ctx.Err(); err != nil {
			return err
		}

		if len(b) > maximumCertificateBytes {
			return ErrPolicy
		}

		c, err := x509cert.ParseDefault(bytes.Clone(b))
		if err != nil {
			return ErrCertificate
		}

		e.addCertificate(c.Raw)
	}

	for _, c := range signers {
		e.addCertificate(c.Raw)
	}

	if len(e.certs) > e.limits.MaxCertificates {
		return ErrPolicy
	}

	return nil
}

func (e *signedDataEncoder) addCertificate(raw []byte) {
	if e.certSeen.add(raw) {
		e.certs = append(e.certs, raw)
	}
}

// encodeTo emits headers and retained payload separately. Only metadata is
// assembled with the small DER helpers; content is never copied into nested DER.
func (e *signedDataEncoder) encodeTo(dst io.Writer, o SignOptions) error {
	certificateLength, infosLength, err := e.metadataSizes(o.OmitCertificates)
	if err != nil {
		return err
	}

	certificateSize := 0
	if !o.OmitCertificates {
		certificateSize = derSize(certificateLength)
	}

	version, digests := der.Int(e.version), der.Set(e.digests...)

	oid := der.OID(oidSignedData())

	contentLength := len(e.contentType)
	if !o.Detached {
		contentLength += derSize(derSize(len(e.content)))
	}

	encapLength := derSize(contentLength)
	signedLength := len(version) + len(digests) + encapLength + certificateSize + len(e.revocations) + derSize(infosLength)

	outerLength := len(oid) + derSize(derSize(signedLength))
	if derSize(outerLength) > e.limits.MaxBytes {
		return ErrPolicy
	}
	// ContentInfo, SignedData and EncapsulatedContentInfo nesting is definite-length.
	for _, part := range [][]byte{der.Header(encodedSequenceTag, outerLength), oid, der.Header(encodedContext0Tag, derSize(signedLength)), der.Header(encodedSequenceTag, signedLength), version, digests, der.Header(encodedSequenceTag, contentLength), e.contentType} {
		if err := writeDERPart(dst, part); err != nil {
			return err
		}
	}

	if !o.Detached {
		for _, part := range [][]byte{der.Header(encodedContext0Tag, derSize(len(e.content))), der.Header(asn1.TagOctetString, len(e.content)), e.content} {
			if err := writeDERPart(dst, part); err != nil {
				return err
			}
		}
	}

	if !o.OmitCertificates {
		if err := writeDERPart(dst, der.Header(encodedContext0Tag, certificateLength)); err != nil {
			return err
		}

		for _, certificate := range e.certs {
			if err := writeDERPart(dst, certificate); err != nil {
				return err
			}
		}
	}

	if len(e.revocations) > 0 {
		if err := writeDERPart(dst, e.revocations); err != nil {
			return err
		}
	}

	if err := writeDERPart(dst, der.Header(encodedSetTag, infosLength)); err != nil {
		return err
	}

	for _, info := range e.infos {
		if err := writeDERPart(dst, info); err != nil {
			return err
		}
	}

	return nil
}

func (e *signedDataEncoder) prepareSigners(ctx context.Context, signers []Signer) ([]*x509.Certificate, []crypto.Hash, error) {
	hashes := make([]crypto.Hash, 0, len(signers))

	certificates := make([]*x509.Certificate, 0, len(signers))
	for _, s := range signers {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}

		c, err := e.signerCertificate(s)
		if err != nil {
			return nil, nil, err
		}

		h := s.Hash
		if h == 0 {
			h = crypto.SHA256
		}

		if _, err := signature.Select(c.PublicKey, h, s.RSAPSS); err != nil {
			return nil, nil, err
		}

		for _, previous := range certificates {
			if bytes.Equal(previous.Raw, c.Raw) {
				return nil, nil, ErrPolicy
			}
		}

		certificates = append(certificates, c)
		hashes = append(hashes, h)
	}

	return certificates, hashes, nil
}

func (e *signedDataEncoder) metadataSizes(omitCertificates bool) (int, int, error) {
	certificateLength := 0

	if !omitCertificates {
		for _, cert := range e.certs {
			if len(cert) > e.limits.MaxBytes-certificateLength {
				return 0, 0, ErrPolicy
			}

			certificateLength += len(cert)
		}
	}

	infosLength := 0
	for _, info := range e.infos {
		if len(info) > e.limits.MaxBytes-infosLength {
			return 0, 0, ErrPolicy
		}

		infosLength += len(info)
	}

	return certificateLength, infosLength, nil
}

func signerIdentifier(s Signer, c *x509.Certificate) ([]byte, int, error) {
	serial, _ := asn1.Marshal(c.SerialNumber)

	sid := der.Seq(c.RawIssuer, serial)
	if !s.SubjectKeyIdentifier {
		return sid, signerIssuerSerialVersion, nil
	}

	if len(c.SubjectKeyId) < 1 || len(c.SubjectKeyId) > maximumSubjectKeyIDBytes {
		return nil, 0, ErrCertificate
	}

	return der.Wrap(asn1.ClassContextSpecific, 0, false, c.SubjectKeyId), signerSubjectKeyIDVersion, nil
}

func derSize(length int) int { return len(der.Header(0, length)) + length }

func writeDERPart(dst io.Writer, value []byte) error {
	for len(value) > 0 {
		chunk := value[:min(len(value), signingOutputChunkBytes)]

		n, err := dst.Write(chunk)
		if err != nil {
			return err
		}

		if n != len(chunk) {
			return io.ErrShortWrite
		}

		value = value[n:]
	}

	return nil
}
