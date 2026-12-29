package ers

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/asn1"
	"errors"
	"strings"
	"time"

	"github.com/skarm/xmlsec/c14n"
	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/der"
	"github.com/skarm/xmlsec/internal/streamio"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/timestamp"
)

// AlternativeTimestamp pins a single non-RFC 3161 format across the record.
// For DER, set ContentType to the exact CMS ContentInfo OID. For XML, set
// XMLType to a registered XMLERS token type and issue one self-contained
// XML element. Verify receives complete DER or exclusive canonical XML with
// comments. It MUST authenticate the timestamp, its imprint, time and accuracy,
// enforce TSA trust and algorithm policy at now, and reject ambiguous input.
// Neither PKI history nor covered evidence is inferred for this format.
type AlternativeTimestamp struct {
	ContentType asn1.ObjectIdentifier
	XMLType     string
	Verify      func(ctx context.Context, token []byte, now time.Time) (TimestampAssertion, error)
}

// TimestampAssertion is the trusted provider's authenticated timestamp.
// Accuracy is mandatory, including when exactly zero.
type TimestampAssertion struct {
	Imprint    timestamp.Imprint
	Generation time.Time
	Accuracy   *time.Duration
}

type alternativeProof struct {
	imprint           timestamp.Imprint
	generation, upper time.Time
	identity          [sha256.Size]byte
}

func (o VerifyOptions) checkTimestampPolicy(xml bool) error {
	a := o.Alternative
	if a == nil {
		if o.Verifier == nil {
			return ErrPolicy
		}

		return nil
	}

	if o.hasRFC3161Policy() {
		return ErrPolicy
	}

	if a.Verify == nil || o.Now.IsZero() || o.protection != nil || o.MaxTimestamps < 0 || o.MaxTimestamps > maximumDERStamps {
		return ErrPolicy
	}

	if xml {
		if len(a.XMLType) == 0 || len(a.XMLType) > 128 || strings.EqualFold(a.XMLType, xmlTokenType) {
			return ErrPolicy
		}

		for _, r := range a.XMLType {
			if !(r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || strings.ContainsRune("._:-", r)) {
				return ErrPolicy
			}
		}
	} else if len(a.ContentType) > 64 || len(der.OID(a.ContentType)) == 0 || a.ContentType.Equal(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}) {
		return ErrPolicy
	}

	return nil
}

// Do not silently discard validation policy intended for RFC 3161.
func (o VerifyOptions) hasRFC3161Policy() bool {
	h := o.History

	return o.UseSignedDataRevocation || o.Verifier != nil || o.MissingAccuracy != nil || xmlEvidenceCount(o.Evidence) > 0 || len(o.Evidence.Sources) > 0 ||
		h.AllowLegacyOCSPSHA1Signatures || h.Model != "" || h.MaxPaths != 0 || len(h.TrustAnchorSunsets) > 0 || h.RevocationFreshness != nil || len(h.CryptoConstraints) > 0
}

func (o VerifyOptions) authenticateAlternative(ctx context.Context, raw []byte) (*alternativeProof, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	claim, err := o.Alternative.Verify(ctx, bytes.Clone(raw), o.Now)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}

	if err != nil {
		return nil, errors.Join(ErrTrust, err)
	}

	if claim.Generation.IsZero() || claim.Accuracy == nil || *claim.Accuracy < 0 {
		return nil, ErrTrust
	}

	upper := claim.Generation.Add(*claim.Accuracy)
	if upper.After(o.Now) {
		return nil, ErrTrust
	}

	hash := claim.Imprint.Hash
	if xmlERSHashURI(hash) == "" || !hash.Available() || len(claim.Imprint.Digest) != hash.Size() {
		return nil, ErrPolicy
	}

	claim.Imprint.Digest = bytes.Clone(claim.Imprint.Digest)

	return &alternativeProof{claim.Imprint, claim.Generation, upper, sha256.Sum256(raw)}, nil
}

func (o VerifyOptions) alternativeDER(ctx context.Context, token asn1.RawValue) (*alternativeProof, error) {
	fields, err := der.Sequence(token, 2, 2)
	if err != nil || !der.OIDEqual(fields[0], o.Alternative.ContentType) {
		return nil, ErrPolicy
	}

	if _, err := der.Explicit(fields[1], 0); err != nil {
		return nil, ErrFormat
	}

	return o.authenticateAlternative(ctx, token.FullBytes)
}

func (o VerifyOptions) alternativeXML(ctx context.Context, element document.Element) (*alternativeProof, error) {
	if err := o.checkTimestampPolicy(true); err != nil || o.Alternative == nil {
		return nil, ErrPolicy
	}

	kind, err := xmlERSAttribute(element, xmlTypeAttr)
	if err != nil || kind != o.Alternative.XMLType {
		return nil, ErrPolicy
	}

	children, err := xmlERSChildren(element)
	if err != nil || len(children) != 1 || children[0].Name().Space == "" {
		return nil, ErrFormat
	}

	if kind == "XMLENTRUST" && children[0].Name() != (document.Name{Space: "http://www.w3.org/2000/09/xmldsig#", Local: "Signature"}) {
		return nil, ErrFormat
	}

	raw, err := canonicalXMLValue(ctx, children[0], maximumXMLTokenBytes)
	if err != nil {
		return nil, err
	}

	return o.authenticateAlternative(ctx, raw)
}

func canonicalXMLValue(ctx context.Context, element document.Element, limit int64) ([]byte, error) {
	var buf bytes.Buffer

	writer := &streamio.Writer{Context: ctx, Target: &buf, Limit: limit, LimitError: ErrLimit}
	if err := c14n.WriteElement(ctx, writer, element, c14n.Options{Algorithm: c14n.ExclusiveWithComments}); err != nil {
		return nil, xmlArchiveError(err)
	}

	return buf.Bytes(), nil
}

func (o VerifyOptions) xmlToken(ctx context.Context, prefix string, raw []byte) (*tree.Node, error) {
	if o.Alternative == nil {
		return newXMLArchiveBinary(prefix, xmlTokenName, raw, xmlArchiveAttribute(xmlTypeAttr, xmlTokenType)), nil
	}

	doc, err := document.Parse(ctx, raw, xmlArchiveLimits())
	if err != nil {
		return nil, xmlArchiveError(err)
	}

	if _, ok := doc.DTD(); ok || len(tree.Children(doc)) != 1 {
		return nil, ErrFormat
	}

	_, child := tree.Unwrap(doc.Root())
	if child.Name.Space == "" {
		return nil, ErrPolicy
	}

	token := newXMLArchiveNode(prefix, xmlTokenName, xmlArchiveAttribute(xmlTypeAttr, o.Alternative.XMLType))
	xmlArchiveAppend(token, child)

	return token, nil
}

func verifyAlternatives(stamps []archiveBinding) (*Result, error) {
	result := &Result{tokens: make([][sha256.Size]byte, 0, len(stamps))}

	seen := make(map[[sha256.Size]byte]bool, len(stamps))
	for i, stamp := range stamps {
		proof := stamp.alternative
		if proof == nil || stamp.token != nil || xmlEvidenceCount(stamp.evidence) != 0 {
			return nil, ErrPolicy
		}

		if proof.imprint.Hash != stamp.imprint.Hash || !bytes.Equal(proof.imprint.Digest, stamp.imprint.Digest) {
			return nil, ErrBinding
		}

		if seen[proof.identity] || proof.generation.Before(result.last) {
			return nil, ErrTrust
		}

		if i == 0 {
			result.first, result.proof, result.initialToken = proof.generation, proof.upper, proof.identity
		}

		result.last = proof.generation
		result.lastHash = stamp.imprint.Hash
		seen[proof.identity] = true
		result.tokens = append(result.tokens, proof.identity)
	}

	return result, nil
}
