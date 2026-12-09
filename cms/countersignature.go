package cms

import (
	"context"
	"crypto/sha256"
	"encoding/asn1"
	"fmt"

	"github.com/skarm/xmlsec/internal/der"
	"github.com/skarm/xmlsec/internal/signature"
)

const (
	maximumCountersignatures     = 64 // total across all SignerInfos in one container
	maximumCountersignatureDepth = 4  // edges below each primary SignerInfo
)

// CountersignatureVerifyOptions selects certificate binding and optional PKIX
// trust checks for one countersigner. The parent SignerResult retains its own
// independent trust outcome.
type CountersignatureVerifyOptions struct {
	RequireCertificateBinding          bool
	AllowLegacyESSCertID               bool
	RequireUnrestrictedCertificatePath bool
	// Trust applies the verifier and explicit validation time to the countersigner.
	// Nil checks only the signature and its bindings to the supplied certificates.
	Trust *TrustOptions
}

// CountersignatureCount returns the number of unverified direct countersignatures
// under parentPath. A path begins with the index of a primary signer and then
// identifies successive countersignatures by parsed DER order. Values in
// repeated countersignature attributes are numbered consecutively.
func (s *SignedData) CountersignatureCount(parentPath []int) (int, error) {
	parent, err := s.signerAtPath(parentPath)
	if err != nil {
		return 0, err
	}

	return len(parent.countersignatures), nil
}

// VerifyCountersignature checks the child at path using the exact authenticated
// immediate parent and caller-selected countersigner certificate. The child
// authenticates the parent's verified signature value. Trust for either
// certificate requires an explicit verifier, and the result does not establish
// a trusted signing time. Verify each ancestor separately for a nested path.
func (s *SignedData) VerifyCountersignature(ctx context.Context, path []int, parent SignerResult, expectedCertificateDER []byte, options CountersignatureVerifyOptions) (SignerResult, error) {
	if ctx == nil || len(path) < 2 || len(path) > maximumCountersignatureDepth+1 || parent.hash == 0 {
		return SignerResult{}, ErrPolicy
	}

	if err := ctx.Err(); err != nil {
		return SignerResult{}, err
	}

	if options.Trust != nil && (options.Trust.Verifier == nil || options.Trust.VerificationTime.IsZero()) {
		return SignerResult{}, ErrPolicy
	}

	parentInfo, err := s.signerAtPath(path[:len(path)-1])
	if err != nil {
		return SignerResult{}, err
	}

	index := path[len(path)-1]
	if index < 0 || index >= len(parentInfo.countersignatures) {
		return SignerResult{}, fmt.Errorf("%w: countersignature index", ErrPolicy)
	}

	if sha256.Sum256(parentInfo.raw) != parent.countersignatureParent {
		return SignerResult{}, fmt.Errorf("%w: countersignature parent", ErrSignature)
	}

	certs, err := parseVerificationCertificates(ctx, [][]byte{expectedCertificateDER})
	if err != nil {
		return SignerResult{}, err
	}

	child := parentInfo.countersignatures[index]
	if _, err := signerCertificateIndex(ctx, child, certs); err != nil {
		return SignerResult{}, err
	}

	hash, err := signature.Hash(child.digest, false)
	if err != nil {
		return SignerResult{}, ErrPolicy
	}

	digest, err := signature.Sum(hash, parent.signatureValue)
	if err != nil {
		return SignerResult{}, err
	}

	result, err := s.verifySignerDigest(ctx, child, certs[0], hash, digest, nil, VerifyOptions{
		RequireCertificateBinding:          options.RequireCertificateBinding,
		AllowLegacyESSCertID:               options.AllowLegacyESSCertID,
		RequireUnrestrictedCertificatePath: options.RequireUnrestrictedCertificatePath || options.Trust != nil,
	})
	if err != nil {
		return SignerResult{}, err
	}

	if options.Trust != nil {
		evidence, err := s.signerTrustEvidence(ctx, options.Trust.Evidence)
		if err != nil {
			return SignerResult{}, err
		}

		result.trust, _, err = options.Trust.Verifier.Verify(ctx, result.certificate, options.Trust.VerificationTime, evidence)
		if err != nil {
			return SignerResult{}, fmt.Errorf("%w: countersigner: %w", ErrTrust, err)
		}
	}

	if err := ctx.Err(); err != nil {
		return SignerResult{}, err
	}

	result.signed = cloneAttributes(result.signed)

	return result, nil
}

func (s *SignedData) signerAtPath(path []int) (*parsedSigner, error) {
	if s == nil || len(path) == 0 || len(path) > maximumCountersignatureDepth+1 {
		return nil, fmt.Errorf("%w: signer path", ErrPolicy)
	}

	var signer *parsedSigner

	level := s.signers
	for _, index := range path {
		if index < 0 || index >= len(level) {
			return nil, fmt.Errorf("%w: signer index", ErrPolicy)
		}

		signer = &level[index]
		level = signer.countersignatures
	}

	return signer, nil
}

func (s *parsedSigner) parseCountersignatures(ctx context.Context, limits Limits, depth int, remaining *int) error {
	for _, attribute := range s.unsigned {
		if !attribute.OID.Equal(oidCountersignature()) {
			continue
		}

		if depth >= maximumCountersignatureDepth || len(attribute.ValuesDER) > *remaining {
			return fmt.Errorf("%w: CMS countersignature limit", ErrPolicy)
		}

		*remaining -= len(attribute.ValuesDER)
		for _, raw := range attribute.ValuesDER {
			if err := ctx.Err(); err != nil {
				return err
			}

			value, _ := der.ValidatedValue(raw)

			child, err := parseSigner(value, limits)
			if err != nil {
				return err
			}

			if err := validateCountersignatureAttributes(child.signed); err != nil {
				return err
			}

			if err := child.parseCountersignatures(ctx, limits, depth+1, remaining); err != nil {
				return err
			}

			s.countersignatures = append(s.countersignatures, child)
		}
	}

	return nil
}

func validateCountersignatureAttributes(attrs []Attribute) error {
	if len(attrs) == 0 {
		return nil // signedAttrs is optional for countersignatures.
	}

	if _, present, _ := attributeValue(attrs, oidContentType()); present {
		return fmt.Errorf("%w: contentType in CMS countersignature", ErrSyntax)
	}

	raw, present, err := attributeValue(attrs, oidMessageDigest())
	if err != nil || !present {
		return fmt.Errorf("%w: messageDigest in CMS countersignature", ErrSyntax)
	}

	digest, _ := der.ValidatedValue(raw)
	if !der.Is(digest, asn1.ClassUniversal, asn1.TagOctetString, false) || len(digest.Bytes) == 0 {
		return fmt.Errorf("%w: messageDigest in CMS countersignature", ErrSyntax)
	}

	return nil
}
