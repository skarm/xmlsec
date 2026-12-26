package cms

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"fmt"
	"io"
	"slices"
	"time"

	"github.com/skarm/xmlsec/internal/der"
	"github.com/skarm/xmlsec/internal/x509cert"
	"github.com/skarm/xmlsec/pki"
)

const (
	maximumEvidenceBytes         = 64 << 20
	maximumEvidenceCRLs          = 256
	maximumEvidenceIntermediates = 64
	maximumEvidenceOCSPResponses = 256
)

// TrustOptions selects an immutable PKIX and offline revocation verifier and an
// explicit validation time. Embedded certificates are untrusted path candidates.
// The caller supplies trust anchors through Verifier; CMS SigningTime cannot
// supply a trusted validation time.
type TrustOptions struct {
	// VerificationTime is the explicit time for certificate validation. It must be nonzero.
	VerificationTime time.Time
	// DecodeRevocation converts private OtherRevocationInfoFormat values into
	// untrusted CRL or OCSP DER. It cannot supply trust anchors or verdicts.
	DecodeRevocation func(context.Context, BagChoice) (pki.RevocationMode, []byte, error)
	// Verifier supplies the required signer trust and offline revocation policy.
	Verifier *pki.Verifier
	// Evidence supplies untrusted intermediates and offline revocation data for signer
	// validation.
	Evidence pki.Evidence
	// UseEmbeddedRevocation adds CRLs and RFC 5940 OCSP responses as untrusted evidence.
	// The verifier still decides which evidence is required and authenticates it.
	UseEmbeddedRevocation bool
	// RequireESSPolicies requires an explicit path policy from each signed ESS policy list, when present. Qualifiers are advisory.
	RequireESSPolicies bool
}

// VerifyWithTrust authenticates all content/signers and then applies the supplied
// trust policy to every exact signer certificate. No Result is returned if any
// signature, binding, chain, usage or required revocation check fails.
// A verifier configured with NoRevocation still reports revocation NotChecked.
func (s *SignedData) VerifyWithTrust(ctx context.Context, expected [][]byte, opt VerifyOptions, trust TrustOptions) (*Result, error) {
	if trust.Verifier == nil || trust.VerificationTime.IsZero() {
		return nil, ErrPolicy
	}

	result, err := s.Verify(ctx, expected, opt)
	if err != nil {
		return nil, err
	}

	return s.applyTrust(ctx, result, trust)
}

// VerifyReaderWithTrust has VerifyWithTrust's all-signer trust semantics while
// consuming detached content once without retaining it. src remains open.
func (s *SignedData) VerifyReaderWithTrust(ctx context.Context, src io.Reader, expected [][]byte, opt VerifyOptions, trust TrustOptions) (*Result, error) {
	if trust.Verifier == nil || trust.VerificationTime.IsZero() {
		return nil, ErrPolicy
	}

	result, err := s.VerifyReader(ctx, src, expected, opt)
	if err != nil {
		return nil, err
	}

	return s.applyTrust(ctx, result, trust)
}

func (s *SignedData) applyTrust(ctx context.Context, result *Result, options TrustOptions) (*Result, error) {
	if options.UseEmbeddedRevocation {
		if err := s.mergeRevocations(ctx, &options); err != nil {
			return nil, err
		}
	}

	evidence, err := s.signerTrustEvidence(ctx, options.Evidence)
	if err != nil {
		return nil, err
	}

	for i := range result.signers {
		signer := &result.signers[i]

		restrictions, err := essRestrictions(signer.signed)
		if err != nil {
			return nil, err
		}

		verifier := options.Verifier
		if options.RequireESSPolicies {
			verifier, err = withESSPolicies(verifier, restrictions.policies)
			if err != nil {
				return nil, err
			}
		}

		trusted, _, err := verifier.VerifyWithPathCheck(ctx, signer.certificate, options.VerificationTime, evidence, essPathCheck(ctx, restrictions.checks))
		if err != nil {
			return nil, fmt.Errorf("%w: signer%d: %w", ErrTrust, i, err)
		}

		signer.trust = trusted
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	return result, nil
}

func (s *SignedData) signerTrustEvidence(ctx context.Context, evidence pki.Evidence) (pki.Evidence, error) {
	if len(evidence.Intermediates) > maximumEvidenceIntermediates || len(evidence.CRLs) > maximumEvidenceCRLs || len(evidence.OCSPResponses) > maximumEvidenceOCSPResponses {
		return pki.Evidence{}, ErrPolicy
	}

	remaining := maximumEvidenceBytes

	for _, group := range [][][]byte{evidence.Intermediates, evidence.CRLs, evidence.OCSPResponses} {
		for _, raw := range group {
			if len(raw) > remaining {
				return pki.Evidence{}, ErrPolicy
			}

			remaining -= len(raw)
		}
	}

	merged := evidence
	merged.Intermediates = make([][]byte, 0, min(maximumEvidenceIntermediates, len(evidence.Intermediates)+len(s.certificates)))
	seen := make(map[[sha256.Size]byte]struct{})

	for _, group := range [][][]byte{evidence.Intermediates, s.certificates} {
		for _, candidate := range group {
			if err := ctx.Err(); err != nil {
				return pki.Evidence{}, err
			}

			if len(candidate) > maximumCertificateBytes {
				return pki.Evidence{}, ErrPolicy
			}

			digest := sha256.Sum256(candidate)
			if _, exists := seen[digest]; exists {
				continue
			}

			seen[digest] = struct{}{}

			if len(merged.Intermediates) == maximumEvidenceIntermediates {
				return pki.Evidence{}, ErrPolicy
			}

			merged.Intermediates = append(merged.Intermediates, candidate)
		}
	}

	return merged, nil
}

// TrustChecked reports whether the configured PKIX/revocation policy passed for
// every signer. It is false for ordinary cryptographic Verify results. Individual
// trust results retain whether revocation was required or deliberately unchecked.
func (r *Result) TrustChecked() bool {
	if r == nil || len(r.signers) == 0 {
		return false
	}

	for _, signer := range r.signers {
		if signer.trust == nil {
			return false
		}
	}

	return true
}

// Evidence returns immutable authenticated revocation assertions retained by the
// successful signer trust checks. Ordinary Verify results return nil. Assertions
// retain certificate/scope bindings; they do not establish trust at other times.
func (r *Result) Evidence() []*pki.VerifiedEvidence {
	if r == nil {
		return nil
	}

	type identity struct {
		fingerprint string
		target      string
		scope       string
		signer      string
		issuer      string
		validation  time.Time
	}

	seen := make(map[identity]struct{})

	var out []*pki.VerifiedEvidence

	for _, signer := range r.signers {
		if signer.trust == nil {
			continue
		}

		for _, assertion := range signer.trust.Evidence() {
			key := identity{assertion.FingerprintSHA256(), assertion.TargetCertificateSHA256(), assertion.IssuerScopeBinding(), assertion.SignerCertificateSHA256(), assertion.IssuerSPKISHA256(), assertion.ValidationTime()}
			if _, exists := seen[key]; exists {
				continue
			}

			seen[key] = struct{}{}

			out = append(out, assertion)
		}
	}

	return out
}

// Trust returns the successfully checked caller-selected PKIX/revocation result,
// or nil for a signer authenticated only by ordinary CMS Verify/VerifyReader.
func (r SignerResult) Trust() *pki.Result { return r.trust }

// The crypto-only API binds the first certificate. A trusted result cannot
// silently ignore signed restrictions on the rest of the certification path.
func unrestrictedESSBinding(attrs []Attribute) error {
	restrictions, err := essRestrictions(attrs)
	if err != nil {
		return err
	}

	if len(restrictions.checks) > 0 {
		return fmt.Errorf("%w: ESS certification-path restrictions", ErrUnsupported)
	}

	return nil
}

type essRestriction struct {
	id asn1.RawValue
	v2 bool
}

// Every additional public-key certificate ID must match on the same path.
// Neither an unrelated certificate in the bag nor a second candidate suffices.
func essPathCheck(ctx context.Context, checks []essRestriction) func([][]byte) error {
	if len(checks) == 0 {
		return nil
	}

	return func(path [][]byte) error {
		chain := make([]*x509.Certificate, 0, len(path)-1)
		for _, raw := range path[1:] {
			c, err := x509cert.ParseDefault(raw)
			if err != nil {
				return ErrCertificate
			}

			chain = append(chain, c)
		}

		for _, check := range checks {
			if err := ctx.Err(); err != nil {
				return err
			}

			matched := false

			for _, c := range chain {
				if verifyESSCertID(ctx, check.id, c, check.v2, true) == nil {
					matched = true
					break
				}
			}

			if !matched {
				return ErrCertificate
			}
		}

		return nil
	}
}

type essConstraints struct {
	checks   []essRestriction
	policies []asn1.RawValue
}

func essRestrictions(attrs []Attribute) (*essConstraints, error) {
	var out essConstraints

	for _, oid := range []asn1.ObjectIdentifier{oidSigningCertificate(), oidSigningCertificateV2()} {
		raw, present, err := attributeValue(attrs, oid)
		if err != nil {
			return nil, err
		}

		if !present {
			continue
		}

		value, err := der.Read(raw, maximumAttributeBytes)
		if err != nil {
			return nil, ErrSyntax
		}

		fields, err := der.Sequence(value, signingCertificateMinimumFields, signingCertificateMaximumFields)
		if err != nil {
			return nil, ErrSyntax
		}

		ids, err := der.Sequence(fields[0], 1, maximumSigningCertificateIDs)
		if err != nil {
			return nil, ErrSyntax
		}

		for _, id := range ids[1:] {
			out.checks = append(out.checks, essRestriction{id, oid.Equal(oidSigningCertificateV2())})
		}

		if len(fields) == 2 {
			out.policies = append(out.policies, fields[1])
		}
	}

	return &out, nil
}

func withESSPolicies(v *pki.Verifier, sets []asn1.RawValue) (*pki.Verifier, error) {
	for _, set := range sets {
		var ids []x509.OID

		for policy := range der.ValidatedChildren(set) {
			parts, err := der.Sequence(policy, 1, 2)

			var id x509.OID
			if err != nil || id.UnmarshalBinary(parts[0].Bytes) != nil {
				return nil, ErrSyntax
			}

			ids = append(ids, id)
		}

		var err error

		v, err = v.WithRequiredPolicies(ids)
		if err != nil {
			return nil, fmt.Errorf("%w: ESS policies: %w", ErrTrust, err)
		}
	}

	return v, nil
}

func (s *SignedData) mergeRevocations(ctx context.Context, o *TrustOptions) error {
	e := &o.Evidence
	if len(e.CRLs) > maximumEvidenceCRLs || len(e.OCSPResponses) > maximumEvidenceOCSPResponses {
		return ErrPolicy
	}

	e.CRLs = slices.Clone(e.CRLs)
	e.OCSPResponses = slices.Clone(e.OCSPResponses)
	remaining := maximumEvidenceBytes

	for _, c := range s.revocations {
		if err := ctx.Err(); err != nil {
			return err
		}

		mode, raw := pki.RequireCRL, c.DER
		switch {
		case c.Tag == -1:
		case c.Format.Equal(asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 16, 2}):
			v, err := der.Read(c.DER, len(c.DER))
			if err != nil {
				return ErrSyntax
			}

			f, err := der.ChildrenLimit(v, 2)
			if err != nil || len(f) != 2 {
				return ErrSyntax
			}

			mode, raw = pki.RequireOCSP, f[1].FullBytes
		case o.DecodeRevocation != nil:
			var err error

			mode, raw, err = o.DecodeRevocation(ctx, cloneChoices([]BagChoice{c})[0])
			if err != nil {
				return err
			}
		default:
			return ErrUnsupported
		}

		if len(raw) == 0 || len(raw) > remaining {
			return ErrPolicy
		}

		remaining -= len(raw)

		switch mode {
		case pki.RequireCRL:
			e.CRLs = append(e.CRLs, bytes.Clone(raw))
		case pki.RequireOCSP:
			e.OCSPResponses = append(e.OCSPResponses, bytes.Clone(raw))
		default:
			return ErrUnsupported
		}
	}

	return nil
}

// EmbeddedRevocation returns owned, untrusted CRLs and RFC 5940 OCSP
// responses. Unknown formats fail closed. No PKI checks are performed.
func (s *SignedData) EmbeddedRevocation(ctx context.Context) (pki.Evidence, error) {
	if ctx == nil || s == nil {
		return pki.Evidence{}, ErrPolicy
	}

	var options TrustOptions
	if err := s.mergeRevocations(ctx, &options); err != nil {
		return pki.Evidence{}, err
	}

	return options.Evidence, ctx.Err()
}
