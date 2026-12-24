package xades

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/x509cert"
	"github.com/skarm/xmlsec/pki"
	"github.com/skarm/xmlsec/timestamp"
)

const (
	profileEnvelopedWithTime = "xmlsec-enveloped-with-time-v1"
)

// ErrTimestampDelay reports that the verified upper bound is at or beyond
// the configured deadline relative to the signed time claim.
var ErrTimestampDelay = errors.New("xades: signature timestamp delay exceeded")

// WithTimeConfig selects the separate B-T profile. It checks signer PKIX and
// revocation at the earliest proven existence of SignatureValue, with evidence
// fresh at that proof time. TSA trust and evidence freshness are checked at
// verification time. The profile does not recover expired TSA chains, archive
// evidence or obsolete cryptography.
type WithTimeConfig struct {
	// AllowEmbeddedValidationData permits direct B-LT material as untrusted
	// candidates. Archive properties remain outside this process.
	AllowEmbeddedValidationData bool
	// Freshness optionally enforces EN 319 102-1 clause 5.2.5 in addition
	// to PKI policy. Nil retains the configured PKI freshness rules alone.
	Freshness *RevocationFreshness
	// RequireCertificatePathReferences demands an authenticated digest
	// for every member of the accepted path, including the trust anchor.
	RequireCertificatePathReferences bool
	// SignerPKI sets explicit document signer trust and offline revocation policy.
	// Only direct complete signer CRLs are supported. Delta, scoped and indirect
	// CRLs remain outside this B-T profile even when accepted by general PKI.
	SignerPKI pki.Config
	// TSA supplies a trusted timestamp verifier with revocation checks enabled.
	TSA *timestamp.Verifier
	// Basic sets the closed basic signature profile's ID and algorithm policy.
	Basic VerifyOptions
	// TimestampDelay optionally requires SigningTime plus this nonnegative
	// duration to be strictly later than the earliest verified proof upper bound.
	TimestampDelay *time.Duration
	// MaxTimestamps bounds timestamp tokens; zero selects 8, with a maximum of 32.
	MaxTimestamps int
	// MaxTokenBytes bounds each timestamp token; zero selects 4 MiB, with a 16 MiB maximum.
	MaxTokenBytes int
}

// WithTimeValidator applies the closed XAdES B-T profile using authenticated time
// evidence for signer validation.
type WithTimeValidator struct {
	allowEmbedded  bool
	freshness      *RevocationFreshness
	requirePath    bool
	timestampDelay *time.Duration
	signer         *pki.Verifier
	tsa            *timestamp.Verifier
	basic          VerifyOptions
	maxTimestamps  int
	maxTokenBytes  int
}

// NewWithTimeValidator validates and snapshots the closed with-time XAdES policy and
// trusted TSA verifier.
func NewWithTimeValidator(c WithTimeConfig) (*WithTimeValidator, error) {
	if err := c.Basic.Claims.validate(); err != nil {
		return nil, err
	}

	if c.SignerPKI.Revocation == pki.NoRevocation || c.TSA == nil || c.TSA.RevocationMode() == pki.NoRevocation {
		return nil, fmt.Errorf("%w: checked signer and TSA revocation required", ErrProfile)
	}

	o, e := normalizeTimedLimits(TimedOptions{MaxTimestamps: c.MaxTimestamps, MaxTokenBytes: c.MaxTokenBytes})
	if e != nil {
		return nil, e
	}

	v, e := pki.NewVerifier(c.SignerPKI)
	if e != nil {
		return nil, e
	}

	if len(c.Basic.AdditionalCertificateDigests) > maxBasicAdditionalReferences || len(c.Basic.PolicyDocument) > maximumPolicyDocumentBytes {
		return nil, ErrProfile
	}

	c.Basic.PolicyDocument = slices.Clone(c.Basic.PolicyDocument)
	c.Basic.AdditionalCertificateDigests = slices.Clone(c.Basic.AdditionalCertificateDigests)
	c.Basic.Policy.AllowedSignatureMethods = slices.Clone(c.Basic.Policy.AllowedSignatureMethods)
	c.Basic.Policy.AllowedDigestMethods = slices.Clone(c.Basic.Policy.AllowedDigestMethods)

	if c.TimestampDelay != nil {
		delay := *c.TimestampDelay
		if delay < 0 {
			return nil, ErrProfile
		}

		c.TimestampDelay = &delay
	}

	freshness, err := c.Freshness.snapshot()
	if err != nil {
		return nil, err
	}

	return &WithTimeValidator{allowEmbedded: c.AllowEmbeddedValidationData, freshness: freshness, requirePath: c.RequireCertificatePathReferences, timestampDelay: c.TimestampDelay, signer: v, tsa: c.TSA, basic: c.Basic, maxTimestamps: o.MaxTimestamps, maxTokenBytes: o.MaxTokenBytes}, nil
}

// ValidateEnveloped independently verifies SignatureValue, all References and
// the basic certificate binding before considering timestamps. ALL present
// SignatureTimeStamp tokens must verify with TSA trust at at. SigningTime is
// never a proof. Signer trust then uses the earliest verified upper-bound time.
// This profile accepts embedded B-LT data only when enabled and provides no
// general historical EN 319 102-1, control-time sliding or archive recovery.
// Any error returns no result, including an Indeterminate diagnostic report.
func (v *WithTimeValidator) ValidateEnveloped(ctx context.Context, doc *document.Document, selected document.Element, certificateDER []byte, at time.Time, evidence ValidationEvidence) (*WithTimeResult, *WithTimeReport, error) {
	report := &WithTimeReport{at: at}

	reject := func(err error) (*WithTimeResult, *WithTimeReport, error) { report.cause = err; return nil, report, err }
	if v == nil || v.signer == nil || v.tsa == nil || ctx == nil || at.IsZero() {
		return reject(ErrProfile)
	}

	if err := ctx.Err(); err != nil {
		return reject(err)
	}

	basic, err := verifyBasicEnveloped(ctx, doc, selected, certificateDER, v.basic, true)
	if err != nil {
		report.sub = signatureSubIndication(err)
		if report.sub == subHashFailure || report.sub == subSignatureFailure || report.sub == codeFormatFailure {
			report.indication = Failed
		}

		return reject(err)
	}

	local, evidence, embedded, err := v.withMaterial(ctx, selected, evidence)
	if err != nil {
		return reject(err)
	}

	o, err := normalizeTimed(TimedOptions{Basic: v.basic, TSA: local.tsa, At: at, Evidence: evidence.TSA, MaxTimestamps: v.maxTimestamps, MaxTokenBytes: v.maxTokenBytes})
	if err != nil {
		return reject(err)
	}

	tokens, err := verifySignatureTimestampsMode(ctx, selected, o, false, embedded)
	if err != nil {
		return reject(err)
	}

	proof, err := earliestVerifiedProof(tokens, at)
	if err != nil {
		return reject(err)
	}

	report.proof = proof.at

	if v.timestampDelay != nil && !basic.ClaimedSigningTime().Add(*v.timestampDelay).After(proof.at) {
		report.sub = codeSignatureConstraintsFailure

		return reject(ErrTimestampDelay)
	}

	originalCertificate := basic.CertificateDER()

	certificate, err := x509cert.ParseWithMaxBytes(originalCertificate, len(originalCertificate))
	if err != nil {
		return reject(ErrCertificate)
	}

	if proof.at.Before(certificate.NotBefore) || !proof.at.Before(certificate.NotAfter) {
		report.sub = "OUT_OF_BOUNDS_NO_POE"

		return reject(fmt.Errorf("%w: proof outside signer certificate validity", ErrLevel))
	}

	trust, _, err := v.signer.Verify(ctx, certificateDER, proof.at, evidence.Signer)
	if err != nil {
		if errors.Is(err, pki.ErrRevoked) {
			report.indication = Failed
			report.sub = "REVOKED"
		}

		return reject(err)
	}

	if err = refuseCRLRecovery(ctx, trust, evidence.Signer.CRLs, at); err != nil {
		return reject(err)
	}

	if trust.RevocationStatus() != pki.Valid {
		return reject(ErrProfile)
	}

	if err = ctx.Err(); err != nil {
		return reject(err)
	}

	if err := v.basic.checkPath(trust, v.requirePath); err != nil {
		report.sub = codeSignatureConstraintsFailure

		return reject(err)
	}

	if err := v.freshness.check(trust, tokens); err != nil {
		report.sub = codeTryLater

		return reject(err)
	}

	report.indication = Passed

	return &WithTimeResult{basic, trust, tokens, at, proof.at}, report, nil
}

// WithTimeReport records diagnostics; acceptance requires every check to pass and
// a result to be returned. Failed denotes proven cryptographic failure or
// revocation at proof time. Unsupported, missing or untrusted evidence produces
// Indeterminate.
type WithTimeReport struct {
	sub        string
	indication Indication
	at         time.Time
	proof      time.Time
	cause      error
}

// Indication returns the validation indication.
func (r *WithTimeReport) Indication() Indication {
	if r == nil {
		return Indeterminate
	}

	return r.indication
}

// SubIndication returns the detailed cause of a signed-data, signature-value
// or signed-claim failure. Other stages may leave it empty.
func (r *WithTimeReport) SubIndication() string {
	if r == nil {
		return ""
	}

	return r.sub
}

// VerificationTime returns the explicit time used for verification.
func (r *WithTimeReport) VerificationTime() time.Time {
	if r == nil {
		return time.Time{}
	}

	return r.at
}

// ProofTime is the earliest verified GenTime plus its declared Accuracy. A
// token without Accuracy uses its asserted GenTime under the trusted TSA policy.
func (r *WithTimeReport) ProofTime() time.Time {
	if r == nil {
		return time.Time{}
	}

	return r.proof
}

// Cause returns the underlying validation failure, if any.
func (r *WithTimeReport) Cause() error {
	if r == nil {
		return nil
	}

	return r.cause
}

// Profile returns the closed validation profile identifier.
func (r *WithTimeReport) Profile() string {
	if r == nil {
		return ""
	}

	return profileEnvelopedWithTime
}

// WithTimeResult retains an immutable signature accepted under the configured closed
// with-time profile.
type WithTimeResult struct {
	basic      *BasicResult
	trust      *pki.Result
	timestamps []*timestamp.Result
	at         time.Time
	proof      time.Time
}

// Basic returns the immutable basic XAdES result.
func (r *WithTimeResult) Basic() *BasicResult {
	if r == nil {
		return nil
	}

	return r.basic
}

// SignerTrust returns the immutable document signer trust result.
func (r *WithTimeResult) SignerTrust() *pki.Result {
	if r == nil {
		return nil
	}

	return r.trust
}

// Timestamps returns an owned slice of immutable verified timestamp results.
func (r *WithTimeResult) Timestamps() []*timestamp.Result {
	if r == nil {
		return nil
	}

	return append([]*timestamp.Result(nil), r.timestamps...)
}

// VerificationTime returns the explicit time used for verification.
func (r *WithTimeResult) VerificationTime() time.Time {
	if r == nil {
		return time.Time{}
	}

	return r.at
}

// ProofTime returns the authenticated time used as signature-existence evidence.
func (r *WithTimeResult) ProofTime() time.Time {
	if r == nil {
		return time.Time{}
	}

	return r.proof
}

// Profile returns the closed validation profile identifier.
func (r *WithTimeResult) Profile() string {
	if r == nil {
		return ""
	}

	return profileEnvelopedWithTime
}

func earliestVerifiedProof(tokens []*timestamp.Result, at time.Time) (signatureProof, error) {
	var proof signatureProof

	for _, token := range tokens {
		if token.Trust().RevocationStatus() != pki.Valid {
			return proof, ErrProfile
		}

		info := token.Info()

		upper := info.GenTime()
		if accuracy, ok := info.Accuracy(); ok {
			upper = upper.Add(accuracy)
		}

		if upper.After(at) {
			return proof, fmt.Errorf("%w: proof upper bound is in the future", ErrTimestamp)
		}

		proof.add(upper)
	}

	if !proof.present {
		return proof, ErrTimestamp
	}

	return proof, nil
}
