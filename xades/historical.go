package xades

import (
	"context"
	"crypto"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"time"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/evidence/ers"
	"github.com/skarm/xmlsec/internal/historical"
	"github.com/skarm/xmlsec/pki"
	"github.com/skarm/xmlsec/timestamp"
)

const (
	codeFormatFailure = "FORMAT_FAILURE"
)

// ErrHistorical reports a non-passing historical workflow. Missing evidence is
// an indeterminate outcome; only demonstrated invalidity is a failed outcome.
var ErrHistorical = historical.ErrValidation

// HistoricalConfig selects the separate EN 319 102-1 V1.4.1 workflow.
// It does not alter Validator or WithTimeValidator policy or establish legal
// qualification.
type HistoricalConfig struct {
	// SignerPKI supplies explicit signer trust, revocation checks and historical
	// constraints.
	SignerPKI pki.HistoricalConfig
	// RecheckSignerFreshness enables the §5.5.4(6) retry before past
	// validation. An otherwise currently valid signer path can pass when
	// all its status assertions are fresh at the earliest verified proof.
	// This does not require archival proof at every past control time.
	RecheckSignerFreshness bool
	// TSA is the required immutable timestamp verifier with revocation checks enabled.
	TSA *timestamp.Verifier
	// TSAHistory selects separate historical certificate and algorithm constraints for
	// timestamp authorities.
	TSAHistory pki.HistoricalOptions
	// TSAIssuerAssurances maps the SHA-256 digest of a timestamp token to
	// the SHA-256 digest of its signing certificate (both DER). Add an entry
	// only after independently authenticating the issuing CA's assurance
	// of non-revocation at signing for that exact token (§5.2.6.4 note 8).
	// This refines expiry diagnostics and supplies no proof of existence.
	TSAIssuerAssurances map[[sha256.Size]byte][sha256.Size]byte
	// Baseline sets signature coverage, external resources and baseline property checks.
	Baseline BaselineVerifyOptions
	// Claims optionally constrains the authenticated signing time, data format and country.
	Claims HistoricalClaimConstraints
	// CounterSignatures optionally requires validation of enclosed countersignatures.
	CounterSignatures *HistoricalCounterSignaturePolicy
	// SignerAttributes optionally verifies authenticated certified roles and signed assertions.
	SignerAttributes *HistoricalSignerAttributePolicy
	// EvidenceRecords enables historical validation of embedded XAdES sealing
	// evidence records using the same offline timestamp trust policy.
	EvidenceRecords *HistoricalEvidenceRecordPolicy
	// MissingTSAAccuracy is an explicit TSA-policy assumption only when the
	// token omits accuracy. Nil refuses to manufacture a precision for its PoE.
	MissingTSAAccuracy *time.Duration
	// TimestampDelay optionally constrains the interval after claimed SigningTime.
	// It does not turn that signer claim into a proof of existence.
	TimestampDelay *time.Duration
	// RequireCertificatePathReferences demands a signed certificate digest for
	// every certificate on the accepted signer path, including its trust anchor.
	// Even when false, any extra references must belong to that path.
	RequireCertificatePathReferences bool
	// RequireDataTimestamp requires one or more signed data-object timestamps
	// and acceptance of every such token. It does not require full data coverage.
	RequireDataTimestamp bool
	// RequireAllTimestamps rejects the operation if any present timestamp fails validation.
	RequireAllTimestamps bool
	// MaxObjects bounds exact objects in the evidence graph. Zero selects 512. The maximum
	// is 2048.
	MaxObjects int
	// MaxEdges bounds evidence graph relationships. Zero selects 4096. It must be at least
	// MaxObjects and at most 8192.
	MaxEdges int
	// MaxBytes bounds aggregate exact object bytes. Zero selects 16 MiB. The maximum is 64
	// MiB.
	MaxBytes int
	// MaxTimestamps bounds timestamp candidates. Zero selects 16. The maximum is 64.
	MaxTimestamps int
}

// HistoricalValidator retains immutable offline trust, coverage and time policy.
// Concurrent operations use separate bounded evidence graphs.
type HistoricalValidator struct {
	// sealingIssuance requires embedded evidence for ordinary timestamps.
	sealingIssuance                  bool
	requireCertificatePathReferences bool
	requireDataTimestamp             bool
	claims                           HistoricalClaimConstraints
	workflow                         historical.Config
	baseline                         BaselineVerifyOptions
	counterSignatures                *HistoricalCounterSignaturePolicy
	signerAttributes                 *historicalSignerAttributes
	evidenceRecords                  *HistoricalEvidenceRecordPolicy
}

// NewHistoricalValidator snapshots explicit policy; no system roots or network
// collection are used. Signer and timestamp policies must require revocation checking.
func NewHistoricalValidator(config HistoricalConfig) (*HistoricalValidator, error) {
	if err := config.Claims.checkConfig(); err != nil {
		return nil, err
	}

	signer, err := pki.NewVerifier(config.SignerPKI.PKI)
	if err != nil {
		return nil, err
	}

	workflow, err := historical.Normalize(historical.Config{
		Signer: signer, SignerHistory: config.SignerPKI.HistoricalOptions,
		TSA: config.TSA, TSAHistory: config.TSAHistory, TSAIssuerAssurances: config.TSAIssuerAssurances,
		MissingAccuracy: config.MissingTSAAccuracy, TimestampDelay: config.TimestampDelay,
		RequireAllTimestamps:   config.RequireAllTimestamps,
		RecheckSignerFreshness: config.RecheckSignerFreshness,
		MaxObjects:             config.MaxObjects, MaxEdges: config.MaxEdges, MaxBytes: config.MaxBytes, MaxTimestamps: config.MaxTimestamps,
	})
	if err != nil {
		return nil, err
	}

	baseline, err := normalizeBaselineVerifyOptions(config.Baseline)
	if err != nil {
		return nil, err
	}

	counters, err := snapshotHistoricalCounterPolicy(config.CounterSignatures)
	if err != nil {
		return nil, err
	}

	attributes, err := snapshotHistoricalAttributePolicy(config.SignerAttributes)
	if err != nil {
		return nil, err
	}

	sealing, err := snapshotHistoricalEvidenceRecordPolicy(config.EvidenceRecords)
	if err != nil {
		return nil, err
	}

	return &HistoricalValidator{requireCertificatePathReferences: config.RequireCertificatePathReferences, requireDataTimestamp: config.RequireDataTimestamp, claims: config.Claims, workflow: workflow, baseline: baseline, counterSignatures: counters, signerAttributes: attributes, evidenceRecords: sealing}, nil
}

// Validate first authenticates the selected baseline XML signature and every
// Reference. It then constructs exact archive/signature timestamp coverage and
// runs the independent historical workflow. A result is returned only on Passed;
// every other outcome retains a diagnostic report and an error.
func (v *HistoricalValidator) Validate(ctx context.Context, doc *document.Document, selected document.Element, certificateDER []byte, at time.Time, input ValidationEvidence) (*HistoricalResult, *HistoricalReport, error) {
	result, report, err := v.validateSignature(ctx, doc, selected, certificateDER, at, input, nil)
	if err != nil {
		return nil, report, err
	}

	if err := v.validateCounterSignatures(ctx, doc, at, result, input.CounterSignatures); err != nil {
		return nil, report, report.constraintFailure(clauseHistoricalCounterSignatures, "countersignatures", err)
	}

	return result, report, nil
}

func (v *HistoricalValidator) validateSignature(ctx context.Context, doc *document.Document, selected document.Element, certificateDER []byte, at time.Time, input ValidationEvidence, enclosing *BasicResult) (*HistoricalResult, *HistoricalReport, error) {
	report := &HistoricalReport{state: &historical.Report{At: at}}
	if v == nil || ctx == nil || at.IsZero() {
		report.state.Cause = ErrProfile
		return nil, report, ErrProfile
	}

	if err := ctx.Err(); err != nil {
		report.state.Cause = err
		return nil, report, err
	}

	if err := checkBaseFormat(ctx, doc, selected); err != nil {
		report.signatureFailure(err)

		return nil, report, err
	}

	baseline, err := VerifyBaseline(ctx, doc, selected, certificateDER, v.baseline)
	if err != nil {
		report.signatureFailure(err)

		return nil, report, err
	}

	if policy := baseline.SignaturePolicy(); policy != nil && !policy.Implied {
		report.creationPolicy = CreationPolicyID{Identifier: policy.Identifier.Identifier, Qualifier: policy.Identifier.Qualifier}
	}

	if enclosing != nil {
		if err := bindHistoricalCounter(ctx, enclosing, baseline.Basic().Signature()); err != nil {
			return nil, report, report.constraintFailure(clauseHistoricalCounterSignatures, "bind-countersignature", err)
		}
	}

	if err := v.checkEvidenceLimits(ctx, input); err != nil {
		report.state.Cause = err
		if errors.Is(err, pki.ErrLimit) {
			report.state.Best = at

			return nil, report, errors.Join(ErrHistorical, err)
		}

		return nil, report, err
	}

	var sealing *historicalSealingRun
	if v.evidenceRecords != nil {
		sealing = &historicalSealingRun{policy: *v.evidenceRecords, at: at}
	}

	if err := v.validateHistoricalInput(ctx, baseline, report, at, input, v.counterSignatures != nil || enclosing != nil, sealing); err != nil {
		return nil, report, err
	}

	result := &HistoricalResult{basic: baseline.Basic(), baseline: baseline, report: report}
	if sealing != nil {
		result.evidenceRecords = sealing.results
		if len(sealing.results) > 0 {
			report.recordConstraint(clauseSealingEvidence, "sealing-evidence", "")
		}
	}

	if v.signerAttributes != nil {
		result.attributes, err = v.signerAttributes.verify(ctx, result)
		if err != nil {
			return nil, report, report.constraintFailure(clauseHistoricalSignerAttributes, "signer-attributes", err)
		}

		report.recordConstraint(clauseHistoricalSignerAttributes, "signer-attributes", "")
	}

	return result, report, nil
}

// Both XAdES and plain countersignatures use this gate. A nil baseline
// indicates a plain signature without signed XAdES properties.
func (v *HistoricalValidator) acceptSignature(ctx context.Context, baseline *BaselineResult, report *HistoricalReport, cause error) error {
	if cause != nil && (!v.workflow.RequireAllTimestamps || ctx.Err() != nil || errors.Is(cause, pki.ErrLimit) || errors.Is(cause, historical.ErrLimit)) {
		return errors.Join(ErrHistorical, cause)
	}

	if v.requireDataTimestamp {
		if err := report.requireContentTimestamp(cause); err != nil {
			return err
		}
	}

	if cause != nil || report.state.Indication != historical.Passed {
		return errors.Join(ErrHistorical, cause)
	}

	if err := v.checkCertificatePathReferences(baseline, report); err != nil {
		return err
	}

	return v.claims.check(baseline, report)
}

func (v *HistoricalValidator) checkEvidenceLimits(ctx context.Context, input ValidationEvidence) error {
	if err := v.workflow.Signer.CheckEvidenceLimits(ctx, input.Signer); err != nil {
		return err
	}

	return v.workflow.TSA.CheckEvidenceLimits(ctx, input.TSA)
}

// HistoricalReport records workflow diagnostics without granting acceptance.
// After Validate returns, accessors copy their values and support concurrent use.
type HistoricalReport struct {
	creationPolicy    CreationPolicyID
	state             *historical.Report
	counterSignatures []HistoricalCounterSignatureReport
}

// Indication is Passed, Failed or Indeterminate. A nil/zero report is indeterminate.
func (r *HistoricalReport) Indication() Indication {
	if r == nil || r.state == nil {
		return Indeterminate
	}

	return Indication(r.state.Indication)
}

// SubIndication identifies the normative reason for a non-passing result.
func (r *HistoricalReport) SubIndication() string {
	if r == nil || r.state == nil {
		return ""
	}

	return r.state.SubIndication
}

// VerificationTime is the explicit present time of this operation.
func (r *HistoricalReport) VerificationTime() time.Time {
	if r == nil || r.state == nil {
		return time.Time{}
	}

	return r.state.At
}

// BestSignatureTime is the earliest authenticated existence upper bound.
func (r *HistoricalReport) BestSignatureTime() time.Time {
	if r == nil || r.state == nil {
		return time.Time{}
	}

	return r.state.Best
}

// ValidationTime is the calculated validation time, never SigningTime substitution.
func (r *HistoricalReport) ValidationTime() time.Time {
	if r == nil || r.state == nil {
		return time.Time{}
	}

	return r.state.Validation
}

// Cause retains the underlying failure without creating a partially trusted result.
func (r *HistoricalReport) Cause() error {
	if r == nil || r.state == nil {
		return nil
	}

	return r.state.Cause
}

// Standard names the published process edition used by this workflow.
func (r *HistoricalReport) Standard() string { return "ETSI EN 319 102-1 V1.4.1 (2024-06)" }

// Proofs returns owned diagnostic records from the completed graph.
func (r *HistoricalReport) Proofs() []HistoricalProof {
	if r == nil || r.state == nil || r.state.Proofs == nil {
		return nil
	}

	facts := r.state.Proofs.Facts()

	out := make([]HistoricalProof, 0, len(facts))
	for _, fact := range facts {
		source := ""
		if fact.Source != ([sha256.Size]byte{}) {
			source = hex.EncodeToString(fact.Source[:])
		}

		out = append(out, HistoricalProof{ObjectSHA256: hex.EncodeToString(fact.Digest[:]), SourceSHA256: source, Kind: string(fact.Kind), At: fact.At})
	}

	return out
}

// Steps returns an owned, reproducible explanation of proof extraction/sliding.
func (r *HistoricalReport) Steps() []HistoricalStep {
	if r == nil || r.state == nil {
		return nil
	}

	out := make([]HistoricalStep, 0, len(r.state.Steps))
	for _, step := range r.state.Steps {
		out = append(out, HistoricalStep{Clause: step.Clause, Action: step.Action, SubIndication: step.SubIndication, ObjectSHA256: stepDigest(step.Object), SourceSHA256: stepDigest(step.Source), Before: step.Before, After: step.After})
	}

	return out
}

func stepDigest(d [sha256.Size]byte) string {
	if d == ([sha256.Size]byte{}) {
		return ""
	}

	return hex.EncodeToString(d[:])
}

// Timestamps returns owned outcomes, including unusable optional attributes.
func (r *HistoricalReport) Timestamps() []HistoricalTimestamp {
	if r == nil || r.state == nil {
		return nil
	}

	out := make([]HistoricalTimestamp, 0, len(r.state.Stamps))
	for _, stamp := range r.state.Stamps {
		var hash crypto.Hash

		var digest string

		if stamp.Indication == historical.Passed {
			hash, digest = stamp.ImprintHash, stamp.ImprintHex
		}

		out = append(out, HistoricalTimestamp{IssuerAssured: stamp.IssuerAssured, ImprintHash: hash, ImprintHex: digest, TokenSHA256: hex.EncodeToString(stamp.Token[:]), CertificateSHA256: hex.EncodeToString(stamp.Certificate[:]), SubIndication: stamp.SubIndication, Generation: stamp.Generation, Upper: stamp.Upper, BestSignatureTime: stamp.Best, ValidationTime: stamp.Validation, Indication: Indication(stamp.Indication), Archive: stamp.Archive, Content: stamp.Content, Ordering: stamp.Ordering})
	}

	return out
}

// HistoricalProof records existence of an exact object by a specified time.
// SourceSHA256 is empty only for present-time observation. Acquisition provenance
// cannot establish this proof.
type HistoricalProof struct {
	// ObjectSHA256 is the hexadecimal SHA-256 digest of the exact object whose existence
	// was established.
	ObjectSHA256 string
	// SourceSHA256 identifies the protecting source. Empty denotes present-time
	// observation.
	SourceSHA256 string
	// Kind identifies the proof's role in the validation workflow.
	Kind string
	// At is the time by which the exact object is known to have existed.
	At time.Time
}

// HistoricalStep identifies one applied validation rule and its exact object and
// evidence sources.
type HistoricalStep struct {
	// Clause identifies the validation clause applied by this step.
	Clause string
	// Action describes the operation performed by this step.
	Action string
	// SubIndication records the detailed validation outcome associated with this step.
	SubIndication string
	// ObjectSHA256 identifies the exact object affected by this step.
	ObjectSHA256 string
	// SourceSHA256 identifies the evidence source used by this step, when present.
	SourceSHA256 string
	// Before is the relevant control time before this step, when applicable.
	Before time.Time
	// After is the relevant control time after this step, when applicable.
	After time.Time
}

// HistoricalTimestamp records a timestamp token's exact identity, time bounds and
// validation outcome.
type HistoricalTimestamp struct {
	// Generation is the token's asserted generation time.
	Generation time.Time
	// Upper is the upper time bound used for proof extraction after accounting for
	// accuracy.
	Upper time.Time
	// BestSignatureTime is the workflow's best signature time for this timestamp token.
	BestSignatureTime time.Time
	// ValidationTime is the time used for the timestamp's certificate validation.
	ValidationTime time.Time
	// ImprintHex is the verified message imprint in hexadecimal. No value
	// is returned for rejected or indeterminate timestamps.
	ImprintHex string
	// TokenSHA256 identifies the exact timestamp token by its hexadecimal SHA-256 digest.
	TokenSHA256 string
	// CertificateSHA256 identifies the timestamp signing certificate, when available.
	CertificateSHA256 string
	// SubIndication records the timestamp's detailed validation outcome.
	SubIndication string
	// ImprintHash identifies the accepted RFC 3161 message imprint algorithm.
	ImprintHash crypto.Hash
	// IssuerAssured reports use of a separately authenticated CA assurance.
	IssuerAssured bool
	// Indication records the timestamp validation outcome.
	Indication Indication
	// Archive reports whether this is an archive timestamp.
	Archive bool
	// Content reports whether this is a content timestamp.
	Content bool
	// Ordering records the token's signed ordering assertion.
	Ordering bool
}

// HistoricalResult records acceptance after every configured historical validation
// requirement passes.
type HistoricalResult struct {
	basic             *BasicResult
	baseline          *BaselineResult
	report            *HistoricalReport
	counterSignatures []*HistoricalResult
	attributes        []HistoricalSignerAttribute
	evidenceRecords   []*ers.Result
}

// Baseline returns the immutable authenticated XML signature and signed claims.
func (r *HistoricalResult) Baseline() *BaselineResult {
	if r == nil {
		return nil
	}

	return r.baseline
}

// Report returns the immutable complete historical explanation.
func (r *HistoricalResult) Report() *HistoricalReport {
	if r == nil {
		return nil
	}

	return r.report
}

// CurrentSignerTrust reports a successful single-instant PKI check.
// For ProcessWithTime, VerificationTime may be an earlier verified upper bound.
func (r *HistoricalResult) CurrentSignerTrust() *pki.Result {
	if r == nil || r.report == nil || r.report.state == nil {
		return nil
	}

	return r.report.state.Current
}

// PastSignerTrust is nonnil only when the separate past-certificate process passed.
func (r *HistoricalResult) PastSignerTrust() *pki.PastCertificateResult {
	if r == nil || r.report == nil || r.report.state == nil {
		return nil
	}

	return r.report.state.Past
}

func (v *HistoricalValidator) validateHistoricalInput(ctx context.Context, baseline *BaselineResult, report *HistoricalReport, at time.Time, input ValidationEvidence, allowCounters bool, sealing *historicalSealingRun) error {
	strictSeal := sealing != nil && sealing.policy.RequireEmbeddedValidation
	if strictSeal {
		if err := checkSealingInputs(ctx, baseline, input); err != nil {
			return report.constraintFailure(clauseSealingEvidence, "embedded-validation", err)
		}
	}

	model, evidence, err := historicalInputWithSeals(ctx, baseline, v.baseline, v.workflow, input, allowCounters, sealing)
	if err != nil {
		if errors.Is(err, ErrEvidenceRecord) {
			return report.constraintFailure(clauseSealingEvidence, "sealing-evidence", err)
		}

		report.state.Cause = err
		report.state.SubIndication = codeFormatFailure

		return err
	}

	workflow := v.workflow
	if strictSeal {
		workflow.RequireAllTimestamps = true
	}

	if v.sealingIssuance && len(model.Timestamps) > 0 {
		// Existing ERS tokens have been checked with their separate policy.
		// Ordinary timestamps must also verify without detached status data.
		workflow.RequireAllTimestamps = true

		evidence.TSA, err = embeddedTimestampEvidence(ctx, baseline, evidence.TSA)
		if err != nil {
			return err
		}
	}

	state, err := historical.Validate(ctx, workflow, model, at, evidence.Signer, evidence.TSA)

	report.state = state
	if err := report.checkScopedStatus(ctx, workflow.Scope, evidence.Signer, err == nil); err != nil {
		return err
	}

	if err := v.acceptSignature(ctx, baseline, report, err); err != nil {
		return err
	}

	if strictSeal {
		if err := checkSealingTimes(model.Certificate, state, sealing.results); err != nil {
			return report.constraintFailure(clauseSealingEvidence, "signature-timestamp", err)
		}
	}

	return nil
}
