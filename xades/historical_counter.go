package xades

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/historical"
	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/pki"
	"github.com/skarm/xmlsec/xmldsig"
)

const (
	clauseHistoricalCounterSignatures = "5.2.8.4.2.6"
	clauseHistoricalSignerAttributes  = "5.2.8.4.2.7"
	codeSignatureConstraintsFailure   = "SIG_CONSTRAINTS_FAILURE"
	defaultHistoricalCounterCount     = 8
	maximumHistoricalCounterCount     = 32
	defaultHistoricalCounterDepth     = 4
	maximumHistoricalCounterDepth     = 8
	defaultCounterEvidenceBytes       = 16 << 20
	maximumCounterEvidenceBytes       = 64 << 20
)

// ErrHistoricalConstraint reports an unsatisfied countersignature or signer
// attribute constraint in the configured historical workflow.
var ErrHistoricalConstraint = errors.New("historical XAdES signature constraint failed")

// HistoricalCounterSignaturePolicy selects verification of all enclosed
// countersignatures. Pin their certificates with HistoricalCounterSignatureEvidence.
// A separate Validator supplies their signature, PKI, timestamp and attribute
// policies. It must not itself select a countersignature policy because this
// policy applies to the complete bounded tree.
type HistoricalCounterSignaturePolicy struct {
	Validator *HistoricalValidator
	// Require demands at least one directly enclosed countersignature.
	Require bool
	// MaxCount bounds all enclosed signatures. Zero selects 8; maximum 32.
	MaxCount int
	// MaxDepth bounds nesting. Zero selects 4; maximum 8.
	MaxDepth int
	// MaxEvidenceBytes bounds aggregate supplied certificate and revocation DER.
	// Zero selects 16 MiB; maximum 64 MiB.
	MaxEvidenceBytes int
}

// HistoricalCounterSignatureEvidence supplies the explicit signer binding and
// offline evidence for exactly one enclosed signature in the original snapshot.
type HistoricalCounterSignatureEvidence struct {
	Signature      document.Element
	CertificateDER []byte
	Signer         pki.Evidence
	TSA            pki.Evidence
}

// HistoricalCounterSignatureReport describes validation of an exact enclosed
// signature. A diagnostic report confers no acceptance of the enclosing signer.
type HistoricalCounterSignatureReport struct {
	Signature document.Element
	Report    *HistoricalReport
}

// CounterSignatures returns the directly enclosed countersignature diagnostics
// in document order. Nested reports are available from the returned reports.
func (r *HistoricalReport) CounterSignatures() []HistoricalCounterSignatureReport {
	if r == nil {
		return nil
	}

	return slices.Clone(r.counterSignatures)
}

// CounterSignatures returns the accepted, directly enclosed countersignatures
// in document order. A countersignature can itself have accepted children.
func (r *HistoricalResult) CounterSignatures() []*HistoricalResult {
	if r == nil {
		return nil
	}

	return slices.Clone(r.counterSignatures)
}

// XMLSignature returns the exact verified XML signature. A plain XMLDSig
// countersignature has a verified signature without a Baseline result.
func (r *HistoricalResult) XMLSignature() *xmldsig.SignatureResult {
	if r == nil {
		return nil
	}

	return r.basic.Signature()
}

func snapshotHistoricalCounterPolicy(input *HistoricalCounterSignaturePolicy) (*HistoricalCounterSignaturePolicy, error) {
	if input == nil {
		return nil, nil
	}

	p := *input
	if p.Validator == nil || p.Validator.workflow.Signer == nil || p.Validator.counterSignatures != nil {
		return nil, ErrProfile
	}

	if p.MaxCount == 0 {
		p.MaxCount = defaultHistoricalCounterCount
	}

	if p.MaxDepth == 0 {
		p.MaxDepth = defaultHistoricalCounterDepth
	}

	if p.MaxEvidenceBytes == 0 {
		p.MaxEvidenceBytes = defaultCounterEvidenceBytes
	}

	if p.MaxCount < 1 || p.MaxCount > maximumHistoricalCounterCount || p.MaxDepth < 1 || p.MaxDepth > maximumHistoricalCounterDepth ||
		p.MaxEvidenceBytes < 1 || p.MaxEvidenceBytes > maximumCounterEvidenceBytes {
		return nil, ErrProfile
	}

	return &p, nil
}

func (r *HistoricalReport) recordConstraint(clause, action, sub string) {
	at := r.state.Validation
	if clause == clauseHistoricalSignerAttributes {
		at = r.state.Best
	}

	r.state.Steps = append(r.state.Steps, historical.Step{Clause: clause, Action: action, SubIndication: sub, After: at})
}

func (r *HistoricalReport) constraintFailure(clause, action string, err error) error {
	failure := errors.Join(ErrHistorical, ErrHistoricalConstraint, err)
	r.state.Cause = failure
	r.state.Indication = historical.Indeterminate
	r.state.SubIndication = codeSignatureConstraintsFailure
	r.recordConstraint(clause, action, r.state.SubIndication)

	return failure
}

type historicalCounterTraversal struct {
	ctx      context.Context
	doc      *document.Document
	at       time.Time
	policy   *HistoricalCounterSignaturePolicy
	evidence map[document.Element]HistoricalCounterSignatureEvidence
	count    int
}

func (v *HistoricalValidator) validateCounterSignatures(ctx context.Context, doc *document.Document, at time.Time, enclosing *HistoricalResult, evidence []HistoricalCounterSignatureEvidence) error {
	p := v.counterSignatures
	if p == nil {
		if len(evidence) != 0 {
			return fmt.Errorf("%w: countersignature policy is disabled", ErrProfile)
		}

		return nil
	}

	if p.Require && len(enclosing.baseline.CounterSignatures()) == 0 {
		return fmt.Errorf("%w: required countersignature is absent", ErrProfile)
	}

	entries, err := p.indexEvidence(ctx, doc, evidence)
	if err != nil {
		return err
	}

	walk := historicalCounterTraversal{ctx: ctx, doc: doc, at: at, policy: p, evidence: entries}
	if err := walk.verifyChildren(enclosing, 1); err != nil {
		return err
	}

	if len(entries) != 0 {
		return fmt.Errorf("%w: unused countersignature evidence", ErrProfile)
	}

	enclosing.report.recordConstraint(clauseHistoricalCounterSignatures, "countersignatures", "")

	return nil
}

func (p HistoricalCounterSignaturePolicy) indexEvidence(ctx context.Context, doc *document.Document, input []HistoricalCounterSignatureEvidence) (map[document.Element]HistoricalCounterSignatureEvidence, error) {
	if len(input) > p.MaxCount {
		return nil, historical.ErrLimit
	}

	evidence := make(map[document.Element]HistoricalCounterSignatureEvidence, len(input))
	remaining := p.MaxEvidenceBytes

	for _, entry := range input {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		owner, _ := tree.Unwrap(entry.Signature)
		if owner != doc || entry.Signature.Name() != ds(lexicon.DSigElementSignature) || len(entry.CertificateDER) == 0 || len(entry.CertificateDER) > maximumCertificateBytes {
			return nil, ErrProfile
		}

		if _, duplicate := evidence[entry.Signature]; duplicate {
			return nil, fmt.Errorf("%w: duplicate countersignature evidence", ErrProfile)
		}

		if err := p.Validator.checkEvidenceLimits(ctx, ValidationEvidence{Signer: entry.Signer, TSA: entry.TSA}); err != nil {
			return nil, err
		}

		remaining -= len(entry.CertificateDER)
		for _, pkiEvidence := range []pki.Evidence{entry.Signer, entry.TSA} {
			for _, list := range [][][]byte{pkiEvidence.Intermediates, pkiEvidence.CRLs, pkiEvidence.OCSPResponses} {
				for _, raw := range list {
					remaining -= len(raw)
				}
			}
		}

		if remaining < 0 {
			return nil, historical.ErrLimit
		}

		evidence[entry.Signature] = entry
	}

	return evidence, nil
}

func (w *historicalCounterTraversal) verifyChildren(parent *HistoricalResult, depth int) error {
	for _, signature := range parent.baseline.CounterSignatures() {
		if err := w.ctx.Err(); err != nil {
			return err
		}

		w.count++
		if depth > w.policy.MaxDepth || w.count > w.policy.MaxCount {
			return historical.ErrLimit
		}

		entry, found := w.evidence[signature]
		if !found {
			return fmt.Errorf("%w: missing countersignature signer evidence", ErrProfile)
		}

		delete(w.evidence, signature)

		child, report, err := w.policy.Validator.validateCounterSignature(w.ctx, w.doc, parent.basic, w.at, entry)
		parent.report.counterSignatures = append(parent.report.counterSignatures, HistoricalCounterSignatureReport{Signature: signature, Report: report})

		if err != nil {
			return err
		}

		if err := w.verifyChildren(child, depth+1); err != nil {
			return report.constraintFailure(clauseHistoricalCounterSignatures, "countersignatures", err)
		}

		parent.counterSignatures = append(parent.counterSignatures, child)
	}

	return nil
}

func (v *HistoricalValidator) validateCounterSignature(ctx context.Context, doc *document.Document, enclosing *BasicResult, at time.Time, entry HistoricalCounterSignatureEvidence) (*HistoricalResult, *HistoricalReport, error) {
	qualifying, err := findBaselineQualifying(entry.Signature)
	if err != nil {
		return nil, &HistoricalReport{state: &historical.Report{At: at, SubIndication: codeFormatFailure, Cause: err}}, err
	}

	input := ValidationEvidence{Signer: entry.Signer, TSA: entry.TSA}
	if qualifying.Valid() {
		return v.validateSignature(ctx, doc, entry.Signature, entry.CertificateDER, at, input, enclosing)
	}

	if v.evidenceRecords != nil && v.evidenceRecords.Require {
		report := &HistoricalReport{state: &historical.Report{At: at}}

		return nil, report, report.constraintFailure(clauseSealingEvidence, "sealing-evidence", ErrEvidenceRecord)
	}

	return v.validatePlainCounterSignature(ctx, doc, enclosing, at, entry)
}

func bindHistoricalCounter(ctx context.Context, enclosing *BasicResult, signature *xmldsig.SignatureResult) error {
	if err := VerifyCounterSignature(ctx, enclosing, signature); err != nil {
		return err
	}

	target, err := childNamed(enclosing.Signature().Signature(), ds(lexicon.DSigElementSignatureValue))
	if err != nil {
		return err
	}

	for _, ref := range signature.References() {
		if ref.Target().Same(target) && ref.CoversElement(target) && ref.IsCanonicalXML() {
			return nil
		}
	}

	return fmt.Errorf("%w: countersignature must digest canonical SignatureValue", ErrProfile)
}
