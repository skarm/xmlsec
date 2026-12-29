package xades

import (
	"context"
	"slices"
	"time"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/historical"
	"github.com/skarm/xmlsec/pki"
)

// ValidateProcess selects an explicit validation scope for Baseline inputs.
// ProcessCurrent keeps signer and TSA checks at the supplied instant.
// ProcessWithTime allows the earliest verified signature timestamp to set the
// signer control time. Without a signature timestamp it uses the supplied
// instant. Neither scope permits archive-based recovery or time sliding.
// The same selection applies to every nested countersignature. Use
// ProcessHistorical or Validate for the full historical process.
func (v *HistoricalValidator) ValidateProcess(ctx context.Context, mode ValidationProcess, doc *document.Document, selected document.Element, certificateDER []byte, at time.Time, input ValidationEvidence) (*HistoricalResult, *HistoricalReport, error) {
	if mode == ProcessHistorical {
		return v.Validate(ctx, doc, selected, certificateDER, at, input)
	}

	local, err := v.scoped(mode)
	if err != nil {
		return nil, &HistoricalReport{state: &historical.Report{At: at, Cause: err}}, err
	}

	return local.Validate(ctx, doc, selected, certificateDER, at, input)
}

func (v *HistoricalValidator) scoped(mode ValidationProcess) (*HistoricalValidator, error) {
	if v == nil || v.evidenceRecords != nil {
		return nil, ErrProfile
	}

	local := *v

	switch mode {
	case ProcessCurrent:
		local.workflow.Scope = historical.CurrentOnly
	case ProcessWithTime:
		local.workflow.Scope = historical.WithTime
	default:
		return nil, ErrProfile
	}

	if local.counterSignatures != nil {
		policy := *local.counterSignatures

		copyValidator := *policy.Validator
		copyValidator.workflow.CheckBasicFirst = local.workflow.CheckBasicFirst

		child, err := copyValidator.scoped(mode)
		if err != nil {
			return nil, err
		}

		policy.Validator = child
		local.counterSignatures = &policy
	}

	return &local, nil
}

// SignerCertificateAssessment reports the pre-recovery PKI check, including
// the last path and authenticated status evidence on failure. A zero At
// means processing did not reach that step.
func (r *HistoricalReport) SignerCertificateAssessment() pki.CertificateAssessment {
	if r == nil || r.state == nil {
		return pki.CertificateAssessment{}
	}

	out := r.state.Certificate
	out.Evidence = slices.Clone(out.Evidence)

	return out
}

// A proof-time PKIX check cannot see later revocations. Restrict this
// recovery to the same direct signer CRLs as WithTimeValidator.
func (r *HistoricalReport) checkScopedStatus(ctx context.Context, scope historical.Scope, signer pki.Evidence, passed bool) error {
	if !passed || scope != historical.WithTime || !r.state.Best.Before(r.state.At) {
		return nil
	}

	if len(signer.OCSPResponses) > 0 {
		return r.constraintFailure("5.5", "signer-status", ErrProfile)
	}

	var proof time.Time
	if !r.state.Initial.At.IsZero() {
		proof = r.state.Best
	}

	if err := checkRecoveryCRLs(ctx, r.state.Current, signer.CRLs, r.state.At, proof); err != nil {
		return r.constraintFailure("5.5", "signer-status", err)
	}

	return nil
}

// TimestampCertificateAssessment returns the pre-recovery certificate
// assessment for Timestamps()[index]. At is zero for invalid indices or
// candidates that failed before path validation.
func (r *HistoricalReport) TimestampCertificateAssessment(index int) pki.CertificateAssessment {
	if r == nil || r.state == nil || index < 0 || index >= len(r.state.Stamps) || r.state.Stamps[index].Assessment == nil {
		return pki.CertificateAssessment{}
	}

	out := *r.state.Stamps[index].Assessment
	out.Evidence = slices.Clone(out.Evidence)

	return out
}

// InitialCertificateAssessment returns the basic current-time check
// preceding the named with-time process or a successful freshness retry. A zero At means no separate
// current assessment was needed.
func (r *HistoricalReport) InitialCertificateAssessment() pki.CertificateAssessment {
	if r == nil || r.state == nil {
		return pki.CertificateAssessment{}
	}

	out := r.state.Initial
	out.Evidence = slices.Clone(out.Evidence)

	return out
}

// PastTimestampTrust returns the historical TSA decision for Timestamps()[index]
// on an accepted signature. It returns nil for current-time decisions,
// unaccepted timestamps and invalid indices.
func (r *HistoricalResult) PastTimestampTrust(index int) *pki.PastCertificateResult {
	if r == nil || r.report == nil || r.report.state == nil || index < 0 || index >= len(r.report.state.Stamps) {
		return nil
	}

	stamp := r.report.state.Stamps[index]
	if stamp.Indication != historical.Passed {
		return nil
	}

	return stamp.Past
}
