package xades

import (
	"context"
	"time"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/pki"
)

// ValidationProcess is an upper bound on the process selected by clause 5.1.2.
// The zero value selects the highest configured process.
type ValidationProcess string

const (
	// ProcessCurrent selects explicit current-time certificate validation.
	ProcessCurrent ValidationProcess = "current-time"
	// ProcessWithTime allows validation at verified signature proof time.
	ProcessWithTime ValidationProcess = "with-time"
	// ProcessHistorical allows historical recovery from validated archive evidence.
	ProcessHistorical ValidationProcess = "historical"
)

// ValidationProcesses is an ordered set of separately configured validators.
// Current is mandatory. Historical requires WithTime. WithTime must have
// embedded material support enabled. No process retries a failed operation
// under another profile.
type ValidationProcesses struct {
	// PolicyID is the application label for the local validation rules.
	// It is distinct from identifiers asserted by a signer.
	PolicyID   string
	Current    *Validator
	WithTime   *WithTimeValidator
	Historical *HistoricalValidator
}

// ProcessReport records the chosen process, outcome and its original report.
type ProcessReport struct {
	policyID                  string
	signer                    *pki.Result
	past                      *pki.PastCertificateResult
	accepted                  *BasicResult
	IssuerSerialWarning       bool
	Cause                     error
	Selected                  ValidationProcess
	Indication                Indication
	SubIndication             string
	VerificationTime          time.Time
	SignerRevocationUnchecked bool
	WithTime                  *WithTimeReport
	Historical                *HistoricalReport
}

// TotalIndication maps a component outcome to the signature-level indication.
func (r ProcessReport) TotalIndication() string {
	switch r.Indication {
	case Passed:
		return "TOTAL-PASSED"
	case Failed:
		return "TOTAL-FAILED"
	default:
		return "INDETERMINATE"
	}
}

// ProcessResult contains exactly one accepted result after a successful call.
type ProcessResult struct {
	Current    *ValidationResult
	WithTime   *WithTimeResult
	Historical *HistoricalResult
}

func (p ValidationProcesses) selectProcess(maximum ValidationProcess) (ValidationProcess, error) {
	if p.Current == nil || p.Current.signer == nil || p.Historical != nil && (p.WithTime == nil || p.Historical.workflow.Signer == nil) || p.WithTime != nil && !p.WithTime.allowEmbedded {
		return "", ErrProfile
	}

	switch maximum {
	case "", ProcessHistorical:
		if p.Historical != nil {
			return ProcessHistorical, nil
		}

		fallthrough
	case ProcessWithTime:
		if p.WithTime != nil {
			return ProcessWithTime, nil
		}

		fallthrough
	case ProcessCurrent:
		return ProcessCurrent, nil
	default:
		return "", ErrProfile
	}
}

// Validate selects the highest supported process up to maximum before
// examining any XML. Input content can never trigger a policy downgrade.
// Set maximum to the empty string to use the highest configured process.
func (p ValidationProcesses) Validate(ctx context.Context, maximum ValidationProcess, doc *document.Document, selected document.Element, certificateDER []byte, at time.Time, evidence ValidationEvidence) (*ProcessResult, ProcessReport, error) {
	process, err := p.selectProcess(maximum)

	report := ProcessReport{Selected: process, VerificationTime: at, policyID: p.PolicyID}
	if err != nil {
		report.Cause = err

		return nil, report, err
	}

	result := new(ProcessResult)

	switch process {
	case ProcessCurrent:
		report.SignerRevocationUnchecked = p.Current.signer.RevocationMode() == pki.NoRevocation
		result.Current, err = p.Current.ValidateEnveloped(ctx, doc, selected, certificateDER, at, evidence)

		report.SubIndication = signatureSubIndication(err)
		if report.SubIndication == subHashFailure || report.SubIndication == subSignatureFailure || report.SubIndication == codeFormatFailure {
			report.Indication = Failed
		}
	case ProcessWithTime:
		result.WithTime, report.WithTime, err = p.WithTime.ValidateEnveloped(ctx, doc, selected, certificateDER, at, evidence)
		report.Indication = report.WithTime.Indication()
		report.SubIndication = report.WithTime.SubIndication()
	case ProcessHistorical:
		result.Historical, report.Historical, err = p.Historical.Validate(ctx, doc, selected, certificateDER, at, evidence)
		report.Indication = report.Historical.Indication()
		report.SubIndication = report.Historical.SubIndication()
	}

	if err != nil {
		report.Cause = err

		return nil, report, err
	}

	report.accepted = result.acceptedBasic(process)
	report.signer, report.past = result.signerTrust(process)
	report.Indication = Passed

	return result, report, nil
}
