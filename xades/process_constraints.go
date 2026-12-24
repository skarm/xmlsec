package xades

import (
	"context"
	"errors"
	"time"

	"github.com/skarm/xmlsec/document"
)

// SignatureConstraints supplements component validators with final acceptance
// checks. Required properties are direct children of the authenticated signed
// property groups. Only validated timestamp tokens count toward minima.
type SignatureConstraints struct {
	Algorithms             *AlgorithmSchedule
	Required               []document.Name
	MinSignatureTimestamps int
	MinArchiveTimestamps   int
}

// ConstraintError lists all missing requirements. An unsigned XML property
// with the same name cannot satisfy a signed requirement.
type ConstraintError struct {
	Missing                     []document.Name
	SignatureTimestampShortfall int
	ArchiveTimestampShortfall   int
}

func (e *ConstraintError) Error() string {
	return "XAdES signature acceptance constraints not satisfied"
}
func (e *ConstraintError) Unwrap() error { return ErrProfile }

// Validate applies the selected process once, then checks the signature at
// that process's trusted time. A constraint failure never returns a result or
// retries under a different process. PKI, TSA and evidence constraints belong
// to the corresponding configured validators.
func (s SignatureConstraints) Validate(ctx context.Context, p ValidationProcesses, maximum ValidationProcess, doc *document.Document, selected document.Element, certificateDER []byte, at time.Time, input ValidationEvidence) (*ProcessResult, ProcessReport, error) {
	const limit = 128
	if ctx == nil || len(s.Required) > limit || s.MinSignatureTimestamps < 0 || s.MinArchiveTimestamps < 0 || s.MinSignatureTimestamps > limit || s.MinArchiveTimestamps > limit || s.Algorithms != nil && len(s.Algorithms.rules) == 0 {
		return nil, ProcessReport{Cause: ErrProfile}, ErrProfile
	}

	required := append([]document.Name(nil), s.Required...)

	result, report, err := p.Validate(ctx, maximum, doc, selected, certificateDER, at, input)
	if err != nil {
		return nil, report, err
	}

	control, stamps, archives := acceptedEvidence(result, report)
	basic := report.accepted
	missing := &ConstraintError{SignatureTimestampShortfall: max(0, s.MinSignatureTimestamps-stamps), ArchiveTimestampShortfall: max(0, s.MinArchiveTimestamps-archives)}
	present := make(map[document.Name]bool)

	for _, group := range basic.SignedProperties().Children() {
		for _, element := range group.Children() {
			present[element.Name()] = true
		}
	}

	for _, n := range required {
		if !present[n] {
			missing.Missing = append(missing.Missing, n)
		}
	}

	if len(missing.Missing) != 0 || missing.SignatureTimestampShortfall != 0 || missing.ArchiveTimestampShortfall != 0 {
		err = missing
		report.SubIndication = codeSignatureConstraintsFailure
	}

	if s.Algorithms != nil {
		certificate, e := cert(basic.CertificateDER())
		if e == nil {
			e = (&AlgorithmCheck{Schedule: s.Algorithms, At: control}).check(ctx, basic.Signature().Signature(), certificate, basic.Signature())
		}

		if e != nil {
			err = errors.Join(e, err)
			report.SubIndication = "CRYPTO_CONSTRAINTS_FAILURE_NO_POE"
		}
	}

	if ctx.Err() != nil {
		err = ctx.Err()
		report.SubIndication = ""
	}

	if err != nil {
		report.accepted = nil
		report.Indication = Indeterminate
		report.Cause = err

		return nil, report, err
	}

	return result, report, nil
}

func acceptedEvidence(result *ProcessResult, r ProcessReport) (time.Time, int, int) {
	switch r.Selected {
	case ProcessCurrent:
		return r.VerificationTime, len(result.Current.Timestamps()), len(result.Current.ArchiveTimestamps())
	case ProcessWithTime:
		return result.WithTime.ProofTime(), len(result.WithTime.Timestamps()), 0
	default:
		var stamps, archives int

		for _, ts := range r.Historical.Timestamps() {
			if ts.Indication != Passed || ts.Content {
				continue
			}

			if ts.Archive {
				archives++
			} else {
				stamps++
			}
		}

		return r.Historical.ValidationTime(), stamps, archives
	}
}
