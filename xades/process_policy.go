package xades

import (
	"context"
	"time"

	"github.com/skarm/xmlsec/document"
)

// BasicSignaturePolicy signs the SHA-256 digest of Document under ID.
// A zero ID creates SignaturePolicyImplied without a policy document.
type BasicSignaturePolicy struct {
	ID       CreationPolicyID
	Document []byte
}

func (o SignOptions) verifyOptions(id document.Name) VerifyOptions {
	opts := VerifyOptions{IDAttribute: id, Policy: o.Policy, AdditionalCertificateDigests: o.AdditionalCertificateDigests, Claims: BasicClaimConstraints{ProductionPlace: o.ProductionPlace}}
	if o.SignaturePolicy != nil {
		opts.AllowSignaturePolicy = true
		opts.PolicyDocument = o.SignaturePolicy.Document
	}

	return opts
}

// CreationPolicy returns the authenticated explicit policy identifier, if any.
func (r *BasicResult) CreationPolicy() CreationPolicyID {
	if r == nil {
		return CreationPolicyID{}
	}

	return r.creationPolicy
}

// ValidationPolicies chooses a locally configured validation policy. Every
// mapped set must implement the same process hierarchy as the default.
type ValidationPolicies struct {
	defaults      ValidationProcesses
	mapped        map[CreationPolicyID]ValidationProcesses
	allowUnmapped bool
}

// NewValidationPolicies snapshots a local mapping. Absent and implied
// policies use defaults. An unknown identifier can only use defaults with
// allowUnmapped. Every configured process must be safe on untrusted input.
func NewValidationPolicies(defaults ValidationProcesses, mapped map[CreationPolicyID]ValidationProcesses, allowUnmapped bool) (*ValidationPolicies, error) {
	maximum, err := defaults.selectProcess("")
	if err != nil {
		return nil, err
	}

	out := &ValidationPolicies{defaults: defaults, mapped: make(map[CreationPolicyID]ValidationProcesses, len(mapped)), allowUnmapped: allowUnmapped}
	for id, processes := range mapped {
		level, err := processes.selectProcess("")
		if err != nil || level != maximum || id.Identifier == "" {
			return nil, ErrProfile
		}

		if _, err := buildObjectIdentifier(nameSigPolicyID, ObjectIdentifier{Identifier: id.Identifier, Qualifier: id.Qualifier}); err != nil {
			return nil, err
		}

		if maximum == ProcessHistorical && !samePropertyBinding(defaults.Historical, processes.Historical) {
			return nil, ErrProfile
		}

		out.mapped[id] = processes
	}

	return out, nil
}

// Validate uses an untrusted hint only for local lookup. Validation of the
// selected signature, policy digest and constraints must all succeed.
func (p *ValidationPolicies) Validate(ctx context.Context, maximum ValidationProcess, doc *document.Document, selected document.Element, certificateDER []byte, at time.Time, input ValidationEvidence) (*ProcessResult, ProcessReport, error) {
	report := ProcessReport{VerificationTime: at}
	if p == nil || ctx == nil || at.IsZero() {
		report.Cause = ErrProfile

		return nil, report, report.Cause
	}

	mode, err := p.defaults.selectProcess(maximum)
	if err != nil {
		report.Cause = err

		return nil, report, err
	}

	report.Selected = mode
	if err := checkBaseFormat(ctx, doc, selected); err != nil {
		report.Cause = err

		report.SubIndication = signatureSubIndication(err)
		if report.SubIndication == codeFormatFailure {
			report.Indication = Failed
		}

		return nil, report, err
	}

	var indirect *IndirectProperties
	if mode == ProcessHistorical {
		indirect = p.defaults.Historical.baseline.Indirect
	}

	id, err := creationPolicyHint(ctx, selected, indirect)
	if err != nil {
		report.Cause = err

		return nil, report, err
	}

	processes := p.defaults
	if id.Identifier != "" {
		if mapped, ok := p.mapped[id]; ok {
			processes = mapped
		} else if !p.allowUnmapped {
			report.Cause = ErrPolicyProcessing
			report.SubIndication = signatureSubIndication(report.Cause)

			return nil, report, report.Cause
		}
	}

	return processes.Validate(ctx, mode, doc, selected, certificateDER, at, input)
}
