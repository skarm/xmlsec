package xades

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/historical"
	"github.com/skarm/xmlsec/internal/tree"
)

// ErrPolicyUnavailable indicates that an explicit creation-policy document
// is unavailable in the selected offline policy configuration.
var ErrPolicyUnavailable = errors.New("xades: signature policy document unavailable")

// ErrPolicyProcessing indicates a policy document mismatch or a rejected
// mapping. A policy identifier never supplies trust by itself.
var ErrPolicyProcessing = errors.New("xades: signature policy processing failed")

// CreationPolicyID identifies the signed policy by its exact URI and optional
// qualifier. Descriptive text has no role in selecting validation rules.
type CreationPolicyID struct {
	Identifier string
	Qualifier  string
}

// HistoricalPolicies maps allowed creation-policy identifiers to frozen,
// locally configured validation rules. It never dereferences policy URIs.
type HistoricalPolicies struct {
	defaults      *HistoricalValidator
	mappings      map[CreationPolicyID]*HistoricalValidator
	allowUnmapped bool
}

// NewHistoricalPolicies snapshots a local policy mapping. The default applies
// to absent and implied policies. With allowUnmapped it also applies to an
// unknown explicit identifier, whose document must still match its signed hash.
// All configured validators must be safe to run on untrusted XML.
func NewHistoricalPolicies(defaults *HistoricalValidator, mappings map[CreationPolicyID]*HistoricalValidator, allowUnmapped bool) (*HistoricalPolicies, error) {
	if defaults == nil || defaults.workflow.Signer == nil {
		return nil, ErrProfile
	}

	policies := &HistoricalPolicies{defaults: defaults, mappings: make(map[CreationPolicyID]*HistoricalValidator, len(mappings)), allowUnmapped: allowUnmapped}
	for id, validator := range mappings {
		if id.Identifier == "" || validator == nil || validator.workflow.Signer == nil {
			return nil, ErrProfile
		}

		if _, err := buildObjectIdentifier(nameSigPolicyID, ObjectIdentifier{Identifier: id.Identifier, Qualifier: id.Qualifier}); err != nil {
			return nil, err
		}

		// Lookup and validation must use exactly the same property snapshot.
		if !samePropertyBinding(defaults, validator) {
			return nil, ErrProfile
		}

		policies.mappings[id] = validator
	}

	return policies, nil
}

func samePropertyBinding(first, second *HistoricalValidator) bool {
	a, b := first.baseline.Indirect, second.baseline.Indirect
	return a == b || a != nil && b != nil && a.PropertyLocation == b.PropertyLocation && a.Document == b.Document && slices.Equal(a.Evidence, b.Evidence)
}

// Validate uses an untrusted local lookup hint only to select which verifier
// to run. The selected verifier authenticates SignedProperties and checks the
// policy digest. No second choice is tried after any validation failure.
func (p *HistoricalPolicies) Validate(ctx context.Context, doc *document.Document, selected document.Element, certificateDER []byte, at time.Time, input ValidationEvidence) (*HistoricalResult, *HistoricalReport, error) {
	return p.validateMode(ctx, ProcessHistorical, doc, selected, certificateDER, at, input)
}

// ValidateProcess binds the named local policy set to one explicit Baseline
// process. The application supplies a nonempty identifier that distinguishes
// its configured constraints. Nil supplied opts into KeyInfo discovery.
// The detailed report for every mode is in ProcessReport.Historical.
func (p *HistoricalPolicies) ValidateProcess(ctx context.Context, policyID string, mode ValidationProcess, doc *document.Document, selected document.Element, supplied []byte, at time.Time, input ValidationEvidence) (*HistoricalResult, ProcessReport, error) {
	report := ProcessReport{Selected: mode, policyID: policyID, VerificationTime: at}
	if p == nil || p.defaults == nil || ctx == nil || policyID == "" || at.IsZero() || mode != ProcessCurrent && mode != ProcessWithTime && mode != ProcessHistorical {
		report.Cause = ErrProfile
		return nil, report, ErrProfile
	}

	candidate, err := identifySigningCertificate(ctx, doc, selected, supplied, p.defaults.baseline.Indirect)
	if err != nil {
		report.Cause = err
		report.SubIndication = signatureSubIndication(err)

		if report.SubIndication == codeFormatFailure {
			report.Indication = Failed
		}

		return nil, report, err
	}

	report.IssuerSerialWarning = candidate.IssuerSerialWarning

	result, detail, err := p.validateMode(ctx, mode, doc, selected, candidate.DER, at, input)
	report.Historical = detail
	report.Indication = detail.Indication()
	report.SubIndication = detail.SubIndication()
	report.Cause = err

	if err != nil {
		return nil, report, err
	}

	report.accepted = result.Baseline().Basic()
	report.signer, report.past = result.CurrentSignerTrust(), result.PastSignerTrust()

	return result, report, nil
}

func (p *HistoricalPolicies) validateMode(ctx context.Context, mode ValidationProcess, doc *document.Document, selected document.Element, certificateDER []byte, at time.Time, input ValidationEvidence) (*HistoricalResult, *HistoricalReport, error) {
	report := &HistoricalReport{state: &historical.Report{At: at}}

	owner, _ := tree.Unwrap(selected)
	if p == nil || p.defaults == nil || ctx == nil || doc == nil || doc != owner || at.IsZero() {
		report.state.Cause = ErrProfile
		return nil, report, ErrProfile
	}

	if err := checkBaseFormat(ctx, doc, selected); err != nil {
		report.signatureFailure(err)
		return nil, report, err
	}

	id, err := creationPolicyHint(ctx, selected, p.defaults.baseline.Indirect)
	if err != nil {
		report.signatureFailure(err)

		return nil, report, err
	}

	validator := p.defaults
	if id.Identifier != "" {
		if mapped, ok := p.mappings[id]; ok {
			validator = mapped
		} else if !p.allowUnmapped {
			report.signatureFailure(ErrPolicyProcessing)

			return nil, report, ErrPolicyProcessing
		}
	}

	local := *validator
	local.workflow.CheckBasicFirst = mode == ProcessWithTime

	result, report, err := local.ValidateProcess(ctx, mode, doc, selected, certificateDER, at, input)
	if err != nil {
		return nil, report, err
	}

	if report.CreationPolicy() != id {
		report.state.Indication = historical.Indeterminate
		report.signatureFailure(ErrPolicyProcessing)

		return nil, report, ErrPolicyProcessing
	}

	return result, report, nil
}

// CreationPolicy returns the verified explicit identifier, or the zero
// value if none was authenticated before validation stopped.
func (r *HistoricalReport) CreationPolicy() CreationPolicyID {
	if r == nil {
		return CreationPolicyID{}
	}

	return r.creationPolicy
}

func creationPolicyHint(ctx context.Context, selected document.Element, indirect *IndirectProperties) (CreationPolicyID, error) {
	layout, err := indirect.layout(ctx, selected, BaselineVerifyOptions{})
	if err != nil {
		return CreationPolicyID{}, err
	}

	for _, field := range layout.signature.Children() {
		if field.Name() != name(nameSignaturePolicyIdentifier) {
			continue
		}

		choices := field.Children()
		if len(choices) != 1 {
			return CreationPolicyID{}, ErrProfile
		}

		if choices[0].Name() == name(nameSignaturePolicyImplied) {
			return CreationPolicyID{}, nil
		}

		value, err := childNamed(choices[0], name(nameSigPolicyID))
		if err != nil {
			return CreationPolicyID{}, err
		}

		id, err := parseObjectIdentifier(value)
		if err == nil && id.Identifier == "" {
			return CreationPolicyID{}, ErrProfile
		}

		return CreationPolicyID{Identifier: id.Identifier, Qualifier: id.Qualifier}, err
	}

	return CreationPolicyID{}, nil
}
