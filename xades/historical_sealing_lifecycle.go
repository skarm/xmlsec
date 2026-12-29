package xades

import (
	"context"
	"crypto"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/evidence/ers"
	"github.com/skarm/xmlsec/internal/historical"
	"github.com/skarm/xmlsec/internal/nilcheck"
)

// SealingRenewalPolicy is an explicit maintenance schedule for the last
// parallel group. It does not relax validation or infer algorithm lifetimes.
type SealingRenewalPolicy struct {
	// Interval is measured from each peer's last authenticated generation time.
	Interval time.Duration
	// MinimumHash is zero (keep each digest), SHA-256, SHA-384 or SHA-512.
	// UpgradeAt delays the minimum until this instant. Zero means immediately.
	// Earlier age deadlines still trigger ordinary timestamp renewal.
	MinimumHash crypto.Hash
	UpgradeAt   time.Time
	// CollectPrevious and CollectTimestamp embed authenticated TSA evidence
	// for the preceding and the new timestamp respectively. DER uses SignedData
	// and requires UseSignedDataRevocation. XMLERS uses its timestamp list.
	CollectPrevious  bool
	CollectTimestamp bool
}

// SealingRenewalStep describes one peer in the last sealing property.
// RecordIndex is zero-based. Hash is zero for a timestamp renewal and
// identifies the stronger hash for a hash-tree renewal.
type SealingRenewalStep struct {
	DueAt       time.Time
	RecordIndex int
	Hash        crypto.Hash
	Due         bool
}

// SealingRenewalPlan returns the next action for each parallel record at the
// result's verification time. An upgrade due by then supersedes an overdue
// timestamp renewal. Earlier serial properties are already covered and frozen.
func (r *HistoricalResult) SealingRenewalPlan(policy SealingRenewalPolicy) ([]SealingRenewalStep, error) {
	if policy.Interval <= 0 || policy.MinimumHash == 0 && !policy.UpgradeAt.IsZero() {
		return nil, errors.Join(ErrEvidenceRecord, ers.ErrPolicy)
	}

	switch policy.MinimumHash {
	case 0, crypto.SHA256, crypto.SHA384, crypto.SHA512:
	default:
		return nil, errors.Join(ErrEvidenceRecord, ers.ErrPolicy)
	}

	props := r.Baseline().UnsignedSignatureProperties()
	if len(props) == 0 || props[len(props)-1].Name() != sealingName(sealingProperty) {
		return nil, ErrEvidenceRecord
	}

	n := len(props[len(props)-1].Children())
	if n == 0 || n > len(r.evidenceRecords) {
		return nil, ErrEvidenceRecord
	}

	at := r.report.VerificationTime()

	steps := make([]SealingRenewalStep, n)
	for i, record := range r.evidenceRecords[len(r.evidenceRecords)-n:] {
		deadline := record.LastTime().Add(policy.Interval)

		var hash crypto.Hash

		if policy.MinimumHash != 0 && policy.MinimumHash.Size() > record.LastHash().Size() {
			upgrade := policy.UpgradeAt
			if upgrade.IsZero() {
				upgrade = at
			}

			if !upgrade.After(at) || !upgrade.After(deadline) {
				deadline, hash = upgrade, policy.MinimumHash
			}
		}

		steps[i] = SealingRenewalStep{RecordIndex: i, DueAt: deadline, Hash: hash, Due: !at.Before(deadline)}
	}

	return steps, nil
}

// RenewDueSealingEvidenceRecords validates the complete snapshot, recalculates
// the plan and renews due peers in child order. Supply one issuer per record
// of the last property. Only due entries need non-nil issuers. If nothing is
// due the original document and verified result are returned without issuance.
// On failure no edited snapshot is returned. External TSA calls cannot be
// rolled back. Serialize writers and persist the returned document and all
// indirect property bindings together before the next maintenance pass.
func (v *HistoricalValidator) RenewDueSealingEvidenceRecords(ctx context.Context, doc *document.Document, selected document.Element, certificateDER []byte, at time.Time, input ValidationEvidence, issuers []ers.TokenIssuer, policy SealingRenewalPolicy) (*document.Document, *HistoricalResult, error) {
	snapshot := SealingSnapshot{
		Validator: v, Document: doc, Signature: selected, CertificateDER: certificateDER,
		Evidence: input, Issuers: issuers, Policy: policy,
	}

	return snapshot.renewDue(ctx, at)
}

func (s SealingSnapshot) renewDue(ctx context.Context, at time.Time) (*document.Document, *HistoricalResult, error) {
	v, doc, selected := s.Validator, s.Document, s.Signature
	certificateDER, input := s.CertificateDER, s.Evidence
	issuers, policy := s.Issuers, s.Policy

	if v == nil || v.evidenceRecords == nil {
		return nil, nil, errors.Join(ErrEvidenceRecord, ers.ErrPolicy)
	}

	local := *v
	local.sealingIssuance = true

	result, _, err := local.Validate(ctx, doc, selected, certificateDER, at, input)
	if err != nil {
		return nil, nil, err
	}

	steps, err := result.SealingRenewalPlan(policy)
	if err != nil {
		return nil, nil, err
	}

	steps = slices.DeleteFunc(steps, func(s SealingRenewalStep) bool { return !s.Due })
	if len(steps) == 0 {
		return doc, result, nil
	}

	opts, err := local.preflightRenewals(ctx, result, input, steps, issuers, policy)
	if err != nil {
		return nil, nil, err
	}

	issuers = slices.Clone(issuers)

	for _, step := range steps {
		opts.RecordIndex, opts.Hash = step.RecordIndex, step.Hash

		next, renewed, err := local.RenewSealingEvidenceRecord(ctx, doc, selected, certificateDER, at, input, issuers[step.RecordIndex], opts)
		if err != nil {
			return nil, nil, fmt.Errorf("renew sealing record %d: %w", step.RecordIndex, err)
		}

		peer := renewed.evidenceRecords[len(renewed.evidenceRecords)-len(issuers)+step.RecordIndex]
		if !at.Before(peer.LastTime().Add(policy.Interval)) {
			return nil, nil, fmt.Errorf("%w: renewal for record %d already due", ErrEvidenceRecord, step.RecordIndex)
		}

		if next == doc {
			local.baseline.Indirect = renewed.Baseline().IndirectProperties()
		} else {
			validator, _, sig, err := local.bindSealingEdit(doc, selected, next, &input, -1)
			if err != nil {
				return nil, nil, err
			}

			local, selected = *validator, sig
		}

		doc, result = next, renewed
	}

	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}

	if s.Commit != nil {
		if err := s.Commit(ctx, doc, result); err != nil {
			return nil, nil, err
		}
	}

	return doc, result, nil
}

func (v *HistoricalValidator) preflightRenewals(ctx context.Context, result *HistoricalResult, input ValidationEvidence, steps []SealingRenewalStep, issuers []ers.TokenIssuer, policy SealingRenewalPolicy) (SealingRenewalOptions, error) {
	var opts SealingRenewalOptions

	props := result.Baseline().UnsignedSignatureProperties()

	children := props[len(props)-1].Children()
	if len(issuers) != len(children) {
		return opts, errors.Join(ErrEvidenceRecord, ers.ErrPolicy)
	}

	for _, step := range steps {
		if nilcheck.IsNil(issuers[step.RecordIndex]) {
			return opts, errors.Join(ErrEvidenceRecord, ers.ErrPolicy)
		}
	}

	if sealingFormat(children[0]) == SealingEvidenceXML {
		opts.CollectPreviousEvidence, opts.CollectTimestampEvidence = policy.CollectPrevious, policy.CollectTimestamp
	} else {
		opts.CollectPreviousSignedData, opts.CollectSignedData = policy.CollectPrevious, policy.CollectTimestamp
	}

	if !opts.validCollection(v.evidenceRecords.UseSignedDataRevocation) {
		return opts, errors.Join(ErrEvidenceRecord, ers.ErrPolicy)
	}

	prepared, err := v.prepareSealingIssuance(ctx, result.Baseline(), input)
	if err != nil {
		return opts, errors.Join(ErrEvidenceRecord, err)
	}

	remaining := v.workflow.MaxTimestamps - len(prepared.result.Timestamps)
	for _, peer := range result.evidenceRecords {
		remaining -= len(peer.TokensSHA256())
	}

	if len(steps) > remaining {
		return opts, errors.Join(ErrEvidenceRecord, historical.ErrLimit)
	}

	return opts, nil
}
