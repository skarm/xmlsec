package xades

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/skarm/xmlsec/c14n"
	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/evidence/ers"
	"github.com/skarm/xmlsec/internal/historical"
	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/tree"
)

// SealingEvidenceRecordOptions selects the initial record syntax and digest.
type SealingEvidenceRecordOptions struct {
	// ValidationData places the caller-selected missing material before
	// computing a new serial record. It cannot change a parallel group.
	ValidationData []SealingTimestampData
	// Parallel adds a record to the last existing sealing property, over
	// the same group as its peers. It never rewrites an earlier property.
	Parallel bool
	// Format defaults to DER. Every existing sealing record must use this format.
	Format SealingEvidenceRecordFormat
	// Hash defaults to SHA-256. SHA-384 and SHA-512 are also supported.
	Hash crypto.Hash
}

// AddSealingEvidenceRecord issues a sealing record over the selected signature
// and appends a new property by default. The caller supplies TSA issuance and any
// additional validation material. The published snapshot is independently
// verified with the validator's historical policy.
func (v *HistoricalValidator) AddSealingEvidenceRecord(ctx context.Context, doc *document.Document, selected document.Element, certificateDER []byte, at time.Time, input ValidationEvidence, issuer ers.TokenIssuer, options SealingEvidenceRecordOptions) (*document.Document, *HistoricalResult, error) {
	if v == nil || v.evidenceRecords == nil {
		return nil, nil, errors.Join(ErrEvidenceRecord, ers.ErrPolicy)
	}

	if options.Format == "" {
		options.Format = SealingEvidenceDER
	}

	if options.Format != SealingEvidenceDER && options.Format != SealingEvidenceXML {
		return nil, nil, errors.Join(ErrEvidenceRecord, ers.ErrPolicy)
	}

	if len(options.ValidationData) > 0 {
		return v.sealWithData(ctx, doc, selected, certificateDER, at, input, issuer, options)
	}

	preflight := *v
	preflight.sealingIssuance = true
	policy := *v.evidenceRecords
	policy.Require = false
	preflight.evidenceRecords = &policy

	before, _, err := preflight.Validate(ctx, doc, selected, certificateDER, at, input)
	if err != nil {
		return nil, nil, err
	}

	baseline := before.Baseline()

	var beforeProperty document.Element

	for _, property := range baseline.UnsignedSignatureProperties() {
		if property.Name() != sealingName(sealingProperty) {
			continue
		}

		if options.Parallel {
			beforeProperty = property
		}

		if sealingFormat(property.Children()[0]) != options.Format {
			return nil, nil, fmt.Errorf("%w: inconsistent evidence record encoding", ErrEvidenceRecord)
		}
	}

	if options.Parallel && !beforeProperty.Valid() {
		return nil, nil, fmt.Errorf("%w: parallel issuance requires an existing sealing property", ErrEvidenceRecord)
	}

	prepared, err := v.prepareSealingIssuance(ctx, baseline, input)
	if err != nil {
		return nil, nil, errors.Join(ErrEvidenceRecord, err)
	}

	remaining := v.workflow.MaxTimestamps - len(prepared.result.Timestamps)
	for _, record := range before.EvidenceRecords() {
		remaining -= len(record.TokensSHA256())
	}

	if remaining <= 0 {
		return nil, nil, errors.Join(ErrEvidenceRecord, historical.ErrLimit)
	}

	group, _, err := sealingGroup(ctx, baseline, prepared.objects, prepared.unsigned, beforeProperty)
	if err != nil {
		return nil, nil, errors.Join(ErrEvidenceRecord, err)
	}

	verification := sealingOptions(v.workflow, *v.evidenceRecords, at, prepared.evidence.TSA, remaining)

	raw, err := issueSealingRecord(ctx, options, verification, group, issuer)
	if err != nil {
		return nil, nil, errors.Join(ErrEvidenceRecord, err)
	}

	return v.attachSealingEvidenceRecord(ctx, doc, selected, certificateDER, at, input, options.Format, raw, options.Parallel)
}

func (v *HistoricalValidator) prepareSealingIssuance(ctx context.Context, baseline *BaselineResult, input ValidationEvidence) (*historicalInputBuilder, error) {
	input.Signer = historicalEvidenceSlices(input.Signer)
	input.TSA = historicalEvidenceSlices(input.TSA)

	builder := &historicalInputBuilder{
		ctx: ctx, baseline: baseline, config: v.workflow, evidence: input,
		objects: &historicalObjects{ctx: ctx, maximum: v.workflow.MaxObjects, remaining: v.workflow.MaxBytes, index: make(map[[sha256.Size]byte]int)},
		sig:     baseline.Basic().Signature().Signature(), allowCounterSignatures: v.counterSignatures != nil,
		sealing: &historicalSealingRun{policy: *v.evidenceRecords},
	}
	if err := builder.prepareUnsigned(); err != nil {
		return nil, err
	}

	if err := builder.recordUnsignedMaterial(); err != nil {
		return nil, err
	}

	if err := builder.recordReferences(baseline.Basic()); err != nil {
		return nil, err
	}

	builder.value, _ = childNamed(builder.sig, ds(historicalSignatureValueElement))
	if err := appendHistoricalDataTimestamps(ctx, baseline, builder.objects, &builder.result); err != nil {
		return nil, err
	}

	if err := builder.recordUnsignedTimestamps(); err != nil {
		return nil, err
	}

	return builder, nil
}

func issueSealingRecord(ctx context.Context, options SealingEvidenceRecordOptions, verification ers.VerifyOptions, group [][]byte, issuer ers.TokenIssuer) ([]byte, error) {
	if options.Format == SealingEvidenceDER {
		return ers.IssueDER(ctx, group, options.Hash, issuer, verification)
	}

	return ers.IssueXML(ctx, sealingXMLObjects(group), ers.XMLIssueOptions{
		Hash: options.Hash, Canonicalization: c14n.Exclusive, Issuer: issuer, Verification: verification,
	})
}

// AttachSealingEvidenceRecord appends an externally prepared RFC 4998 DER or
// RFC 6283 XML sealing record as a new property. The input snapshot is unchanged.
// The complete edited signature must pass historical validation before return.
func (v *HistoricalValidator) AttachSealingEvidenceRecord(ctx context.Context, doc *document.Document, selected document.Element, certificateDER []byte, at time.Time, input ValidationEvidence, format SealingEvidenceRecordFormat, raw []byte) (*document.Document, *HistoricalResult, error) {
	return v.attachSealingEvidenceRecord(ctx, doc, selected, certificateDER, at, input, format, raw, false)
}

func (v *HistoricalValidator) attachSealingEvidenceRecord(ctx context.Context, doc *document.Document, selected document.Element, certificateDER []byte, at time.Time, input ValidationEvidence, format SealingEvidenceRecordFormat, raw []byte, parallel bool) (*document.Document, *HistoricalResult, error) {
	if v == nil || v.evidenceRecords == nil || ctx == nil || at.IsZero() {
		return nil, nil, errors.Join(ErrEvidenceRecord, ers.ErrPolicy)
	}

	if len(raw) > min(v.workflow.MaxBytes, maximumSealingBytes) {
		return nil, nil, errors.Join(ErrEvidenceRecord, ers.ErrLimit)
	}

	property, err := newSealingProperty(ctx, format, raw)
	if err != nil {
		return nil, nil, errors.Join(ErrEvidenceRecord, err)
	}

	draft, unsigned, err := sealingUnsignedDraft(ctx, doc, selected)
	if err != nil {
		return nil, nil, err
	}

	if parallel {
		entries := tree.Wrap(draft, unsigned).Children()
		if len(entries) == 0 || entries[len(entries)-1].Name() != sealingName(sealingProperty) {
			return nil, nil, ErrEvidenceRecord
		}

		_, last := tree.Unwrap(entries[len(entries)-1])

		child := property.Children[0]
		if format == SealingEvidenceDER {
			child.Prefix = last.Prefix
		}

		// The unsigned draft shares its descendants with the source.
		// Copy the modified container before inserting a peer.
		owned := *last
		owned.Children = slices.Clone(last.Children)
		owned.Parent = unsigned
		unsigned.Children[slices.Index(unsigned.Children, last)] = &owned
		add(&owned, child)
	} else {
		add(unsigned, property)
	}

	next, err := publishDraft(ctx, draft)
	if err != nil {
		return nil, nil, err
	}

	selectedNext, err := remapBaselineElement(doc, next, selected)
	if err != nil {
		return nil, nil, err
	}

	validator, err := v.remapSealingValidator(doc, next)
	if err != nil {
		return nil, nil, err
	}

	input.CounterSignatures = slices.Clone(input.CounterSignatures)
	for i := range input.CounterSignatures {
		entry := &input.CounterSignatures[i]

		entry.Signature, err = remapBaselineElement(doc, next, entry.Signature)
		if err != nil {
			return nil, nil, err
		}
	}

	validator.sealingIssuance = true

	result, _, err := validator.Validate(ctx, next, selectedNext, certificateDER, at, input)
	if err != nil {
		return nil, nil, err
	}

	return next, result, nil
}

func (v *HistoricalValidator) remapSealingValidator(from, to *document.Document) (*HistoricalValidator, error) {
	validator := *v

	options, err := remapBaselineSignatureOptions(from, to, v.baseline.Signature)
	if err != nil {
		return nil, err
	}

	validator.baseline.Signature = options

	if v.counterSignatures != nil {
		policy := *v.counterSignatures
		child := *policy.Validator

		child.baseline.Signature, err = remapBaselineSignatureOptions(from, to, child.baseline.Signature)
		if err != nil {
			return nil, err
		}

		policy.Validator = &child
		validator.counterSignatures = &policy
	}

	return &validator, nil
}

func sealingUnsignedDraft(ctx context.Context, doc *document.Document, selected document.Element) (*document.Document, *tree.Node, error) {
	owner, _ := tree.Unwrap(selected)
	if doc == nil || owner != doc || selected.Name() != ds(lexicon.DSigElementSignature) {
		return nil, nil, ErrProfile
	}

	layout, err := baselineLayoutFor(selected)
	if err != nil {
		return nil, nil, err
	}

	var unsigned document.Element
	if layout.unsigned.Valid() {
		unsigned, err = childNamed(layout.unsigned, name(nameUnsignedSignatureProperties))
		if err != nil {
			return nil, nil, err
		}
	}

	return unsignedDraftAt(ctx, doc, layout.qualifying, unsigned)
}

func newSealingProperty(ctx context.Context, format SealingEvidenceRecordFormat, raw []byte) (*tree.Node, error) {
	const prefix = "xadesen"

	property := &tree.Node{Kind: tree.ElementNode, Name: sealingName(sealingProperty), Prefix: prefix, NS: []tree.Namespace{{Prefix: prefix, URI: SealingEvidenceNamespace}}}

	switch format {
	case SealingEvidenceDER:
		encoded, err := encodeBase64(ctx, len(raw), bytes.NewReader(raw))
		if err != nil {
			return nil, err
		}

		child := &tree.Node{Kind: tree.ElementNode, Name: sealingName(sealingDERElement), Prefix: prefix}
		text(child, encoded)
		add(property, child)
	case SealingEvidenceXML:
		parsed, err := document.Parse(ctx, raw, document.DefaultLimits())
		if err != nil {
			return nil, err
		}

		if sealingFormat(parsed.Root()) != SealingEvidenceXML {
			return nil, ers.ErrFormat
		}

		_, root := tree.Unwrap(parsed.Root())
		add(property, tree.ImportSubtree(root))
	default:
		return nil, ers.ErrPolicy
	}

	return property, nil
}
