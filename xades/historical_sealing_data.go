package xades

import (
	"context"
	"slices"
	"time"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/evidence/ers"
	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/pki"
)

// SealingTimestampData selects missing validation material for one direct
// timestamp of the input signature. A signed content timestamp must have
// an Id. A container following an unsigned timestamp uses adjacency.
type SealingTimestampData struct {
	Timestamp document.Element
	Material  ValidationMaterial
}

// Prepare an independent snapshot before requesting a token. The recursive
// call has no pending insertions and validates all prior seals and timestamps
// before it invokes the external issuer.
func (v *HistoricalValidator) sealWithData(ctx context.Context, doc *document.Document, selected document.Element, certificateDER []byte, at time.Time, input ValidationEvidence, issuer ers.TokenIssuer, options SealingEvidenceRecordOptions) (*document.Document, *HistoricalResult, error) {
	if options.Parallel || len(options.ValidationData) > v.workflow.MaxTimestamps {
		return nil, nil, ErrEvidenceRecord
	}

	draft, unsigned, err := sealingUnsignedDraft(ctx, doc, selected)
	if err != nil {
		return nil, nil, err
	}

	if err := insertSealingData(ctx, doc, unsigned, options.ValidationData); err != nil {
		return nil, nil, err
	}

	next, err := publishDraft(ctx, draft)
	if err != nil {
		return nil, nil, err
	}

	nextSig, err := remapBaselineElement(doc, next, selected)
	if err != nil {
		return nil, nil, err
	}

	layout, err := baselineLayoutFor(nextSig)
	if err != nil {
		return nil, nil, err
	}

	entries, err := childNamed(layout.unsigned, name(nameUnsignedSignatureProperties))
	if err != nil {
		return nil, nil, err
	}

	for _, entry := range entries.Children() {
		if entry.Name() == name141(nameTimeStampValidationData) {
			if _, err := ReadValidationData(ctx, entry, ValidationDataOptions{Generating: true}); err != nil {
				return nil, nil, err
			}
		}
	}

	nextValidator, err := v.remapSealingValidator(doc, next)
	if err != nil {
		return nil, nil, err
	}

	input.CounterSignatures = slices.Clone(input.CounterSignatures)
	for i := range input.CounterSignatures {
		child := &input.CounterSignatures[i]

		child.Signature, err = remapBaselineElement(doc, next, child.Signature)
		if err != nil {
			return nil, nil, err
		}
	}

	options.ValidationData = nil

	return nextValidator.AddSealingEvidenceRecord(ctx, next, nextSig, certificateDER, at, input, issuer, options)
}

func insertSealingData(ctx context.Context, doc *document.Document, unsigned *tree.Node, items []SealingTimestampData) error {
	seen := make(map[int]bool)
	original := unsigned.Children
	unsigned.Children = slices.Clone(original)

	for _, item := range items {
		owner, target := tree.Unwrap(item.Timestamp)
		if owner != doc || target == nil {
			return ErrProfile
		}

		pos := slices.Index(original, target) + 1
		uri := ""

		if pos == 0 {
			if target.Name != name(nameAllDataObjectsTimeStamp) && target.Name != name(nameIndividualDataObjectsTimeStamp) {
				return ErrProfile
			}

			uri = "#" + localAttribute(item.Timestamp, lexicon.SecurityAttrID)
		} else if !unsignedTimestamp(target.Name) {
			return ErrProfile
		}

		if seen[pos] {
			return ErrProfile
		}

		seen[pos] = true

		property, err := BuildValidationData(ctx, item.Material, true, uri)
		if err != nil {
			return err
		}

		if pos > 0 {
			pos = slices.Index(unsigned.Children, target) + 1
		}

		child := tree.ImportSubtree(tree.Root(property))
		child.Parent = unsigned
		unsigned.Children = slices.Insert(unsigned.Children, pos, child)
	}

	return nil
}

func embeddedTimestampEvidence(ctx context.Context, baseline *BaselineResult, detached pki.Evidence) (pki.Evidence, error) {
	builder := historicalInputBuilder{ctx: ctx, entries: baseline.UnsignedSignatureProperties(), allowCounterSignatures: true, sealing: &historicalSealingRun{}}
	if err := builder.recordUnsignedMaterial(); err != nil {
		return pki.Evidence{}, err
	}

	// Retain the source observations for exact-object provenance checks.
	builder.evidence.TSA.Sources = detached.Sources

	return builder.evidence.TSA, nil
}
