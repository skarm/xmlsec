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

	addSigner := hasSealingData(options.SignerValidation)
	if addSigner && len(input.Signer.Intermediates)+len(input.Signer.CRLs)+len(input.Signer.OCSPResponses) != 0 {
		return nil, nil, ErrEvidenceRecord
	}

	groups, err := v.sealingDataGroups(doc, options.ValidationData)
	if err != nil {
		return nil, nil, err
	}

	nextValidator, next, nextSig := v, doc, selected

	for i, group := range groups {
		// Append signer values after the last populated property, preserving
		// earlier archive inputs and leaving reserved documents for seals.
		appendSigner := addSigner && i == len(groups)-1
		if len(group.items) == 0 && !appendSigner {
			continue
		}

		draft, unsigned, err := nextValidator.sealingDraftAt(ctx, next, nextSig, i-1)
		if err != nil {
			return nil, nil, err
		}

		if err := insertSealingData(ctx, group.owner, unsigned, group.items); err != nil {
			return nil, nil, err
		}

		if appendSigner {
			if err := appendRoleValidation(ctx, unsigned, options.SignerValidation, nameCertificateValues, nameRevocationValues); err != nil {
				return nil, nil, err
			}
		}

		edited, err := publishDraft(ctx, draft)
		if err != nil {
			return nil, nil, err
		}

		nextValidator, next, nextSig, err = nextValidator.bindSealingEdit(next, nextSig, edited, &input, i-1)
		if err != nil {
			return nil, nil, err
		}
	}

	if err := nextValidator.checkInsertedMaterial(ctx, nextSig); err != nil {
		return nil, nil, err
	}

	options.ValidationData = nil
	options.SignerValidation = ValidationMaterial{}

	return nextValidator.AddSealingEvidenceRecord(ctx, next, nextSig, certificateDER, at, input, issuer, options)
}

type sealingDataGroup struct {
	owner *document.Document
	items []SealingTimestampData
}

func (v *HistoricalValidator) sealingDataGroups(doc *document.Document, data []SealingTimestampData) ([]sealingDataGroup, error) {
	// Edit each affected snapshot once. Never infer ownership from an Id:
	// two external documents can legally reuse it.
	groups := []sealingDataGroup{{owner: doc}}

	if p := v.baseline.Indirect; p != nil {
		if p.Document != nil {
			groups[0].owner = p.Document
		}

		for _, d := range p.Evidence {
			if d.Reserved {
				break
			}

			groups = append(groups, sealingDataGroup{owner: d.Document})
		}
	}

	for _, item := range data {
		owner, _ := tree.Unwrap(item.Timestamp)

		i := slices.IndexFunc(groups, func(g sealingDataGroup) bool { return g.owner == owner })
		if i < 0 {
			return nil, ErrProfile
		}

		groups[i].items = append(groups[i].items, item)
	}

	return groups, nil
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

func (v *HistoricalValidator) checkInsertedMaterial(ctx context.Context, nextSig document.Element) error {
	layout, err := v.baseline.Indirect.layout(ctx, nextSig, v.baseline)
	if err != nil {
		return err
	}

	for _, entry := range layout.unsignedEntries() {
		if entry.Name() == sealingName(sealingProperty) {
			return ErrEvidenceRecord
		}

		if entry.Name() == name141(nameTimeStampValidationData) {
			if _, err := ReadValidationData(ctx, entry, ValidationDataOptions{Generating: true}); err != nil {
				return err
			}
		}
	}

	return nil
}
