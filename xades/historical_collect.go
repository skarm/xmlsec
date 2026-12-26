package xades

import (
	"context"
	"errors"
	"time"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/evidence/ers"
)

// Edit only the last, as yet uncovered property. Its document may differ
// from both the signature document and the destination of the serial seal.
func (v *HistoricalValidator) collectAndSeal(ctx context.Context, doc *document.Document, selected document.Element, certificateDER []byte, at time.Time, input ValidationEvidence, issuer ers.TokenIssuer, options SealingEvidenceRecordOptions, before *HistoricalResult, prepared *historicalInputBuilder) (*document.Document, *HistoricalResult, error) {
	properties := before.Baseline().UnsignedSignatureProperties()
	if len(properties) == 0 || properties[len(properties)-1].Name() != sealingName(sealingProperty) {
		return nil, nil, errors.Join(ErrEvidenceRecord, ers.ErrPolicy)
	}

	last := properties[len(properties)-1]

	group, _, err := sealingGroup(ctx, before.Baseline(), prepared.objects, prepared.unsigned, last)
	if err != nil {
		return nil, nil, errors.Join(ErrEvidenceRecord, err)
	}

	index := -1
	if p := v.baseline.Indirect; p != nil {
		index = p.evidenceIndex(true)
	}

	draft, unsigned, err := v.sealingDraftAt(ctx, doc, selected, index)
	if err != nil {
		return nil, nil, err
	}

	children := last.Children()
	results := before.EvidenceRecords()
	remaining := v.workflow.MaxBytes

	for i, child := range children {
		peer := results[len(results)-len(children)+i]
		verification := sealingOptions(v.workflow, *v.evidenceRecords, at, prepared.evidence.TSA, len(peer.TokensSHA256()))

		raw, err := collectSealingPeer(ctx, child, group, peer, verification, min(remaining, maximumSealingBytes))
		if err != nil {
			return nil, nil, errors.Join(ErrEvidenceRecord, err)
		}

		remaining -= len(raw)

		property, err := newSealingProperty(ctx, options.Format, raw)
		if err != nil {
			return nil, nil, errors.Join(ErrEvidenceRecord, err)
		}

		if err := editLastSealingProperty(draft, unsigned, property.Children[0], options.Format, child); err != nil {
			return nil, nil, err
		}
	}

	edited, err := publishDraft(ctx, draft)
	if err != nil {
		return nil, nil, err
	}

	validator, next, nextSig, err := v.bindSealingEdit(doc, selected, edited, &input, index)
	if err != nil {
		return nil, nil, err
	}

	// Re-run the entire workflow with the original policy and observations
	// before requesting a timestamp over the changed property.
	options.CollectPreviousSignedData = false

	return validator.AddSealingEvidenceRecord(ctx, next, nextSig, certificateDER, at, input, issuer, options)
}

func collectSealingPeer(ctx context.Context, child document.Element, group [][]byte, peer *ers.Result, verification ers.VerifyOptions, maximum int) ([]byte, error) {
	if maximum <= 0 {
		return nil, ers.ErrLimit
	}

	raw, err := sealingRecordBytes(ctx, child, maximum)
	if err != nil {
		return nil, err
	}

	if sealingFormat(child) == SealingEvidenceXML {
		raw, err = ers.CollectXML(ctx, raw, sealingXMLObjects(group), peer.TokensSHA256(), verification)
	} else {
		raw, err = ers.CollectDER(ctx, raw, group, peer.TokensSHA256(), verification)
	}

	if err != nil {
		return nil, err
	}

	if len(raw) > maximum {
		return nil, ers.ErrLimit
	}

	return raw, nil
}
