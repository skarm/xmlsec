package xades

import (
	"context"
	"errors"
	"time"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/evidence/ers"
)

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

	validator, next, nextSig, err := v.collectPrevious(ctx, doc, selected, at, &input, before, prepared, group, last.Children(), -1, options.CollectPreviousEvidence)
	if err != nil {
		return nil, nil, err
	}

	// Re-run the entire workflow with the original policy and observations
	// before requesting a timestamp over the changed property.
	options.CollectPreviousSignedData = false
	options.CollectPreviousEvidence = false

	return validator.AddSealingEvidenceRecord(ctx, next, nextSig, certificateDER, at, input, issuer, options)
}

// Edit only the last, as yet uncovered property. Its document may differ
// from both the signature document and the destination of the serial seal.
// A negative record index selects every peer for a serial seal.
func (v *HistoricalValidator) collectPrevious(ctx context.Context, doc *document.Document, selected document.Element, at time.Time, input *ValidationEvidence, before *HistoricalResult, prepared *historicalInputBuilder, group [][]byte, children []document.Element, record int, xmlEvidence bool) (*HistoricalValidator, *document.Document, document.Element, error) {
	index := -1
	if p := v.baseline.Indirect; p != nil {
		index = p.evidenceIndex(true)
	}

	draft, unsigned, err := v.sealingDraftAt(ctx, doc, selected, index)
	if err != nil {
		return nil, nil, document.Element{}, err
	}

	results := before.EvidenceRecords()
	remaining := v.workflow.MaxBytes

	for i, child := range children {
		if record >= 0 && record != i {
			continue
		}

		peer := results[len(results)-len(children)+i]
		verification := sealingOptions(v.workflow, *v.evidenceRecords, at, prepared.evidence.TSA, len(peer.TokensSHA256()))

		raw, err := collectSealingPeer(ctx, child, group, peer, verification, min(remaining, maximumSealingBytes), xmlEvidence)
		if err != nil {
			return nil, nil, document.Element{}, errors.Join(ErrEvidenceRecord, err)
		}

		remaining -= len(raw)

		format := sealingFormat(child)

		property, err := newSealingProperty(ctx, format, raw)
		if err != nil {
			return nil, nil, document.Element{}, errors.Join(ErrEvidenceRecord, err)
		}

		if err := editLastSealingProperty(draft, unsigned, property.Children[0], format, child); err != nil {
			return nil, nil, document.Element{}, err
		}
	}

	edited, err := publishDraft(ctx, draft)
	if err != nil {
		return nil, nil, document.Element{}, err
	}

	return v.bindSealingEdit(doc, selected, edited, input, index)
}

func collectSealingPeer(ctx context.Context, child document.Element, group [][]byte, peer *ers.Result, verification ers.VerifyOptions, maximum int, xmlEvidence bool) ([]byte, error) {
	if maximum <= 0 {
		return nil, ers.ErrLimit
	}

	raw, err := sealingRecordBytes(ctx, child, maximum)
	if err != nil {
		return nil, err
	}

	if sealingFormat(child) == SealingEvidenceXML {
		raw, err = collectXMLPeer(ctx, raw, sealingXMLObjects(group), peer, verification, xmlEvidence)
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

// Pin the authenticated sequence returned by the one issuance attempt.
// Collection verifies the edited record without detached TSA evidence.
// The enclosing workflow then checks the published document and observations.
func collectIssued(ctx context.Context, format SealingEvidenceRecordFormat, raw []byte, group [][]byte, verification ers.VerifyOptions, xmlEvidence bool) ([]byte, error) {
	if format == SealingEvidenceXML {
		objects := sealingXMLObjects(group)

		result, err := ers.VerifyXML(ctx, raw, objects, verification)
		if err != nil {
			return nil, err
		}

		return collectXMLPeer(ctx, raw, objects, result, verification, xmlEvidence)
	}

	result, err := ers.VerifyDER(ctx, raw, group, verification)
	if err != nil {
		return nil, err
	}

	return ers.CollectDER(ctx, raw, group, result.TokensSHA256(), verification)
}

func collectXMLPeer(ctx context.Context, raw []byte, objects []ers.XMLObject, peer *ers.Result, verification ers.VerifyOptions, xmlEvidence bool) ([]byte, error) {
	if xmlEvidence {
		return ers.CollectXMLTimestampEvidence(ctx, raw, objects, peer.TokensSHA256(), verification)
	}

	return ers.CollectXML(ctx, raw, objects, peer.TokensSHA256(), verification)
}

func validSealingCollection(enabled, collectSigned, collectXML bool, signed, xml ValidationMaterial) bool {
	if collectSigned && (!enabled || hasSealingData(signed) || collectXML) {
		return false
	}

	return !collectXML || !hasSealingData(signed) && !hasSealingData(xml)
}
