package xades

import (
	"context"
	"time"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/evidence/ers"
)

// SealArchivedEnveloped applies the Annex B preservation strategy to a
// directly incorporated, independently verifiable archived signature. The
// configured current-time validator must verify all prior archives and paths
// using only embedded evidence and configured anchors. The historical policy
// checks the new serial seal over the complete group before publication.
// No missing validation data, obsolete property or parallel seal is inserted.
// A sealing evidence record alone does not establish a baseline level.
func (v *Validator) SealArchivedEnveloped(ctx context.Context, doc *document.Document, selected document.Element, certificate []byte, at time.Time, history *HistoricalValidator, issuer ers.TokenIssuer, options SealingEvidenceRecordOptions) (*document.Document, *HistoricalResult, error) {
	if ctx == nil || v == nil || history == nil || history.evidenceRecords == nil || options.Parallel || len(options.ValidationData) > 0 {
		return nil, nil, ErrProfile
	}

	strict := *v
	strict.minimum = LevelLTA

	if _, err := strict.ValidateEnveloped(ctx, doc, selected, certificate, at, ValidationEvidence{}); err != nil {
		return nil, nil, err
	}

	all := *history
	all.workflow.RequireAllTimestamps = true

	return all.AddSealingEvidenceRecord(ctx, doc, selected, certificate, at, ValidationEvidence{}, issuer, options)
}
