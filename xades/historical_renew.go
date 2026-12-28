package xades

import (
	"bytes"
	"context"
	"crypto"
	"encoding/base64"
	"errors"
	"time"

	"github.com/skarm/xmlsec/c14n"
	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/evidence/ers"
	"github.com/skarm/xmlsec/internal/historical"
)

// SealingRenewalOptions targets one record of the final sealing property.
// RecordIndex is zero-based among its parallel records. Zero Hash renews
// the timestamp. A stronger digest starts a new hash chain.
type SealingRenewalOptions struct {
	RecordIndex int
	Hash        crypto.Hash
	// XMLERS can attach missing validation objects to the preceding stamp
	// before renewal, and to the new stamp. DER requires both fields empty.
	PreviousEvidence  ValidationMaterial
	TimestampEvidence ValidationMaterial
	// CollectPreviousEvidence and CollectTimestampEvidence select the
	// authenticated TSA path and status for the previous or new XMLERS
	// TimeStamp. Automatic XML collection excludes other additions to
	// the same timestamp.
	CollectPreviousEvidence  bool
	CollectTimestampEvidence bool
	// CollectPreviousSignedData embeds the verified record's TSA paths and
	// status in its final token before renewal. CollectSignedData collects
	// for the renewed record into the new token. Each requires
	// UseSignedDataRevocation and excludes its matching explicit field.
	CollectPreviousSignedData bool
	CollectSignedData         bool
	// PreviousSignedData adds missing material to the last verified token.
	// SignedData adds material to the newly issued token. Both require
	// UseSignedDataRevocation and support either record format.
	PreviousSignedData ValidationMaterial
	SignedData         ValidationMaterial
}

// RenewSealingEvidenceRecord renews a record without creating a new XAdES
// property. Earlier properties are immutable because their bytes are
// already protected. Persist the returned binding for indirect layouts.
func (v *HistoricalValidator) RenewSealingEvidenceRecord(ctx context.Context, doc *document.Document, selected document.Element, certificateDER []byte, at time.Time, input ValidationEvidence, issuer ers.TokenIssuer, options SealingRenewalOptions) (*document.Document, *HistoricalResult, error) {
	if v == nil || v.evidenceRecords == nil || options.RecordIndex < 0 {
		return nil, nil, errors.Join(ErrEvidenceRecord, ers.ErrPolicy)
	}

	if !options.validCollection(v.evidenceRecords.UseSignedDataRevocation) {
		return nil, nil, errors.Join(ErrEvidenceRecord, ers.ErrPolicy)
	}

	preflight := *v
	preflight.sealingIssuance = true

	before, _, err := preflight.Validate(ctx, doc, selected, certificateDER, at, input)
	if err != nil {
		return nil, nil, err
	}

	baseline := before.Baseline()

	properties := baseline.UnsignedSignatureProperties()
	if len(properties) == 0 || properties[len(properties)-1].Name() != sealingName(sealingProperty) {
		return nil, nil, ErrEvidenceRecord
	}

	last := properties[len(properties)-1]

	children := last.Children()
	if options.RecordIndex >= len(children) {
		return nil, nil, ErrEvidenceRecord
	}

	prepared, err := v.prepareSealingIssuance(ctx, baseline, input)
	if err != nil {
		return nil, nil, errors.Join(ErrEvidenceRecord, err)
	}

	results := before.EvidenceRecords()

	remaining := v.workflow.MaxTimestamps - len(prepared.result.Timestamps)
	for _, record := range results {
		remaining -= len(record.TokensSHA256())
	}

	if remaining <= 0 {
		return nil, nil, errors.Join(ErrEvidenceRecord, historical.ErrLimit)
	}

	group, _, err := sealingGroup(ctx, baseline, prepared.objects, prepared.unsigned, last)
	if err != nil {
		return nil, nil, errors.Join(ErrEvidenceRecord, err)
	}

	if sealingFormat(children[options.RecordIndex]) != SealingEvidenceXML && (options.CollectPreviousEvidence || options.CollectTimestampEvidence) {
		return nil, nil, errors.Join(ErrEvidenceRecord, ers.ErrPolicy)
	}

	if options.CollectPreviousSignedData || options.CollectPreviousEvidence {
		validator, next, nextSig, err := v.collectPrevious(ctx, doc, selected, at, &input, before, prepared, group, children, options.RecordIndex, options.CollectPreviousEvidence)
		if err != nil {
			return nil, nil, err
		}

		// Check the edited document, including all observation bindings,
		// before requesting the successor.
		options.CollectPreviousSignedData = false
		options.CollectPreviousEvidence = false

		return validator.RenewSealingEvidenceRecord(ctx, next, nextSig, certificateDER, at, input, issuer, options)
	}

	target := children[options.RecordIndex]
	current := results[len(results)-len(children)+options.RecordIndex]
	verification := sealingOptions(v.workflow, *v.evidenceRecords, at, prepared.evidence.TSA, remaining+len(current.TokensSHA256()))

	var update *ers.SignedDataUpdate

	if hasSealingData(options.PreviousSignedData) {
		if err := checkSignedData(ctx, verification, options.PreviousSignedData); err != nil {
			return nil, nil, errors.Join(ErrEvidenceRecord, err)
		}

		ids := current.TokensSHA256()
		update = &ers.SignedDataUpdate{TokenSHA256: ids[len(ids)-1], Evidence: sealingMaterial(options.PreviousSignedData)}
	}

	issuer, err = sealingIssuer(ctx, issuer, verification, options.SignedData)
	if err != nil {
		return nil, nil, errors.Join(ErrEvidenceRecord, err)
	}

	raw, err := options.renew(ctx, target, group, issuer, verification, update, min(v.workflow.MaxBytes, maximumSealingBytes))
	if err != nil {
		return nil, nil, errors.Join(ErrEvidenceRecord, err)
	}

	if options.CollectSignedData || options.CollectTimestampEvidence {
		raw, err = collectIssued(ctx, sealingFormat(target), raw, group, verification, options.CollectTimestampEvidence)
		if err != nil {
			return nil, nil, errors.Join(ErrEvidenceRecord, err)
		}
	}

	return v.attachSealingEvidenceRecord(ctx, doc, selected, certificateDER, at, input, sealingFormat(target), raw, true, target)
}

func (o SealingRenewalOptions) renew(ctx context.Context, target document.Element, group [][]byte, issuer ers.TokenIssuer, verification ers.VerifyOptions, update *ers.SignedDataUpdate, maximum int) ([]byte, error) {
	for _, material := range []ValidationMaterial{o.PreviousEvidence, o.TimestampEvidence} {
		if len(material.Certificates)+len(material.CRLs)+len(material.OCSPResponses) == 0 {
			continue
		}

		if sealingFormat(target) != SealingEvidenceXML {
			return nil, ers.ErrPolicy
		}

		if err := checkSealingXMLData(ctx, material); err != nil {
			return nil, err
		}
	}

	raw, err := sealingRecordBytes(ctx, target, maximum)
	if err != nil {
		return nil, err
	}

	if sealingFormat(target) == SealingEvidenceXML {
		return ers.RenewXML(ctx, raw, sealingXMLObjects(group), ers.XMLIssueOptions{
			Hash: o.Hash, Issuer: issuer, Verification: verification, PreviousSignedData: update,
			PreviousEvidence: sealingMaterial(o.PreviousEvidence), TimestampEvidence: sealingMaterial(o.TimestampEvidence),
		})
	}

	if update != nil {
		return update.RenewDER(ctx, raw, group, o.Hash, issuer, verification)
	}

	if o.Hash == 0 {
		return ers.RenewTimestampDERWithObjects(ctx, raw, group, issuer, verification)
	}

	return ers.RenewHashTreeDER(ctx, raw, group, o.Hash, issuer, verification)
}

func sealingRecordBytes(ctx context.Context, target document.Element, maximum int) ([]byte, error) {
	if sealingFormat(target) == SealingEvidenceXML {
		// Retain comments and in-use namespaces when extracting the record.
		// ERS revalidates the old chain over this serialization before issuance.
		var original bytes.Buffer
		if err := c14n.WriteElement(ctx, &original, target, c14n.Options{Algorithm: c14n.ExclusiveWithComments, MaxOutputBytes: maximum}); err != nil {
			return nil, err
		}

		return original.Bytes(), nil
	}

	return decodeElementBase64(ctx, target, base64.StdEncoding.EncodedLen(maximum), maximum)
}

func (o SealingRenewalOptions) validCollection(enabled bool) bool {
	return validSealingCollection(enabled, o.CollectSignedData, o.CollectTimestampEvidence, o.SignedData, o.TimestampEvidence) &&
		validSealingCollection(enabled, o.CollectPreviousSignedData, o.CollectPreviousEvidence, o.PreviousSignedData, o.PreviousEvidence)
}

func checkSealingXMLData(ctx context.Context, material ValidationMaterial) error {
	if !hasSealingData(material) {
		return nil
	}

	if err := checkRawMaterial(ctx, material); err != nil {
		return err
	}

	return checkDeltaBases(ctx, material.CRLs)
}
