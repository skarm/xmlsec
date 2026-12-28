package ers

import (
	"bytes"
	"context"
	"crypto/sha256"
	"slices"

	"github.com/skarm/xmlsec/pki"
)

// CollectDER verifies the pinned token sequence against all objects, adds
// selected TSA path and status objects to the last RFC 3161 token, then
// verifies the complete record again without detached evidence. The caller
// must cover the resulting record with a new seal to protect the additions.
func CollectDER(ctx context.Context, raw []byte, objects [][]byte, expected [][sha256.Size]byte, options VerifyOptions) ([]byte, error) {
	if !options.UseSignedDataRevocation || !options.canCollect() || objects == nil {
		return nil, ErrPolicy
	}

	var selected pki.Evidence

	options.selection = &selected

	result, err := VerifyDER(ctx, raw, objects, options)
	if err != nil {
		return nil, err
	}

	if !slices.Equal(result.tokens, expected) {
		return nil, ErrBinding
	}

	record, err := parseDERRecord(ctx, raw, options)
	if err != nil {
		return nil, err
	}

	update := SignedDataUpdate{TokenSHA256: result.tokens[len(result.tokens)-1], Evidence: selected}

	options.selection, options.Evidence = nil, pki.Evidence{}

	edited, err := update.editDER(ctx, record, options)
	if err != nil {
		return nil, err
	}

	output := encodeDERRecord(edited, edited.chainBytes())
	if _, err := VerifyDER(ctx, output, objects, options); err != nil {
		return nil, err
	}

	return output, nil
}

// CollectXML is the XMLERS counterpart of CollectDER. It preserves the
// existing chains and only replaces the final RFC 3161 payload.
func CollectXML(ctx context.Context, raw []byte, objects []XMLObject, expected [][sha256.Size]byte, options VerifyOptions) ([]byte, error) {
	return collectXML(ctx, raw, objects, expected, options, false)
}

// CollectXMLTimestampEvidence appends the latest authenticated TSA path and
// status to its XMLERS CryptographicInformationList. RFC 3161 token bytes
// and earlier timestamps are preserved. Pin every token in order and cover
// the result by renewal or a serial seal. The edited record must verify
// independently of detached evidence.
func CollectXMLTimestampEvidence(ctx context.Context, raw []byte, objects []XMLObject, expected [][sha256.Size]byte, options VerifyOptions) ([]byte, error) {
	return collectXML(ctx, raw, objects, expected, options, true)
}

func collectXML(ctx context.Context, raw []byte, objects []XMLObject, expected [][sha256.Size]byte, options VerifyOptions, timestampEvidence bool) ([]byte, error) {
	if !options.canCollect() || (!timestampEvidence && !options.UseSignedDataRevocation) || objects == nil {
		return nil, ErrPolicy
	}

	options.selectLastOnly = timestampEvidence

	doc, record, err := parseXMLArchiveBytes(ctx, raw)
	if err != nil {
		return nil, err
	}

	var selected pki.Evidence

	options.selection = &selected

	result, err := verifyXMLArchive(ctx, record, objects, options)
	if err != nil {
		return nil, err
	}

	if !slices.Equal(result.tokens, expected) {
		return nil, ErrBinding
	}

	if timestampEvidence {
		if err := collectXMLInformation(ctx, record, selected, options.UseSignedDataRevocation); err != nil {
			return nil, err
		}
	} else {
		update := SignedDataUpdate{TokenSHA256: result.tokens[len(result.tokens)-1], Evidence: selected}
		if err := update.editXML(ctx, record); err != nil {
			return nil, err
		}
	}

	options.selection, options.Evidence = nil, pki.Evidence{}

	return serializeVerifiedXMLArchive(ctx, doc, objects, options)
}

func (o VerifyOptions) canCollect() bool {
	return o.Alternative == nil && o.protection == nil && o.Encryption == nil && o.CMSFirstSignerID == nil
}

// Only add missing objects. In particular a subsequent serial seal may
// collect again after issuance has already populated the same timestamp.
func collectXMLInformation(ctx context.Context, record *xmlArchiveRecord, selected pki.Evidence, useSignedData bool) error {
	chain := record.chains[len(record.chains)-1]
	last := chain.stamps[len(chain.stamps)-1]

	present := archiveBinding{token: last.token, evidence: last.evidence}
	if useSignedData {
		if err := present.readSignedData(ctx); err != nil {
			return err
		}
	}

	missing := func(values, existing [][]byte) [][]byte {
		return slices.DeleteFunc(values, func(value []byte) bool {
			return slices.ContainsFunc(existing, func(item []byte) bool { return bytes.Equal(item, value) })
		})
	}

	selected.Intermediates = missing(selected.Intermediates, addXMLSupporting(present.evidence.Intermediates, last.token.Certificates()))
	selected.CRLs = missing(selected.CRLs, present.evidence.CRLs)
	selected.OCSPResponses = missing(selected.OCSPResponses, present.evidence.OCSPResponses)

	if err := validateXMLTimestampEvidence(selected); err != nil {
		return err
	}

	return appendPreviousXMLTimestampEvidence(record, selected)
}
