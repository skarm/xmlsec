package ers

import (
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
	if !options.canCollect() || objects == nil {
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
	if !options.canCollect() || objects == nil {
		return nil, ErrPolicy
	}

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

	update := SignedDataUpdate{TokenSHA256: result.tokens[len(result.tokens)-1], Evidence: selected}
	if err := update.editXML(ctx, record); err != nil {
		return nil, err
	}

	options.selection, options.Evidence = nil, pki.Evidence{}

	return serializeVerifiedXMLArchive(ctx, doc, objects, options)
}

func (o VerifyOptions) canCollect() bool {
	return o.UseSignedDataRevocation && o.Alternative == nil && o.protection == nil && o.Encryption == nil && o.CMSFirstSignerID == nil
}
