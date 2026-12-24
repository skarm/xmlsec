package xades

import (
	"bytes"
	"context"
	"crypto"
	"hash"
	"io"
	"slices"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/timestamp"
)

// TimestampInputs supplies offline sources for checking timestamp imprints.
// Signature and Include processing use Includes.Signature. Limits.MaxInputBytes
// applies to all input modes and replaces Includes.MaxInputBytes when set.
type TimestampInputs struct {
	// Includes supplies the authorized signature, document set and ID rules.
	Includes IncludeOptions
	// Objects supplies external data for OtherTimeStamp.
	Objects []TimestampObject
	// Limits bounds tokens and replayed input.
	Limits DataTimestampLimits
	// XMLImprint decodes one complete XMLTimeStamp according to an explicitly
	// selected application format. Nil rejects XML tokens.
	XMLImprint func(context.Context, document.Element) (timestamp.Imprint, error)
}

// CheckTimestampImprints compares every claimed imprint with a single replay
// of its input. It supports explicit XAdESTimeStamp, OtherTimeStamp,
// SignatureTimeStamp, both content timestamp forms and the v1.4.1 archive
// and validation-reference timestamp forms.
// It does not authenticate the timestamps, container or authority, or grant
// proof of existence. The caller must independently verify each token.
func CheckTimestampImprints(ctx context.Context, container document.Element, inputs TimestampInputs) error {
	if ctx == nil || !container.Valid() || baselineAttrs(container, nil, lexicon.SecurityAttrID) != nil {
		return ErrProfile
	}

	if err := ctx.Err(); err != nil {
		return err
	}

	if inputs.Limits.MaxInputBytes == 0 {
		inputs.Limits.MaxInputBytes = inputs.Includes.MaxInputBytes
	}

	limits, err := normalizeDataTimestampLimits(inputs.Limits)
	if err != nil {
		return err
	}

	inputs.Limits = limits
	inputs.Includes.MaxInputBytes = limits.MaxInputBytes

	values, err := baselineContent(container)
	if err != nil {
		return err
	}

	at := len(values)
	for at > 0 && (values[at-1].Name() == name(nameEncapsulatedTimeStamp) || values[at-1].Name() == name("XMLTimeStamp")) {
		at--
	}

	if at == len(values) || len(values)-at > limits.MaxTimestamps {
		return ErrProfile
	}

	expected := make([]timestamp.Imprint, 0, len(values)-at)
	hashes := make(map[crypto.Hash]hash.Hash)

	var writers []io.Writer

	for _, token := range values[at:] {
		imprint, err := inputs.readImprint(ctx, token)
		if err != nil {
			return err
		}

		switch imprint.Hash {
		case crypto.SHA256, crypto.SHA384, crypto.SHA512:
		default:
			return ErrTimestamp
		}

		if !imprint.Hash.Available() || len(imprint.Digest) != imprint.Hash.Size() {
			return ErrTimestamp
		}

		if hashes[imprint.Hash] == nil {
			digest := imprint.Hash.New()
			hashes[imprint.Hash] = digest
			writers = append(writers, digest)
		}

		imprint.Digest = slices.Clone(imprint.Digest)
		expected = append(expected, imprint)
	}

	if err := inputs.write(ctx, io.MultiWriter(writers...), container); err != nil {
		return err
	}

	for _, claim := range expected {
		if !bytes.Equal(hashes[claim.Hash].Sum(nil), claim.Digest) {
			return ErrTimestamp
		}
	}

	return ctx.Err()
}

func (inputs TimestampInputs) readImprint(ctx context.Context, node document.Element) (timestamp.Imprint, error) {
	if node.Name() == name(nameEncapsulatedTimeStamp) {
		token, err := parseDataTimestampToken(ctx, node, inputs.Limits)
		if err != nil {
			return timestamp.Imprint{}, err
		}

		return token.UnverifiedInfo().Imprint(), nil
	}

	if inputs.XMLImprint == nil {
		return timestamp.Imprint{}, ErrTimestamp
	}

	owner, n := tree.Unwrap(node)

	draft := tree.FromNodes([]*tree.Node{tree.ExtractSubtree(n)}, tree.Policy(owner))
	if _, err := draft.WriteXML(ctx, io.Discard, inputs.Limits.MaxTokenBytes); err != nil {
		return timestamp.Imprint{}, err
	}

	return inputs.XMLImprint(ctx, node)
}

func (inputs TimestampInputs) write(ctx context.Context, dst io.Writer, container document.Element) error {
	var err error

	switch container.Name() {
	case name141(nameArchiveTimeStamp), name141(sigAndRefsTime), name141(refsOnlyTime):
		_, err = WriteValidationTimestampInput(ctx, dst, container, inputs.Includes)
	case name("XAdESTimeStamp"):
		_, err = WriteIncludeInput(ctx, dst, container, inputs.Includes)
	case name("OtherTimeStamp"):
		_, err = WriteOtherTimestampInput(ctx, dst, container, inputs.Objects, inputs.Limits)
	case name(nameSignatureTimeStamp):
		_, err = WriteSignatureTimestampInput(ctx, dst, inputs.Includes.Signature, container, inputs.Limits)
	case name(nameAllDataObjectsTimeStamp), name(nameIndividualDataObjectsTimeStamp):
		if inputs.Includes.Signature == nil {
			return ErrProfile
		}

		claim, _, bindErr := bindContentTimestamp(container, inputs.Includes.Signature, inputs.Limits, BaselineVerifyOptions{})
		if bindErr != nil {
			return bindErr
		}

		_, err = claim.writeInput(ctx, dst)
	default:
		return ErrProfile
	}

	return err
}
