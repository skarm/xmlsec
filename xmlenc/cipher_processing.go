package xmlenc

import (
	"bytes"
	"context"
	"errors"
	"io"
	"slices"

	"github.com/skarm/xmlsec/c14n"
	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/nilcheck"
	"github.com/skarm/xmlsec/internal/streamio"
	"github.com/skarm/xmlsec/reference"
)

// CipherReferenceProcessing allows selected ciphertext transforms. XPath,
// XPath Filter 2 and XSLT require a trusted Extension that approves the exact
// programs. The ciphertext resolver is separate from resources used by that
// extension. Canonical XML 1.0 must be allowed when a node set is the input
// to XSLT or the final output of the chain.
type CipherReferenceProcessing struct {
	AllowedTransforms []string
	Extension         reference.ExtensionProcessor
	// XMLLimits bounds the reference processor's XML-to-node-set conversions.
	// Zero uses document defaults. The extension sets its own parser and
	// execution limits. Use External.MaxBytes to bound external source octets.
	XMLLimits document.Limits
}

func normalizeCipherProcessing(processing CipherReferenceProcessing) (CipherReferenceProcessing, error) {
	if len(processing.AllowedTransforms) == 0 {
		return CipherReferenceProcessing{}, ErrPolicy
	}

	if processing.XMLLimits == (document.Limits{}) {
		processing.XMLLimits = document.DefaultLimits()
	}

	if err := processing.XMLLimits.Validate(); err != nil {
		return CipherReferenceProcessing{}, errors.Join(ErrPolicy, err)
	}

	processing.AllowedTransforms = slices.Clone(processing.AllowedTransforms)
	for _, algorithm := range processing.AllowedTransforms {
		if !allowCipherTransform(algorithm, processing.Extension) {
			return CipherReferenceProcessing{}, ErrPolicy
		}
	}

	return processing, nil
}

func allowCipherTransform(algorithm string, extension reference.ExtensionProcessor) bool {
	switch algorithm {
	case reference.Base64, c14n.Canonical10, c14n.Canonical10WithComments, c14n.Canonical11, c14n.Canonical11WithComments, c14n.Exclusive, c14n.ExclusiveWithComments:
		return true
	case reference.XPath, reference.XPathFilter2, reference.XSLT:
		return !nilcheck.IsNil(extension)
	default:
		return false
	}
}

func prepareCipherTransforms(ctx context.Context, transforms []reference.Transform, options reference.Options, local bool) error {
	nodes := local

	canCanonicalize := slices.Contains(options.AllowedTransforms, c14n.Canonical10)
	for _, transform := range transforms {
		if transform.Algorithm == reference.XSLT && nodes && !canCanonicalize {
			return ErrPolicy
		}

		nodes = transform.Algorithm == reference.XPath || transform.Algorithm == reference.XPathFilter2
	}

	if nodes && !canCanonicalize {
		return ErrPolicy
	}

	if err := reference.PrepareTransforms(ctx, transforms, options); err != nil {
		return errors.Join(ErrPolicy, err)
	}

	return nil
}

func processReferencedCiphertext(ctx context.Context, maximum int, write func(io.Writer) (*reference.Report, error)) ([]byte, *reference.Report, error) {
	var output bytes.Buffer

	sink := streamio.Writer{Context: ctx, Target: &output, Limit: int64(maximum), LimitError: reference.ErrLimit}

	report, err := write(&sink)
	if err != nil {
		clear(output.Bytes())

		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}

		return nil, nil, errors.Join(ErrFormat, err)
	}

	return output.Bytes(), report, nil
}
