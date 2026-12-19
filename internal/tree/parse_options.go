package tree

import (
	"context"
	"io"
	"strings"
)

// ParseOptions separates XML language input from the default security parser.
// The security parser remains DTD-free. Language callers can explicitly enable
// bounded nonvalidating DTD processing with an optional authorized resolver.
type ParseOptions struct {
	Limits                   Limits
	AllowSingleByteEncodings bool
	AllowDTD                 bool
	// CanonicalOctets normalizes each decoded non-Unicode entity before tokenization.
	CanonicalOctets   bool
	AllowXML11        bool
	BaseURI           string
	DTDResolver       DTDEntityResolver
	DTDReport         func(DTDDiagnostic)
	SkipExternal      bool
	AllowUndeclared   bool
	TransportEncoding string
	// Namespaces 1.0 permits deprecated relative namespace names. Keep their
	// literal values; they are never resolved against an XML base URI.
	AllowRelativeNamespaces bool
	// StripDTDElementWhitespace selects XDM construction from the Infoset.
	// XML document profiles retain element-content whitespace.
	StripDTDElementWhitespace bool
}

func (o ParseOptions) ParseReader(ctx context.Context, src io.Reader) (*Document, error) {
	if o.AllowDTD {
		return o.parseDTDReader(ctx, src)
	}

	return o.parseReader(ctx, src, false)
}

func (o ParseOptions) ParseText(ctx context.Context, text string) (*Document, error) {
	if o.AllowDTD && (o.DTDReport != nil || strings.Contains(text, "<!DOCTYPE")) {
		return o.parseDTDText(ctx, text, len(text))
	}

	if o.AllowDTD {
		parser, err := o.newDocumentReader(ctx, strings.NewReader(text), true)
		if err != nil {
			return nil, err
		}

		parser.compatibleVersions = true

		return finishXMLParse(ctx, &parser)
	}

	return o.parseReader(ctx, strings.NewReader(text), true)
}

func (o ParseOptions) parseReader(ctx context.Context, src io.Reader, characterInput bool) (*Document, error) {
	parser, err := o.newDocumentReader(ctx, src, characterInput)
	if err != nil {
		return nil, err
	}

	return finishXMLParse(ctx, &parser)
}

func (o ParseOptions) newDocumentReader(ctx context.Context, src io.Reader, characterInput bool) (documentParser, error) {
	parser, err := newDocumentReader(ctx, src, o.Limits, characterInput, o.AllowSingleByteEncodings, o.AllowRelativeNamespaces)

	parser.allowXML11 = o.AllowXML11
	if err == nil && !characterInput {
		err = parser.transport(o.TransportEncoding)
	}

	return parser, err
}

func (o ParseOptions) ParseFragment(ctx context.Context, text string) (*Document, error) {
	return parseFragmentText(ctx, text, o.Limits, o.AllowRelativeNamespaces, o.AllowXML11)
}

func (o ParseOptions) CheckXMLProlog(ctx context.Context, src io.Reader) error {
	parser, err := o.newDocumentReader(ctx, src, false)
	if err != nil {
		return err
	}

	parser.stopAtRoot = true
	_, err = parser.parse(ctx)

	return err
}
