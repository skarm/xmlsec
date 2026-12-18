package xdm

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"strings"

	"github.com/skarm/xmlsec/internal/transform/uripath"
	"github.com/skarm/xmlsec/internal/tree"
)

// ParseOptions configures XML-to-XDM construction through internal/tree.
// DTD resources can only use the explicitly supplied invocation opener.
type ParseOptions struct {
	// Limits bounds the XML tree and parser work. A zero MaxBytes selects the complete
	// default limits.
	Limits tree.Limits
	// BaseURI supplies the retrieval base retained by the resulting document view.
	BaseURI string
	// AllowSingleByteEncodings permits supported ASCII-compatible single-byte XML byte
	// encodings.
	AllowSingleByteEncodings bool
	// AllowRelativeNamespaces permits deprecated relative namespace names and preserves
	// their literal spelling.
	AllowRelativeNamespaces bool
	// AllowXML11 permits version-aware parsing of XML 1.1 input.
	AllowXML11 bool
	// AllowDTD enables bounded nonvalidating DTD processing. False retains the DTD-free
	// security profile.
	AllowDTD bool
	// DTDOpen opens explicitly authorized external DTD or entity URIs. Nil supplies no
	// external entity resolver.
	DTDOpen func(context.Context, string) (io.ReadCloser, error)
	// BeforeWrap optionally admits the parsed snapshot before allocating its XDM view.
	BeforeWrap func(context.Context, *tree.Document) error
}

// WithByteLimit intersects a resource byte cap with the XML input limit.
func (o ParseOptions) WithByteLimit(maxBytes int64) ParseOptions {
	limits := o.limits()
	if maxBytes > 0 && maxBytes < int64(limits.MaxBytes) {
		limits.MaxBytes = int(maxBytes)
	}

	o.Limits = limits

	return o
}

// Parse creates XDM nodes over the project parser's document storage.
func (o ParseOptions) Parse(ctx context.Context, data []byte) (*Document, error) {
	return o.ParseReader(ctx, bytes.NewReader(data))
}

// ParseText parses already decoded XML characters; the declaration's encoding
// does not reinterpret them. The parser still checks the declaration grammar.
func (o ParseOptions) ParseText(ctx context.Context, text string) (*Document, error) {
	d, err := o.parserOptions().ParseText(ctx, text)
	if err != nil {
		return nil, err
	}

	return o.wrapDocument(ctx, d)
}

// ParseReader constructs an XDM view over the parsed snapshot. DTD-free mode
// parses incrementally; AllowDTD can retain decoded and expanded input buffers.
func (o ParseOptions) ParseReader(ctx context.Context, r io.Reader) (*Document, error) {
	d, err := o.parserOptions().ParseReader(ctx, r)
	if err != nil {
		return nil, err
	}

	return o.wrapDocument(ctx, d)
}

// CheckXMLProlog checks bytes through the first complete element start tag.
func (o ParseOptions) CheckXMLProlog(ctx context.Context, r io.Reader) error {
	return o.parserOptions().CheckXMLProlog(ctx, r)
}

// ParseFragment builds a document from a sequence of XML content nodes.
func (o ParseOptions) ParseFragment(ctx context.Context, fragment string) (*Document, error) {
	d, err := o.parserOptions().ParseFragment(ctx, fragment)
	if err != nil {
		return nil, err
	}

	return o.wrapDocument(ctx, d)
}

// ReadRecords uses the same language input policy for independent records.
func (o ParseOptions) ReadRecords(ctx context.Context, r io.Reader, options tree.RecordOptions, emit func(*tree.Document) error) error {
	return o.parserOptions().ReadRecords(ctx, r, options, emit)
}

// ReadSelectedRecords scans expanded child names under the XDM XML input policy.
func (o ParseOptions) ReadSelectedRecords(ctx context.Context, r io.Reader, options tree.RecordOptions, steps []tree.RecordStep, shallow bool, emit func(*tree.Document) error) (int, error) {
	return o.parserOptions().ReadSelectedRecords(ctx, r, options, steps, shallow, emit)
}

func (o ParseOptions) CountSelectedText(ctx context.Context, r io.Reader, options tree.RecordOptions, steps []tree.RecordStep, filter func(tree.Name, bool, bool) bool) (int, error) {
	return o.parserOptions().CountSelectedText(ctx, r, options, steps, filter)
}

func (o ParseOptions) ReadRootRecords(ctx context.Context, r io.Reader, options tree.RecordOptions, hooks tree.RootRecordHooks, emit func(*tree.Document) error) error {
	return o.parserOptions().ReadRootRecords(ctx, r, options, hooks, emit)
}

func (o ParseOptions) ReadNestedRecords(ctx context.Context, r io.Reader, options tree.RecordOptions, hooks tree.NestedRecordHooks, emit func(*tree.Document) error) error {
	return o.parserOptions().ReadNestedRecords(ctx, r, options, hooks, emit)
}

// ProbeDTD identifies a DOCTYPE while retaining the prefetched input for replay.
func (o ParseOptions) ProbeDTD(ctx context.Context, r io.Reader) (io.Reader, bool, error) {
	return o.parserOptions().ProbeDTD(ctx, r)
}

func (o ParseOptions) wrapDocument(ctx context.Context, doc *tree.Document) (*Document, error) {
	if o.BeforeWrap != nil {
		if err := o.BeforeWrap(ctx, doc); err != nil {
			return nil, err
		}
	}

	view, err := WrapDocument(ctx, doc)
	if err != nil {
		return nil, err
	}

	view.url = o.BaseURI

	return view, nil
}

func (o ParseOptions) parserOptions() tree.ParseOptions {
	options := tree.ParseOptions{
		Limits: o.limits(), AllowSingleByteEncodings: o.AllowSingleByteEncodings, AllowRelativeNamespaces: o.AllowRelativeNamespaces,
		AllowXML11: o.AllowXML11, AllowDTD: o.AllowDTD, BaseURI: o.BaseURI, StripDTDElementWhitespace: o.AllowDTD,
	}
	// XSLT's resolver also accepts portable absolute file paths. Entity bases
	// are absolute URIs, independently of that resolver's path spelling.
	if uripath.IsAbsolutePath(options.BaseURI) {
		options.BaseURI = uripath.FileURIFromPath(options.BaseURI)
	}

	if o.DTDOpen != nil {
		options.DTDResolver = func(ctx context.Context, systemID, base string) (io.ReadCloser, string, error) {
			if strings.Contains(systemID, "#") {
				return nil, "", fmt.Errorf("%w: fragment in external entity identifier", tree.ErrMalformed)
			}

			uri, err := uripath.ResolveIRIReference(systemID, base)
			if err != nil {
				return nil, "", err
			}

			if uripath.URIScheme(uri) == "" {
				return nil, "", fmt.Errorf("%w: external entity %q against %q has no absolute URI", tree.ErrMalformed, systemID, base)
			}

			reader, err := o.DTDOpen(ctx, uri)

			return reader, uri, err
		}
	}

	return options
}

func (o ParseOptions) limits() tree.Limits {
	if o.Limits.MaxBytes == 0 {
		return tree.DefaultLimits()
	}

	return o.Limits
}

// ReadEntityProlog configures metadata propagation for a principal stream.
func (o *ParseOptions) ReadEntityProlog(ctx context.Context, r io.Reader, doc *Document) (io.Reader, bool, error) {
	content := make(map[string]bool)

	input, ok, err := o.parserOptions().ReadEntityProlog(ctx, r, doc.native, content)
	if !ok || err != nil {
		return nil, false, err
	}

	before := o.BeforeWrap
	o.BeforeWrap = func(ctx context.Context, d *tree.Document) error {
		if before != nil {
			if err := before(ctx, d); err != nil {
				return err
			}
		}

		tree.ApplyRecordEntities(d, doc.native, content)

		return nil
	}

	return input, true, nil
}
