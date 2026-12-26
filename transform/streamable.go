package transform

import (
	"context"
	"io"
	"net/url"
	"strings"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/nilcheck"
	"github.com/skarm/xmlsec/internal/streamio"
	"github.com/skarm/xmlsec/internal/transform/xdm"
	"github.com/skarm/xmlsec/internal/transform/xpath"
)

// StreamableStylesheet is a statically admitted XSLT 3.0 stylesheet. Its
// initial mode reads a forward child path once and grounds each selected
// element with copy-of() before applying the ordinary rendering mode.
type StreamableStylesheet struct {
	style      *Stylesheet
	path       []document.Name
	filter     []streamAttributePredicate
	filterWork int
	render     Name
	before     string
	after      string
}

// StreamableOptions bounds one complete streamed invocation. Zero limits use
// the engine limits. RecordLimits separately bounds the current grounded node.
type StreamableOptions struct {
	RecordLimits   document.Limits
	MaxInputBytes  int64
	MaxOutputBytes int64
	MaxRecords     int
	Dynamic        DynamicContext
}

const streamableOperation = "compile streamable XSLT"

func validateStreamSourceURI(sourceURI string) error {
	if sourceURI == "" {
		return nil
	}

	uri, err := url.Parse(sourceURI)
	if err != nil || !uri.IsAbs() || strings.Contains(sourceURI, "#") {
		return ErrInput
	}

	return nil
}

// CompileStreamableXSLT admits the supported guaranteed-streamable stylesheet
// form. It requires a streamable default mode, an absolute child-name path
// with optional attribute predicates on its final step, a single consuming
// copy-of(.) per item, a grounded rendering mode and UTF-8 text output.
// Other stylesheet forms return ErrUnsupported.
func (e *Engine) CompileStreamableXSLT(ctx context.Context, source []byte, options XSLTOptions) (*StreamableStylesheet, error) {
	ctx, cancel, err := e.invocation(ctx)
	if err != nil {
		return nil, wrap(streamableOperation, err)
	}
	defer cancel()

	if len(source) > e.limits.MaxProgramBytes {
		return nil, wrap(streamableOperation, ErrLimit)
	}

	limits := e.limits.xmlLimits()
	limits.MaxBytes = e.limits.MaxProgramBytes

	parse := document.ParseOptions{Limits: limits}
	if e.allowXML11 {
		parse.Profile = document.XML11Profile
	}

	doc, err := parse.Parse(ctx, source)
	if err != nil {
		return nil, wrap(streamableOperation, err)
	}

	plan, err := planStreamableStylesheet(ctx, doc.Root())
	if err != nil {
		return nil, wrap(streamableOperation, err)
	}

	plan.style, err = e.CompileXSLT(ctx, source, options)
	if err != nil {
		return nil, err
	}

	if plan.style.Version() != XSLT30 {
		return nil, wrap(streamableOperation, ErrUnsupported)
	}

	return plan, nil
}

// Write streams from src to dst without materializing the enclosing source or
// all result items. Individual lexical tokens, ancestor context, one grounded
// record and its rendering remain bounded. A late error can leave written
// bytes. The caller owns both streams.
func (s *StreamableStylesheet) Write(ctx context.Context, dst io.Writer, src io.Reader, options StreamableOptions) (int64, error) {
	if s == nil || s.style == nil || nilcheck.IsNil(src) || nilcheck.IsNil(dst) ||
		options.MaxOutputBytes < 0 || options.MaxInputBytes < 0 || options.MaxRecords < 0 {
		return 0, wrap(opStreamXSLT, ErrInput)
	}

	engine := s.style.engine

	ctx, cancel, err := engine.invocation(ctx)
	if err != nil {
		return 0, wrap(opStreamXSLT, err)
	}
	defer cancel()

	if options.MaxInputBytes == 0 {
		options.MaxInputBytes = int64(engine.limits.MaxInputBytes)
	}

	if options.MaxOutputBytes == 0 {
		options.MaxOutputBytes = int64(engine.limits.MaxOutputBytes)
	}

	if options.MaxRecords == 0 {
		options.MaxRecords = engine.limits.MaxOperations
	}

	writer := streamio.Writer{Context: ctx, Target: dst, Limit: options.MaxOutputBytes, LimitError: ErrLimit}
	if _, err := writer.WriteString(s.before); err != nil {
		return writer.Written, wrap(opStreamXSLT, err)
	}

	records := document.RecordOptions{
		Path: s.path, Limits: s.style.recordLimits(options.RecordLimits),
		MaxInputBytes: options.MaxInputBytes, MaxRecords: options.MaxRecords,
	}

	err = engine.inputParseOptions().ReadRecords(ctx, src, records, func(record *document.Document) error {
		// Reserve the full predicate cost even when a branch short-circuits
		// or the candidate produces no rendered output.
		if err := xpath.Charge(ctx, s.filterWork); err != nil {
			return err
		}

		element := record.Root()
		for _, predicate := range s.filter {
			if !predicate(element) {
				return nil
			}
		}

		return s.writeGrounded(ctx, &writer, record, options.Dynamic)
	})
	if err != nil {
		return writer.Written, wrap(opStreamXSLT, err)
	}

	_, err = writer.WriteString(s.after)

	return writer.Written, wrap(opStreamXSLT, err)
}

func (s *StreamableStylesheet) writeGrounded(ctx context.Context, writer io.Writer, record *document.Document, dynamic DynamicContext) error {
	view, err := s.style.engine.Import(ctx, record)
	if err != nil {
		return err
	}

	copied, err := xdm.CopyTree(view.native.DocumentElement())
	if err != nil {
		return err
	}

	selection := Sequence{items: xdm.ItemSlice{xdm.NodeItem{Node: copied}}}

	result, err := s.style.ApplyTemplates(ctx, nil, selection, XSLTContext{Mode: s.render, Context: dynamic})
	if err != nil {
		return err
	}

	_, err = result.WriterTo(ctx).WriteTo(writer)

	return err
}
