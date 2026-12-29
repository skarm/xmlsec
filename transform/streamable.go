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
	"github.com/skarm/xmlsec/internal/tree"
)

// StreamableStylesheet is a statically admitted XSLT 3.0 stylesheet. Its
// initial mode reads a forward child path once and grounds elements
// with copy-of() before applying the ordinary rendering mode.
type StreamableStylesheet struct {
	style  *Stylesheet
	path   []streamSelectionStep
	render Name
	before string
	after  string
	copies []streamCopyStep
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
// with restricted attribute and position tests, a single consuming
// copy-of operation, a grounded rendering mode and UTF-8 text output.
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
// all result items. A terminal filter on copies may retain up to eight additional
// bounded records while reading the next. A late error can leave written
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

	records := tree.RecordOptions{
		Limits:        s.style.recordLimits(options.RecordLimits),
		MaxInputBytes: options.MaxInputBytes, MaxRecords: options.MaxRecords,
	}
	if len(s.path) > records.Limits.MaxDepth {
		return writer.Written, wrap(opStreamXSLT, ErrLimit)
	}

	err = s.readSelection(ctx, src, records, &writer, options.Dynamic)
	if err != nil {
		return writer.Written, wrap(opStreamXSLT, err)
	}

	_, err = writer.WriteString(s.after)

	return writer.Written, wrap(opStreamXSLT, err)
}

func (s *StreamableStylesheet) readSelection(ctx context.Context, src io.Reader, records tree.RecordOptions, writer io.Writer, dynamic DynamicContext) error {
	focus := streamPathFocus{ctx: ctx, path: s.path, counters: make([][]int, len(s.path)), fresh: make([]bool, len(s.path))}
	for i, step := range s.path {
		if step.positional {
			focus.counters[i] = make([]int, len(step.filters))
		}
	}

	hooks := tree.NestedRecordHooks{Start: focus.start, End: focus.end, Text: func(bool) error { return nil }}

	render := func(record *document.Document) error {
		return s.writeGrounded(ctx, writer, record, dynamic)
	}

	// Wire callbacks backwards, then drain in selection order at EOF.
	stages := make([]streamCopyPipeline, len(s.copies))
	for i := len(stages) - 1; i >= 0; i-- {
		plan := &s.copies[i]
		stages[i] = streamCopyPipeline{plan: plan, render: render, before: make([]int, len(plan.before.filters))}
		render = stages[i].push(ctx)
	}

	err := s.style.engine.inputParseOptions().ReadNestedRecords(ctx, src, records, hooks, func(record *document.Document) error {
		accepted, err := focus.accept(tree.Root(record).Attrs)
		if err != nil || !accepted {
			return err
		}

		return render(record)
	})
	if err != nil {
		return err
	}

	for i := range stages {
		stage := &stages[i]
		for j, record := range stage.pending {
			stage.pending[j] = nil
			if err := stage.emit(record, len(stage.pending)-j-1); err != nil {
				return err
			}
		}
	}

	return nil
}

// Mutable state belongs to this invocation, never to the compiled plan.
type streamCopyPipeline struct {
	plan     *streamCopyStep
	position int
	pending  []*document.Document
	before   []int
	render   func(*document.Document) error
}

func (p *streamCopyPipeline) push(ctx context.Context) func(*document.Document) error {
	return func(record *document.Document) error {
		accepted, err := p.plan.before.accepts(ctx, tree.Root(record).Attrs, p.before)
		if err != nil || !accepted {
			return err
		}

		if p.plan.keep == nil {
			return p.render(record)
		}

		if err = xpath.Charge(ctx, p.plan.work); err != nil {
			return err
		}

		if len(p.pending) == p.plan.window {
			if err = p.emit(p.pending[0], p.plan.window); err != nil {
				return err
			}

			copy(p.pending, p.pending[1:])
			p.pending = p.pending[:len(p.pending)-1]
		}

		p.pending = append(p.pending, record)

		return nil
	}
}

func (p *streamCopyPipeline) emit(record *document.Document, distance int) error {
	// Records leave this window in input order, including at EOF.
	p.position++
	if !p.plan.keep(streamCandidate{attrs: tree.Root(record).Attrs, position: p.position, distance: distance}) {
		return nil
	}

	return p.render(record)
}

// depth counts open, ungrounded elements. matched is the length of the
// accepted path prefix. A rejected subtree must not change sibling focus.
type streamPathFocus struct {
	ctx      context.Context
	path     []streamSelectionStep
	counters [][]int
	fresh    []bool
	depth    int
	matched  int
}

func (f *streamPathFocus) start(name tree.Name, attrs []tree.Attribute) (bool, error) {
	if f.depth == f.matched && f.path[f.depth].name == name {
		if f.depth == len(f.path)-1 {
			// A grounded record has no End callback. Check final predicates
			// only after applying record size and count limits.
			return true, nil
		}

		accepted, err := f.accept(attrs)
		if err != nil {
			return false, err
		}

		if accepted {
			f.matched++
			f.fresh[f.matched] = true
		}
	}

	f.depth++

	return false, nil
}

func (f *streamPathFocus) end() error {
	f.depth--
	f.matched = min(f.depth, f.matched)

	return nil
}

func (f *streamPathFocus) accept(attrs []tree.Attribute) (bool, error) {
	// Reset only when evaluating a candidate. Empty groups cost no work
	// proportional to the number of filters on their children.
	if f.fresh[f.depth] {
		clear(f.counters[f.depth])
		f.fresh[f.depth] = false
	}

	return f.path[f.depth].accepts(f.ctx, attrs, f.counters[f.depth])
}

func (s streamSelectionStep) accepts(ctx context.Context, attrs []document.Attribute, positions []int) (bool, error) {
	// Reserve the full predicate cost even when a branch short-circuits.
	if err := xpath.Charge(ctx, s.work); err != nil {
		return false, err
	}

	candidate := streamCandidate{attrs: attrs}

	for i, filter := range s.filters {
		if positions != nil {
			positions[i]++
			candidate.position = positions[i]
		}

		if !filter(candidate) {
			return false, nil
		}
	}

	return true, nil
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
