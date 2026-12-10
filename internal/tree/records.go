package tree

import (
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"math"
	"net/url"
	"slices"

	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/nilcheck"
	"github.com/skarm/xmlsec/internal/xmlchar"
)

// RecordOptions selects disjoint XML subtrees and bounds each record
// independently of the total stream length.
type RecordOptions struct {
	// Path is a nonempty, exact expanded-name path beginning at the document root.
	// ReadRecords snapshots it before reading input or delivering records.
	Path []Name
	// Limits bounds each record. MaxBytes counts normalized UTF-8 bytes per record
	// and bounds individual lexical tokens outside records. MaxDepth also bounds
	// enclosing elements. Zero selects DefaultLimits.
	Limits Limits
	// MaxInputBytes bounds the complete stream before and after decoding.
	// Zero permits arbitrary total length.
	MaxInputBytes int64
	// MaxRecords bounds emitted records; zero permits arbitrary record count.
	MaxRecords int
}

// RecordStep matches an expanded child name. A nonzero Position selects one
// matching child of each parent and is only supported on the final step.
type RecordStep struct {
	Name
	AnyLocal     bool
	AnyNamespace bool
	Descendants  bool // The first step may start below the document element when counting.
	Position     int
}

// RootRecordHooks inspect the enclosing root when its immediate children are
// streamed as separate records. The attribute slice is borrowed for Start.
type RootRecordHooks struct {
	Start func(Name, []Attribute) error
	Text  func(whitespaceOnly bool) error
}

// NestedRecordHooks checks the enclosing elements of individually grounded
// records. Returning true from Start selects the whole current subtree; End
// and Text then skip that subtree. The attribute slice is borrowed for Start.
type NestedRecordHooks struct {
	Start func(Name, []Attribute) (ground bool, err error)
	Text  func(whitespaceOnly bool) error
	End   func() error
}

type recordHooks struct {
	root   RootRecordHooks
	nested *NestedRecordHooks
}

// ReadRecords validates an XML stream and emits independent immutable record
// snapshots. Memory is bounded by one record/token plus ancestor metadata;
// retaining snapshots in emit is the caller's choice. Earlier callbacks and
// their output are not rolled back if a later record or the enclosing XML fails.
// src remains caller-owned. Namespaces and inherited xml:* context are preserved.
func ReadRecords(ctx context.Context, src io.Reader, options RecordOptions, emit func(*Document) error) error {
	return (ParseOptions{}).ReadRecords(ctx, src, options, emit)
}

// ReadRecords applies the parser policy; per-record limits come from options.
func (o ParseOptions) ReadRecords(ctx context.Context, src io.Reader, options RecordOptions, emit func(*Document) error) error {
	if emit == nil {
		return ErrMalformed
	}

	steps := make([]RecordStep, len(options.Path))
	for i, name := range options.Path {
		steps[i].Name = name
	}

	_, err := o.readSelectedRecords(ctx, src, options, steps, false, false, emit, nil, recordHooks{})

	return err
}

// ReadSelectedRecords scans an element path without retaining its ancestors.
// A nil emit counts matching start tags without building their subtrees. An
// emitted copy retains in-scope namespaces and the effective parent base URI,
// without synthesizing inherited XML attributes on the selected element.
// With shallow selection the snapshot contains just the element start tag.
func (o ParseOptions) ReadSelectedRecords(ctx context.Context, src io.Reader, options RecordOptions, steps []RecordStep, shallow bool, emit func(*Document) error) (int, error) {
	return o.readSelectedRecords(ctx, src, options, slices.Clone(steps), true, shallow, emit, nil, recordHooks{})
}

// CountSelectedText counts text-node children of matching elements. The filter
// receives the parent name, whether xml:space is preserve, and whether the
// complete text node consists only of XML whitespace.
func (o ParseOptions) CountSelectedText(ctx context.Context, src io.Reader, options RecordOptions, steps []RecordStep, filter func(Name, bool, bool) bool) (int, error) {
	if filter == nil {
		return 0, ErrMalformed
	}

	return o.readSelectedRecords(ctx, src, options, slices.Clone(steps), true, false, nil, filter, recordHooks{})
}

func (o ParseOptions) ReadRootRecords(ctx context.Context, src io.Reader, options RecordOptions, hooks RootRecordHooks, emit func(*Document) error) error {
	if emit == nil {
		return ErrMalformed
	}

	anyElement := RecordStep{AnyLocal: true, AnyNamespace: true}
	_, err := o.readSelectedRecords(ctx, src, options, []RecordStep{anyElement, anyElement}, true, false, emit, nil, recordHooks{root: hooks})

	return err
}

// ReadNestedRecords streams the surrounding XML and grounds one subtree at a
// time as directed by the enclosing model.
func (o ParseOptions) ReadNestedRecords(ctx context.Context, src io.Reader, options RecordOptions, hooks NestedRecordHooks, emit func(*Document) error) error {
	if emit == nil || hooks.Start == nil || hooks.Text == nil || hooks.End == nil {
		return ErrMalformed
	}

	anyElement := RecordStep{AnyLocal: true, AnyNamespace: true}
	_, err := o.readSelectedRecords(ctx, src, options, []RecordStep{anyElement}, true, false, emit, nil, recordHooks{nested: &hooks})

	return err
}

func (o ParseOptions) readSelectedRecords(ctx context.Context, src io.Reader, options RecordOptions, steps []RecordStep, exactAttributes, shallow bool, emit func(*Document) error, textFilter func(Name, bool, bool) bool, hooks recordHooks) (int, error) {
	if ctx == nil || nilcheck.IsNil(src) || len(steps) == 0 {
		return 0, ErrMalformed
	}

	limits := options.Limits
	if limits == (Limits{}) {
		limits = DefaultLimits()
	}

	if err := limits.Validate(); err != nil {
		return 0, err
	}

	if options.MaxInputBytes < 0 || options.MaxRecords < 0 || len(steps) > limits.MaxDepth {
		return 0, ErrLimit
	}

	if !validRecordSteps(steps, emit != nil, textFilter != nil) {
		return 0, ErrMalformed
	}

	maximum := options.MaxInputBytes
	if maximum == 0 {
		maximum = math.MaxInt64
	}

	input, err := newXMLInput(ctx, src, maximum, limits.MaxBytes)
	if err != nil {
		return 0, err
	}

	p := readerParser(input, limits)
	p.relativeNamespaces = o.AllowRelativeNamespaces
	p.singleByteEncodings = o.AllowSingleByteEncodings
	p.allowXML11 = o.AllowXML11
	p.compatibleVersions = exactAttributes && o.AllowDTD
	records := recordState{
		parser: &p, steps: steps, maxRecords: options.MaxRecords, emit: emit,
		exactAttributes: exactAttributes, baseURI: o.BaseURI, textFilter: textFilter, hooks: hooks, shallow: shallow,
	}

	for {
		if err := ctx.Err(); err != nil {
			return 0, err
		}

		offset := p.decoder.InputOffset()

		input.outside = len(p.stack) == 0

		token, err := p.decoder.RawToken()
		if err != nil {
			if err == io.EOF { //nolint:errorlint // A joined source failure must not complete the record stream.
				break
			}

			return 0, fmt.Errorf("%w: %w", ErrMalformed, err)
		}

		if err := records.token(token, offset); err != nil {
			return 0, err
		}
	}

	if p.doc.root == nil || len(p.stack) != 0 {
		return 0, fmt.Errorf("%w: missing or unclosed root", ErrMalformed)
	}

	if p.encoding.name != nameUTF8 && !p.encoding.bom && !p.seenDecl {
		return 0, ErrMalformed
	}

	return records.count, ctx.Err()
}

func validRecordSteps(steps []RecordStep, emits, countsText bool) bool {
	for i, step := range steps {
		if !step.AnyLocal && !NCName(step.Local) || step.Position < 0 {
			return false
		}

		if step.Position > 0 && (i < len(steps)-1 || countsText || steps[0].Descendants) {
			return false
		}

		if step.Descendants && (i != 0 || emits) {
			return false
		}
	}

	return true
}

type recordState struct {
	hooks           recordHooks
	parser          *documentParser
	emit            func(*Document) error
	selected        *Node
	parent          *Node
	textFilter      func(Name, bool, bool) bool
	baseURI         string
	steps           []RecordStep
	maxRecords      int
	start           int64
	count           int
	position        int
	exactAttributes bool
	hasText         bool
	nonWhitespace   bool
	selectedDepth   int
	shallow         bool
}

func (r *recordState) token(token xml.Token, offset int64) error {
	p := r.parser
	if r.textFilter != nil {
		if err := r.observeText(token); err != nil {
			return err
		}
	}

	if _, text := token.(*xml.CharData); !text {
		if err := p.flushText(); err != nil {
			return err
		}
	}

	if err := p.consumeToken(token, offset); err != nil {
		return err
	}

	if err := r.observeRoot(token); err != nil {
		return err
	}

	if r.selected == nil {
		if err := r.openRecord(token, offset); err != nil {
			return err
		}
	}

	if r.selected != nil {
		size := p.decoder.InputOffset() - r.start
		if size > int64(p.doc.limits.MaxBytes) {
			return ErrLimit
		}

		_, end := token.(*xml.EndElement)
		if r.shallow || end && len(p.stack) == r.selectedDepth-1 {
			if err := r.emitRecord(int(size)); err != nil {
				return err
			}

			r.selected = nil
		}
	}

	if r.selected == nil {
		p.pendingText.Reset()
		p.count = 0

		p.doc.children = nil
		for _, frame := range p.stack {
			frame.node.Children = nil
		}
	}

	return nil
}

func (r *recordState) openRecord(token xml.Token, offset int64) error {
	stack := r.parser.stack
	if hooks := r.hooks.nested; hooks != nil {
		switch value := token.(type) {
		case *xml.StartElement:
			node := stack[len(stack)-1].node

			ground, err := hooks.Start(node.Name, node.Attrs)
			if err != nil {
				return err
			}

			if ground {
				r.beginRecord(node, offset, len(stack))
			}
		case *xml.EndElement:
			return hooks.End()
		case *xml.CharData:
			if len(stack) != 0 {
				return hooks.Text(xmlchar.IsAllSpace(string(*value)))
			}
		}

		return nil
	}

	if _, start := token.(*xml.StartElement); !start || r.textFilter != nil || !r.matches() {
		return nil
	}

	if r.emit == nil {
		return r.addRecord()
	}

	r.beginRecord(stack[len(stack)-1].node, offset, len(stack))

	return nil
}

func (r *recordState) beginRecord(node *Node, offset int64, depth int) {
	r.selected = node
	r.selectedDepth = depth
	r.start = offset
	r.parser.count = 1
}

func (r *recordState) observeRoot(token xml.Token) error {
	if len(r.parser.stack) != 1 {
		return nil
	}

	switch value := token.(type) {
	case *xml.StartElement:
		if r.hooks.root.Start != nil {
			root := r.parser.stack[0].node
			return r.hooks.root.Start(root.Name, root.Attrs)
		}
	case *xml.CharData:
		if r.hooks.root.Text != nil {
			return r.hooks.root.Text(xmlchar.IsAllSpace(string(*value)))
		}
	}

	return nil
}

func (r *recordState) observeText(token xml.Token) error {
	if text, ok := token.(*xml.CharData); ok {
		if len(*text) != 0 && len(r.parser.stack) >= len(r.steps) {
			r.hasText = true
			r.nonWhitespace = r.nonWhitespace || !xmlchar.IsAllSpace(string(*text))
		}

		return nil
	}

	if !r.hasText {
		return nil
	}

	r.hasText = false
	spaceOnly := !r.nonWhitespace

	r.nonWhitespace = false
	if r.matches() {
		parent := r.parser.stack[len(r.parser.stack)-1].node
		if r.textFilter(parent.Name, preservedRecordSpace(parent), spaceOnly) {
			return r.addRecord()
		}
	}

	return nil
}

func preservedRecordSpace(parent *Node) bool {
	for node := parent; node != nil; node = node.Parent {
		for _, attr := range node.Attrs {
			if attr.Name == (Name{Space: XMLNamespace, Local: xmlSpaceName}) {
				return attr.Value == lexicon.SpacePreserve
			}
		}
	}

	return false
}

func (r *recordState) addRecord() error {
	if r.count == math.MaxInt || r.maxRecords > 0 && r.count >= r.maxRecords {
		return ErrLimit
	}

	r.count++

	return nil
}

func (r *recordState) emitRecord(size int) error {
	if err := r.addRecord(); err != nil {
		return err
	}

	node := r.selected
	if r.shallow {
		// The parser still needs the in-scope bindings and parent of
		// the open element while it validates the remaining input.
		snapshot := *node
		node = &snapshot
	}

	node.NS = inheritedRecordNamespaces(node)
	limits := r.parser.doc.limits

	base := r.baseURI
	if r.exactAttributes {
		var err error

		base, err = selectedRecordParentBase(base, node.Parent)
		if err != nil {
			return err
		}
	} else if err := inheritRecordAttributes(node); err != nil {
		return err
	}

	if len(node.Attrs)+len(node.NS) > limits.MaxAttributesPerElement || len(node.NS)+1 > limits.namespaceLimit() {
		return ErrLimit
	}

	node.Parent = nil

	doc := &Document{root: node, children: []*Node{node}, limits: limits, inputBytes: size, xml11: r.parser.doc.xml11}
	if r.exactAttributes && base != "" {
		SetBaseURI(doc, base)
	}

	return r.emit(doc)
}

func selectedRecordParentBase(retrieval string, parent *Node) (string, error) {
	base, err := recordBaseURI(parent)
	if err != nil || base == "" {
		return retrieval, err
	}

	parentRef, err := parseXMLBase(base)
	if err != nil || parentRef.IsAbs() || retrieval == "" {
		return base, err
	}

	retrievalRef, err := parseXMLBase(retrieval)
	if err != nil {
		return "", err
	}

	return ResolveURIReference(retrievalRef, parentRef).String(), nil
}

func (r *recordState) matches() bool {
	stack := r.parser.stack

	depth := len(stack) - len(r.steps)
	if depth < 0 || depth > 0 && !r.steps[0].Descendants {
		return false
	}

	for i, frame := range stack[depth:] {
		step, name := r.steps[i], frame.node.Name
		if !step.AnyLocal && step.Local != name.Local || !step.AnyNamespace && step.Space != name.Space {
			return false
		}
	}

	if position := r.steps[len(r.steps)-1].Position; position > 0 {
		parent := stack[len(stack)-1].node.Parent
		if parent != r.parent {
			r.parent, r.position = parent, 0
		}

		if r.position == position {
			return false
		}

		r.position++

		return r.position == position
	}

	return true
}

func inheritedRecordNamespaces(node *Node) []Namespace {
	scope := namespaceScope(node)

	prefixes := make([]string, 0, len(scope))
	for prefix := range scope {
		if prefix != lexicon.PrefixXML {
			prefixes = append(prefixes, prefix)
		}
	}

	slices.Sort(prefixes)

	out := make([]Namespace, 0, len(prefixes))
	for _, prefix := range prefixes {
		out = append(out, Namespace{Prefix: prefix, URI: scope[prefix]})
	}

	return out
}

func inheritRecordAttributes(node *Node) error {
	seen := make(map[Name]struct{})
	for _, attr := range node.Attrs {
		seen[attr.Name] = struct{}{}
	}

	for ancestor := node.Parent; ancestor != nil; ancestor = ancestor.Parent {
		for _, attr := range ancestor.Attrs {
			if attr.Name.Space != XMLNamespace || attr.Name.Local != lexicon.AttrLang && attr.Name.Local != xmlSpaceName {
				continue
			}

			if _, exists := seen[attr.Name]; exists {
				continue
			}

			node.Attrs = append(node.Attrs, attr)
			seen[attr.Name] = struct{}{}
		}
	}
	// Resolve the inherited base chain before detaching the record.
	base, err := recordBaseURI(node)
	if err != nil {
		return err
	}

	name := Name{Space: XMLNamespace, Local: lexicon.AttrBase}
	for i := range node.Attrs {
		if node.Attrs[i].Name == name {
			node.Attrs[i].Value = base
			return nil
		}
	}

	if base != "" {
		node.Attrs = append(node.Attrs, Attribute{Name: name, Prefix: lexicon.PrefixXML, Value: base})
	}

	return nil
}

func recordBaseURI(node *Node) (string, error) {
	var ancestors []*Node
	for n := node; n != nil; n = n.Parent {
		ancestors = append(ancestors, n)
	}

	base := ""

	var absolute *url.URL

	for _, n := range slices.Backward(ancestors) {
		for _, attr := range n.Attrs {
			if attr.Name != (Name{Space: XMLNamespace, Local: lexicon.AttrBase}) {
				continue
			}

			part, err := parseXMLBase(attr.Value)
			if err != nil {
				return "", err
			}
			// An absolute hierarchical base follows ordinary RFC 3986 resolution.
			// Canonical XML's slash folding can change the identity of a resource.
			if part.Opaque == "" && (absolute != nil || part.IsAbs()) {
				if absolute == nil {
					absolute = &url.URL{}
				}

				part.Fragment, part.RawFragment = "", ""
				if part.String() == "" {
					continue
				}

				absolute = ResolveURIReference(absolute, part)
				base = absolute.String()

				continue
			}

			// With no absolute hierarchical base, keep the existing relative fixup.
			absolute = nil

			base, err = joinURIReferences(base, attr.Value)
			if err != nil {
				return "", err
			}
		}
	}

	return base, nil
}
