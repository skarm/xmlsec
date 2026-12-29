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
	// OmitAncestorContext is for consumers that only inspect element names,
	// attributes or string values. It skips inherited base and namespaces.
	OmitAncestorContext bool
	// ResolveXMLBase optionally resolves each ancestor's xml:base reference
	// against its inherited base for records with exact attributes.
	ResolveXMLBase func(reference, base string) string
	// StopSelection ends record selection without ending XML parsing. It
	// is checked before the next record so consumers can settle a result
	// early and still validate the remainder of the input.
	StopSelection func() bool
	// AcceptMatch can discard a matching record before its subtree is built.
	// It runs after path matching and per-parent position checks.
	AcceptMatch func() bool
	// TrackPosition stores the matching child position within its parent
	// on each emitted snapshot, before any consumer-side predicate.
	TrackPosition bool
	// KeepAncestorChain wraps each emitted record in shallow copies of its
	// ancestors. Their attributes and namespace declarations are preserved.
	KeepAncestorChain bool
	// TrackElementOrder preserves the selected element's start-tag ordinal,
	// along with the ordinals of any retained ancestors.
	TrackElementOrder bool
}

// RecordStep matches an expanded child name. A nonzero Position selects one
// matching child of each parent. Intermediate positions are supported on
// child paths without attribute callbacks or text counting.
// A descendant start-tag count may filter attributes on its first step.
type RecordStep struct {
	Name
	MatchAttributes func([]Attribute) (bool, error)
	AnyLocal        bool
	AnyNamespace    bool
	Descendants     bool // The first step may start below the document element.
	Position        int
}

// RootRecordHooks inspect the enclosing root when its immediate children are
// streamed as separate records. The attribute slice is borrowed for Start.
type RootRecordHooks struct {
	Start         func(Name, []Attribute) error
	Text          func(whitespaceOnly bool) error
	OpenEnvelope  func(*Document) error
	Leaf          func(*Node) error // The node and its parent are borrowed for this callback.
	CloseEnvelope func() error
	// ChildEnvelope selects an immediate child whose start and end are
	// reported separately, so its children can be read as records.
	ChildEnvelope func(Name) bool
}

// NestedRecordHooks checks the enclosing elements of individually grounded
// records. Returning true from Start selects the whole current subtree; End
// and Text then skip that subtree. The attribute slice is borrowed for Start.
type NestedRecordHooks struct {
	// Shallow emits only the selected start tag and continues delivering
	// nested events, including End for the selected element.
	Shallow bool
	Start   func(Name, []Attribute) (ground bool, err error)
	Text    func(whitespaceOnly bool) error
	End     func() error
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
// A descendant selection emits outermost matching records. Matching descendants
// within each record are available to the caller in document order.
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
	_, err := o.readSelectedRecords(ctx, src, options, []RecordStep{anyElement}, true, hooks.Shallow, emit, nil, recordHooks{nested: &hooks})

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
		omitAncestorContext: options.OmitAncestorContext, resolveXMLBase: options.ResolveXMLBase,
		stopSelection: options.StopSelection, acceptMatch: options.AcceptMatch, trackPosition: options.TrackPosition,
		keepAncestorChain: options.KeepAncestorChain, trackElementOrder: options.TrackElementOrder,
	}
	if slices.ContainsFunc(steps, func(step RecordStep) bool { return step.MatchAttributes != nil }) {
		records.attributeMatches = make([]recordAttributeMatch, len(steps))
	}

	if positionalRecordPrefix(steps) {
		records.prefixPositions = make([]int, len(steps))
		records.prefixMatches = make([]bool, len(steps))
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
	positionedPrefix := positionalRecordPrefix(steps)

	for i, step := range steps {
		if !step.AnyLocal && !NCName(step.Local) || step.Position < 0 {
			return false
		}

		if step.Position > 0 && (countsText || steps[0].Descendants) {
			return false
		}

		if step.MatchAttributes != nil && positionedPrefix {
			return false
		}

		if step.Descendants && (i != 0 || emits && len(steps) != 1) {
			return false
		}

		if steps[0].Descendants && step.MatchAttributes != nil && (i != 0 || emits || countsText) {
			return false
		}
	}

	return true
}

func positionalRecordPrefix(steps []RecordStep) bool {
	return len(steps) > 1 && slices.ContainsFunc(steps[:len(steps)-1], func(step RecordStep) bool {
		return step.Position != 0
	})
}

type recordAttributeMatch uint8

const (
	recordAttributeUnchecked recordAttributeMatch = iota
	recordAttributeRejected
	recordAttributeAccepted
)

type recordState struct {
	hooks               recordHooks
	parser              *documentParser
	emit                func(*Document) error
	selected            *Node
	parent              *Node
	textFilter          func(Name, bool, bool) bool
	resolveXMLBase      func(reference, base string) string
	stopSelection       func() bool
	acceptMatch         func() bool
	baseURI             string
	steps               []RecordStep
	attributeMatches    []recordAttributeMatch
	prefixPositions     []int
	prefixMatches       []bool
	elementOrdinals     []uint64
	maxRecords          int
	start               int64
	elementOrder        uint64
	count               int
	position            int
	selectedDepth       int
	envelopeDepth       int
	trackPosition       bool
	keepAncestorChain   bool
	trackElementOrder   bool
	exactAttributes     bool
	hasText             bool
	nonWhitespace       bool
	shallow             bool
	omitAncestorContext bool
}

func (r *recordState) token(token xml.Token, offset int64) error {
	p := r.parser
	if r.textFilter != nil {
		if err := r.observeText(token); err != nil {
			return err
		}
	}

	if err := r.flushBeforeToken(token); err != nil {
		return err
	}

	if err := p.consumeToken(token, offset); err != nil {
		return err
	}

	if _, start := token.(*xml.StartElement); start {
		if r.trackElementOrder {
			r.elementOrder++
			r.elementOrdinals = append(r.elementOrdinals[:len(p.stack)-1], r.elementOrder)
		}

		r.resetAttributeMatch(len(p.stack))
		r.observePositionedPrefix()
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
		return r.clearOutsideRecord()
	}

	return nil
}

func (r *recordState) observePositionedPrefix() {
	stack := r.parser.stack

	index := len(stack) - 1
	if index >= len(r.prefixMatches)-1 {
		return
	}

	r.prefixPositions[index+1] = 0
	step := r.steps[index]
	name := stack[index].node.Name
	match := (index == 0 || r.prefixMatches[index-1]) && step.matchesName(name)

	if match && step.Position > 0 {
		if r.prefixPositions[index] == step.Position {
			match = false
		} else {
			r.prefixPositions[index]++
			match = r.prefixPositions[index] == step.Position
		}
	}

	r.prefixMatches[index] = match
}

func (r *recordState) resetAttributeMatch(depth int) {
	if len(r.attributeMatches) == 0 {
		return
	}

	if depth <= len(r.attributeMatches) {
		r.attributeMatches[depth-1] = recordAttributeUnchecked
	} else if r.steps[0].Descendants {
		// Adjacent start tags increase the depth one level at a time.
		r.attributeMatches = append(r.attributeMatches, recordAttributeUnchecked)
	}
}

func (r *recordState) flushBeforeToken(token xml.Token) error {
	if _, text := token.(*xml.CharData); text {
		return nil
	}

	p := r.parser

	hasOuterText := r.selected == nil && r.hooks.root.Leaf != nil && p.pendingText.Len() > 0
	if err := p.flushText(); err != nil {
		return err
	}

	if hasOuterText {
		return r.observeOuterLeaf()
	}

	return nil
}

func (r *recordState) clearOutsideRecord() error {
	p := r.parser
	if r.hooks.root.Leaf == nil {
		p.pendingText.Reset()
	} else if p.pendingText.Len() > p.doc.limits.MaxBytes {
		return ErrLimit
	}

	p.count = 0

	p.doc.children = nil
	for _, frame := range p.stack {
		frame.node.Children = nil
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

	if _, start := token.(*xml.StartElement); !start || r.textFilter != nil {
		return nil
	}

	if r.hooks.root.ChildEnvelope != nil {
		if len(stack) > r.envelopeDepth {
			r.beginRecord(stack[len(stack)-1].node, offset, len(stack))
		}

		return nil
	}

	if r.stopSelection != nil && r.stopSelection() {
		return nil
	}

	matches, err := r.matches()
	if err != nil || !matches {
		return err
	}

	if r.acceptMatch != nil && !r.acceptMatch() {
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
	if r.hooks.root.ChildEnvelope != nil {
		return r.observeNestedEnvelope(token)
	}

	p := r.parser

	depth := len(p.stack)
	if r.selected != nil || depth > 1 {
		return nil
	}

	switch value := token.(type) {
	case *xml.StartElement:
		root := p.stack[0].node
		if r.hooks.root.Start != nil {
			if err := r.hooks.root.Start(root.Name, root.Attrs); err != nil {
				return err
			}
		}

		if r.hooks.root.OpenEnvelope != nil {
			copyRoot := *root
			copyRoot.Children = nil
			copyRoot.NS = slices.Clone(root.NS)
			copyRoot.Attrs = slices.Clone(root.Attrs)

			doc := FromNodes([]*Node{&copyRoot}, p.doc.limits)
			doc.baseURI, doc.xml11 = r.baseURI, p.doc.xml11

			return r.hooks.root.OpenEnvelope(doc)
		}
	case *xml.CharData:
		if depth == 1 && r.hooks.root.Text != nil {
			return r.hooks.root.Text(xmlchar.IsAllSpace(string(*value)))
		}
	case *xml.Comment, *xml.ProcInst:
		return r.observeOuterLeaf()
	case *xml.EndElement:
		if depth == 0 && r.hooks.root.CloseEnvelope != nil {
			return r.hooks.root.CloseEnvelope()
		}
	}

	return nil
}

func (r *recordState) observeNestedEnvelope(token xml.Token) error {
	if r.selected != nil {
		return nil
	}

	p := r.parser
	depth := len(p.stack)

	switch token.(type) {
	case *xml.StartElement:
		node := p.stack[depth-1].node
		if depth != 1 && !r.hooks.root.ChildEnvelope(node.Name) {
			return nil
		}

		r.envelopeDepth = depth

		if r.hooks.root.OpenEnvelope == nil {
			return nil
		}

		copyNode := *node
		copyNode.Parent, copyNode.Children = nil, nil
		copyNode.NS, copyNode.Attrs = slices.Clone(node.NS), slices.Clone(node.Attrs)
		doc := FromNodes([]*Node{&copyNode}, p.doc.limits)
		doc.baseURI, doc.xml11 = r.baseURI, p.doc.xml11

		return r.hooks.root.OpenEnvelope(doc)
	case *xml.EndElement:
		r.envelopeDepth = depth

		if r.hooks.root.CloseEnvelope != nil {
			return r.hooks.root.CloseEnvelope()
		}

		return nil
	case *xml.Comment, *xml.ProcInst:
		return r.observeOuterLeaf()
	default:
		return nil
	}
}

func (r *recordState) observeOuterLeaf() error {
	if r.hooks.root.Leaf == nil {
		return nil
	}

	p := r.parser

	children := p.doc.children
	if len(p.stack) > 0 {
		children = p.stack[len(p.stack)-1].node.Children
	}

	if len(children) != 0 {
		return r.hooks.root.Leaf(children[len(children)-1])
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

	matches, err := r.matches()
	if err != nil {
		return err
	}

	if matches {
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
				// Ignore unrecognized values as in the grounded XSLT tree.
				switch attr.Value {
				case lexicon.SpacePreserve:
					return true
				case lexicon.SpaceDefault:
					return false
				}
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

	limits := r.parser.doc.limits

	base := r.baseURI
	if !r.omitAncestorContext && !r.keepAncestorChain {
		var err error

		base, err = r.inheritRecordContext(node)
		if err != nil {
			return err
		}
	}

	if len(node.Attrs)+len(node.NS) > limits.MaxAttributesPerElement || len(node.NS)+1 > limits.namespaceLimit() {
		return ErrLimit
	}

	preserveSpace := preservedRecordSpace(node.Parent)
	if r.keepAncestorChain {
		node = wrapRecordAncestors(node)
	} else {
		node.Parent = nil
	}

	doc := &Document{root: node, children: []*Node{node}, limits: limits, inputBytes: size, xml11: r.parser.doc.xml11}

	doc.recordParentPreservesSpace = preserveSpace
	if r.keepAncestorChain {
		doc.recordDepth = r.selectedDepth
	}

	if r.trackElementOrder {
		doc.recordElementOrders = r.snapshotElementOrders(node)
	}

	if r.trackPosition {
		doc.recordPosition = r.position
	}

	if r.exactAttributes && base != "" {
		SetBaseURI(doc, base)
	}

	return r.emit(doc)
}

func (r *recordState) snapshotElementOrders(node *Node) map[*Node]uint64 {
	orders := r.elementOrdinals[:r.selectedDepth]
	if !r.keepAncestorChain {
		orders = orders[len(orders)-1:]
	}

	positions := make(map[*Node]uint64, len(orders))
	for i, ordinal := range orders {
		positions[node] = ordinal
		if i+1 < len(orders) {
			node = node.Children[0]
		}
	}

	return positions
}

func wrapRecordAncestors(node *Node) *Node {
	parent := node.Parent
	node.Parent = nil

	for parent != nil {
		shell := *parent
		shell.Parent, shell.Children = nil, []*Node{node}
		shell.Attrs, shell.NS = slices.Clone(shell.Attrs), slices.Clone(shell.NS)
		node.Parent = &shell
		node, parent = &shell, parent.Parent
	}

	return node
}

func (r *recordState) inheritRecordContext(node *Node) (string, error) {
	node.NS = inheritedRecordNamespaces(node)

	if r.exactAttributes {
		if r.resolveXMLBase != nil {
			return resolveRecordParentBase(node.Parent, r.baseURI, r.resolveXMLBase), nil
		}

		return selectedRecordParentBase(r.baseURI, node.Parent)
	}

	return r.baseURI, inheritRecordAttributes(node)
}

func resolveRecordParentBase(parent *Node, base string, resolve func(string, string) string) string {
	var ancestors []*Node
	for node := parent; node != nil; node = node.Parent {
		ancestors = append(ancestors, node)
	}

	for _, node := range slices.Backward(ancestors) {
		for _, attr := range node.Attrs {
			if attr.Name == (Name{Space: XMLNamespace, Local: lexicon.AttrBase}) {
				base = resolve(attr.Value, base)
				break
			}
		}
	}

	return base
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

func (r *recordState) matches() (bool, error) {
	stack := r.parser.stack

	depth := len(stack) - len(r.steps)
	if depth < 0 || depth > 0 && !r.steps[0].Descendants {
		return false, nil
	}

	if len(r.prefixMatches) != 0 && !r.prefixMatches[len(r.steps)-2] {
		return false, nil
	}

	for i, frame := range stack[depth:] {
		if !r.steps[i].matchesName(frame.node.Name) {
			return false, nil
		}
	}

	if match, err := r.matchesRecordAttributes(depth); err != nil || !match {
		return false, err
	}

	if position := r.steps[len(r.steps)-1].Position; position > 0 || r.trackPosition {
		parent := stack[len(stack)-1].node.Parent
		if parent != r.parent {
			r.parent, r.position = parent, 0
		}

		if position > 0 && r.position == position {
			return false, nil
		}

		r.position++

		return position == 0 || r.position == position, nil
	}

	return true, nil
}

func (step RecordStep) matchesName(name Name) bool {
	return (step.AnyLocal || step.Local == name.Local) && (step.AnyNamespace || step.Space == name.Space)
}

func (r *recordState) matchesRecordAttributes(depth int) (bool, error) {
	if len(r.attributeMatches) == 0 {
		return true, nil
	}

	for i, step := range r.steps {
		if step.MatchAttributes == nil {
			continue
		}

		index := depth + i
		match, err := r.matchesAttributes(index, step, r.parser.stack[index].node.Attrs)

		if err != nil || !match {
			return false, err
		}
	}

	return true, nil
}

func (r *recordState) matchesAttributes(index int, step RecordStep, attrs []Attribute) (bool, error) {
	if cached := r.attributeMatches[index]; cached != recordAttributeUnchecked {
		return cached == recordAttributeAccepted, nil
	}

	match, err := step.MatchAttributes(attrs)
	if err != nil {
		return false, err
	}

	r.attributeMatches[index] = recordAttributeRejected
	if match {
		r.attributeMatches[index] = recordAttributeAccepted
	}

	return match, nil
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
