package xslt

import (
	"context"
	"io"
	"iter"

	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/transform/internal/xdm"
	"github.com/skarm/xmlsec/transform/internal/xpath"
)

func (ec *execContext) readStreamGroups(ctx context.Context, plan *documentSelection, options xdm.ParseOptions, input io.Reader, records tree.RecordOptions) (int, error) {
	state, err := ec.newStreamGrouping(ctx, &plan.documentSelectionPlan)
	if err != nil {
		return 0, err
	}

	if plan.groupInput.ancestorPopulation != nil {
		return ec.readGroupsWithAncestors(ctx, plan, options, input, records, state)
	}

	if plan.groupInput.parent {
		return ec.readGroupsWithParent(ctx, plan, options, input, records, state)
	}

	count, err := ec.readDocumentRecords(ctx, plan, options, input, records, func(node xdm.Node) error {
		doc := node.OwnerDocument()
		// Inherited xml:base belongs to this snapshot. Detached copies
		// retain the real source URL, independently of that override.
		xdm.SetNodeBaseURI(doc, tree.BaseURI(doc.Snapshot()))
		doc.SetURL(options.BaseURI)

		return state.add(node)
	})
	if err != nil {
		return count, err
	}

	plan.completed = true

	return count, state.finish()
}

// A boundary closes the active group. The next group can be built without
// retaining any of the previous group's input or document-order index.
type streamGrouping struct {
	ec              *execContext
	ctx             context.Context
	inst            *forEachGroupInst
	collation       func(string) string
	items           xdm.ItemSlice
	key, previous   xdm.Sequence
	inputPosition   int
	groupPosition   int
	input           streamGroupInput
	selected        int
	buffered        bool
	limit           int
	projectionOwner xdm.Node
	scope           streamGroupScope
	nodes           int
	groundedOperand bool
	firstStreamItem int
	endStreamItems  int
}

func (ec *execContext) newStreamGrouping(ctx context.Context, plan *documentSelectionPlan) (*streamGrouping, error) {
	inst := plan.group

	collation, err := ec.resolveGroupingCollation(ctx, inst)
	if err != nil {
		return nil, err
	}

	group := &streamGrouping{
		ec: ec, ctx: ctx, inst: inst, collation: collation,
		input: plan.groupInput, buffered: plan.groupInput.copies || inst.GroupBy != nil || len(inst.Sort) != 0,
		limit: xpath.NodeLimit(ctx, xdm.DefaultMaxNodeSetLength), scope: streamGroupRecords,
	}

	if plan.groupInput.copies {
		group.scope = streamGroupCopies
	}

	return group, group.addPopulationOperand(plan.groupInput.prefix)
}

func (s *streamGrouping) addPopulationOperand(expr *xpath.Expression) error {
	if expr == nil {
		return nil
	}

	value, err := s.ec.evalXPath(s.ctx, expr, s.ec.contextNode)
	if err != nil {
		return err
	}

	s.groundedOperand = true
	defer func() { s.groundedOperand = false }()

	for item := range xdm.SequenceItems(value.Sequence()) {
		if err := s.addItem(item); err != nil {
			return err
		}
	}

	return nil
}

func (s *streamGrouping) add(node xdm.Node) error {
	if s.input.descendants != nil {
		return walkSelectedRecords(s.ctx, node, *s.input.descendants, func(node xdm.Node) error {
			return s.project(xdm.NodeItem{Node: node})
		})
	}

	if s.input.textNodes {
		return s.addTextChildren(node)
	}

	if s.input.attribute == nil {
		return s.project(xdm.NodeItem{Node: node})
	}

	element, ok := node.(*xdm.Element)
	if !ok {
		return nil
	}

	for _, attribute := range element.Attributes() {
		if !streamStepMatches(*s.input.attribute, tree.Name{Local: attribute.LocalName(), Space: attribute.URI()}) {
			continue
		}

		if err := s.project(xdm.NodeItem{Node: attribute}); err != nil {
			return err
		}
	}

	return nil
}

func (s *streamGrouping) addTextChildren(parent xdm.Node) error {
	if selection := s.input.textProjection; selection != nil {
		result, err := s.ec.evalXPath(s.ctx, selection, parent)
		if err != nil {
			return err
		}

		for item := range xdm.SequenceItems(result.Sequence()) {
			if err := s.project(item); err != nil {
				return err
			}
		}

		return nil
	}

	for child := parent.FirstChild(); child != nil; child = child.NextSibling() {
		if child.Type() == xdm.TextNode || child.Type() == xdm.CDATASectionNode {
			if err := s.project(xdm.NodeItem{Node: child}); err != nil {
				return err
			}
		}
	}

	return nil
}

func (s *streamGrouping) project(item xdm.Item) error {
	if !s.input.atomize {
		return s.addItem(item)
	}

	atoms, err := xpath.FnAtomize(s.ctx, xdm.ItemSlice{item})
	if err != nil {
		return err
	}

	for _, atom := range atoms {
		if err := s.addItem(atom); err != nil {
			return err
		}
	}

	return nil
}

func (s *streamGrouping) addItem(item xdm.Item) error {
	if err := xpath.Charge(s.ctx, 1); err != nil {
		return err
	}

	s.selected++
	if s.selected < s.input.first || s.input.last > 0 && s.selected > s.input.last {
		return nil
	}

	if s.buffered {
		return s.retain(item)
	}

	s.inputPosition++

	start, end, key, err := s.boundary(item)
	if err != nil {
		return err
	}

	if start {
		if err := s.flush(); err != nil {
			return err
		}

		s.key = key
	}

	if err := s.retain(item); err != nil {
		return err
	}

	if end {
		return s.flush()
	}

	return nil
}

func (s *streamGrouping) retain(item xdm.Item) error {
	nodes := 1
	if member, ok := item.(xdm.NodeItem); ok {
		nodes = s.memberNodes(member.Node)
	}

	if nodes > s.limit-s.nodes || len(s.items) >= s.limit {
		return xpath.ErrBudget
	}

	if s.input.copies {
		member, ok := item.(xdm.NodeItem)
		if !ok {
			return ErrSourceStreamingUnavailable
		}

		copied, err := s.ec.copyFunctionNode(s.ctx, member.Node)
		if err != nil {
			return err
		}

		item = xdm.NodeItem{Node: copied}
	}

	s.nodes += nodes

	if !s.groundedOperand {
		if s.endStreamItems == 0 {
			s.firstStreamItem = len(s.items)
		}

		s.endStreamItems = len(s.items) + 1
	}

	s.items = append(s.items, item)

	return nil
}

func (s *streamGrouping) memberNodes(member xdm.Node) int {
	switch {
	case s.input.ancestorPopulation != nil:
		member = member.OwnerDocument().DocumentElement()
	case (s.input.attribute != nil || s.input.textNodes) && member.Parent() != nil:
		member = member.Parent()
	default:
		return streamGroupNodeCount(member)
	}

	if member == s.projectionOwner {
		return 0
	}

	s.projectionOwner = member

	return streamGroupNodeCount(member)
}

func streamGroupNodeCount(node xdm.Node) int {
	count := 1
	for child := node.FirstChild(); child != nil; child = child.NextSibling() {
		count += streamGroupNodeCount(child)
	}

	return count
}

func (s *streamGrouping) boundary(item xdm.Item) (start, end bool, key xdm.Sequence, err error) {
	if expr := s.inst.GroupAdjacent; expr != nil {
		defer s.ec.restoreExecutionFocus(s.ec.captureExecutionFocus())

		s.ec.setIterateContext(item, s.inputPosition)
		s.ec.size = 1

		key, err = s.ec.evalAdjacentGroupingKey(s.ctx, expr, s.inst.Composite)
		if err != nil {
			return false, false, nil, err
		}

		equal, err := s.ec.groupingKeysEqual(s.ctx, key, s.previous, s.collation)
		s.previous = key

		return len(s.items) == 0 || !equal, false, key, err
	}

	pat := s.inst.GroupStartingWith
	if pat == nil {
		pat = s.inst.GroupEndingWith
	}

	defer s.ec.useSingletonPatternFocus()()

	matched := pat.matchPatternItem(s.ctx, s.ec, item)
	err = s.ec.takePatternError()

	return s.inst.GroupStartingWith != nil && matched, s.inst.GroupEndingWith != nil && matched, nil, err
}

func (s *streamGrouping) finish() error {
	if err := s.addPopulationOperand(s.input.suffix); err != nil {
		return err
	}

	if !s.buffered {
		return s.flush()
	}

	defer s.withPopulationOrder(s.items)()
	defer s.ec.withStreamingGroup(s.scope)()

	return s.ec.executeGroupPopulation(s.ctx, s.inst, s.items, s.collation)
}

func (s *streamGrouping) withPopulationOrder(items xdm.ItemSlice) func() {
	order := s.ec.docOrderCache
	s.ec.docOrderCache = xpath.NewDocOrderCache()

	// All streamed records are from one source document. Register them
	// together, in input order, before unrelated trees from other operands.
	if s.endStreamItems > 0 {
		s.reservePopulationDocuments(items[s.firstStreamItem:s.endStreamItems])
	}

	s.reservePopulationDocuments(items[:s.firstStreamItem])
	s.reservePopulationDocuments(items[s.endStreamItems:])

	return func() { s.ec.docOrderCache = order }
}

func (s *streamGrouping) reservePopulationDocuments(items xdm.ItemSlice) {
	for _, item := range items {
		if node, ok := item.(xdm.NodeItem); ok {
			s.ec.docOrderCache.ReserveDocument(node.Node)
		}
	}
}

func (s *streamGrouping) flush() error {
	if len(s.items) == 0 {
		return nil
	}

	group := fegGroup{items: s.items, key: s.key}

	defer s.withPopulationOrder(group.items)()

	s.items, s.key = nil, nil
	s.nodes = 0
	s.projectionOwner = nil
	s.groupPosition++
	s.firstStreamItem, s.endStreamItems = 0, 0

	defer s.ec.withStreamingGroup(s.scope)()

	defer s.ec.withoutTemplateRule()()

	return s.ec.executeGroupBody(s.ctx, s.inst.Body, group, s.groupPosition, 1, s.inst.GroupAdjacent != nil)
}

func (s *documentStreamDispatch) group(ctx context.Context, inst *forEachGroupInst) error {
	plan := planEnvelopeGroup(inst, s.forkGroup == inst)
	if s.ec.contextNode != s.envelope || plan == nil {
		return ErrSourceStreamingUnavailable
	}

	return s.consumeGroup(ctx, plan)
}

func (s *documentStreamDispatch) consumeGroup(ctx context.Context, plan *documentSelectionPlan) error {
	if s.accum != nil && !plan.groupInput.copies {
		return ErrSourceStreamingUnavailable
	}

	if err := consumeDocumentEvents(&s.envelopeConsumed); err != nil {
		return err
	}

	group, err := s.ec.newStreamGrouping(ctx, plan)
	if err != nil {
		return err
	}

	if group.scope == streamGroupRecords {
		group.scope = streamGroupEnclosed
	}

	position := 0

	for {
		event, ok, err := s.nextEvent()
		if err != nil {
			return err
		}

		if !ok || event.closed {
			return group.finish()
		}

		if !streamGroupSelectsEvent(plan.path, event, &position) {
			if err := s.skipRecord(event, true); err != nil {
				return err
			}

			continue
		}

		if err := s.addGroupEvent(ctx, group, event, plan.filter); err != nil {
			return err
		}
	}
}

func streamGroupSelectsEvent(path []tree.RecordStep, event documentStreamEvent, position *int) bool {
	if len(path) == 0 {
		return event.record != nil || event.leaf != nil
	}

	selected := path[0]
	if event.record == nil || !streamStepMatches(selected, event.record.Root().Name()) {
		return false
	}

	(*position)++

	return selected.Position == 0 || *position == selected.Position
}

func (s *documentStreamDispatch) addGroupEvent(ctx context.Context, group *streamGrouping, event documentStreamEvent, filter *xpath.Expression) error {
	item, err := s.wrapEvent(event, true)
	if err != nil || item == nil {
		return err
	}

	order := s.ec.docOrderCache

	s.ec.docOrderCache = xpath.NewDocOrderCache()
	defer func() { s.ec.docOrderCache = order }()

	return s.visitRecord(item, func() error { return addSelectedGroupItem(ctx, group, item, filter) })
}

func addSelectedGroupItem(ctx context.Context, group *streamGrouping, item xdm.Node, filter *xpath.Expression) error {
	if filter != nil {
		keep, err := group.ec.evalXPathEBV(ctx, filter, item)
		if err != nil || !keep {
			return err
		}
	}

	return group.add(item)
}

func (ec *execContext) readGroupsWithParent(ctx context.Context, plan *documentSelection, options xdm.ParseOptions, input io.Reader, records tree.RecordOptions, group *streamGrouping) (int, error) {
	next, stop := iter.Pull2(streamDocumentEvents(ctx, input, options, records, nil))
	defer stop()

	stream := documentStreamDispatch{ec: ec, ctx: ctx, next: next, document: ec.sourceDoc, options: options, original: plan.label}
	selected, count := 0, 0

	for {
		event, ok, err := stream.nextEvent()
		if err != nil {
			return count, err
		}

		if !ok {
			plan.completed = true

			return count, group.finish()
		}

		if event.envelope != nil && streamStepMatches(plan.path[0], event.envelope.Root().Name()) {
			_, stream.envelopeNode = tree.Unwrap(event.envelope.Root())
		}

		if stream.envelopeNode == nil || !streamGroupSelectsEvent(plan.path[1:], event, &selected) {
			continue
		}

		count++
		if err := stream.addGroupEvent(ctx, group, event, plan.filter); err != nil {
			return count, err
		}
	}
}

func (ec *execContext) readGroupsWithAncestors(ctx context.Context, plan *documentSelection, options xdm.ParseOptions, input io.Reader, records tree.RecordOptions, group *streamGrouping) (int, error) {
	step := *plan.groupInput.ancestorPopulation
	count := 0
	state := streamedRootMode{ec: ec, ctx: ctx, doc: ec.sourceDoc, options: options}
	rootMatches := false

	var processingErr error

	hooks := tree.RootRecordHooks{OpenEnvelope: func(snapshot *tree.Document) error {
		_, state.envelopeNode = tree.Unwrap(snapshot.Root())
		rootMatches = streamStepMatches(step, snapshot.Root().Name())

		if !rootMatches {
			return nil
		}

		doc, err := state.wrap(snapshot)
		if err != nil {
			processingErr = err

			return err
		}

		count++
		processingErr = group.add(doc.DocumentElement())

		return processingErr
	}}

	err := options.ReadRootRecords(ctx, input, records, hooks, func(record *tree.Document) error {
		if rootMatches {
			return nil
		}

		_, raw := tree.Unwrap(record.Root())
		snapshot := state.recordSnapshot(raw, true, record.Version())

		doc, err := state.wrap(snapshot)
		if err != nil {
			processingErr = err

			return err
		}

		ec.stripWhitespaceFromDoc(doc)

		processingErr = group.addOutermost(doc.DocumentElement().FirstChild(), step, &count)

		return processingErr
	})
	if err != nil {
		if processingErr != nil {
			return count, processingErr
		}

		if failure := preserveControlFailure(ctx, err); failure != nil {
			return count, failure
		}

		return count, documentParsingError(plan.label, err)
	}

	plan.completed = true

	return count, group.finish()
}

func (s *streamGrouping) addOutermost(node xdm.Node, step tree.RecordStep, count *int) error {
	element, ok := node.(*xdm.Element)
	if !ok {
		return nil
	}

	if err := xpath.Charge(s.ctx, 1); err != nil {
		return err
	}

	if streamStepMatches(step, tree.Name{Local: element.LocalName(), Space: element.URI()}) {
		(*count)++

		return s.add(element)
	}

	for child := node.FirstChild(); child != nil; child = child.NextSibling() {
		if err := s.addOutermost(child, step, count); err != nil {
			return err
		}
	}

	return nil
}
