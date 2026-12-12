package xslt

import (
	"context"
	"errors"
	"io"
	"iter"
	"slices"

	"github.com/skarm/xmlsec/internal/transform/xdm"
	"github.com/skarm/xmlsec/internal/transform/xpath"
	"github.com/skarm/xmlsec/internal/tree"
)

type documentStreamEvent struct {
	envelope *tree.Document
	record   *tree.Document
	leaf     *tree.Node
	closed   bool
}

var errStopDocumentStream = errors.New("stop streamed document reader")

// streamDocumentEvents preserves the parser's state between dispatch calls.
func streamDocumentEvents(ctx context.Context, input io.Reader, options xdm.ParseOptions, records tree.RecordOptions, childEnvelope func(tree.Name) bool) iter.Seq2[documentStreamEvent, error] {
	return func(yield func(documentStreamEvent, error) bool) {
		emit := func(event documentStreamEvent) error {
			if !yield(event, nil) {
				return errStopDocumentStream
			}

			return nil
		}

		hooks := tree.RootRecordHooks{
			ChildEnvelope: childEnvelope,
			OpenEnvelope:  func(doc *tree.Document) error { return emit(documentStreamEvent{envelope: doc}) },
			Leaf:          func(node *tree.Node) error { return emit(documentStreamEvent{leaf: node}) },
			CloseEnvelope: func() error { return emit(documentStreamEvent{closed: true}) },
		}

		err := options.ReadRootRecords(ctx, input, records, hooks, func(doc *tree.Document) error {
			return emit(documentStreamEvent{record: doc})
		})
		if err != nil && !errors.Is(err, errStopDocumentStream) {
			yield(documentStreamEvent{}, err)
		}
	}
}

// documentStreamDispatch supplies child populations for the document and
// document element. The existing dispatcher runs each admitted rule. Each
// child of the document element is then an ordinary grounded record.
type documentStreamDispatch struct {
	ec                  *execContext
	ctx                 context.Context
	next                func() (documentStreamEvent, error, bool)
	document            *xdm.Document
	envelope            *xdm.Element
	envelopeNode        *tree.Node
	envelopeAncestors   []*tree.Node
	accum               *rootStreamAccumulators
	accumulatorRecord   *xdm.Document
	childEnvelopes      map[tree.Name]bool
	dispatchingChildren bool
	options             xdm.ParseOptions
	original            string
	mode                string
	forkGroup           *forEachGroupInst
	functionGroup       *documentSelectionPlan
	documentConsumed    bool
	documentEnded       bool
	envelopeConsumed    bool
	readDocumentElement bool
}

func (s *documentStreamDispatch) owns(node xdm.Node) bool {
	return s != nil && (node == s.document || s.envelope != nil && node == s.envelope)
}

func (s *documentStreamDispatch) nextEvent() (documentStreamEvent, bool, error) {
	event, err, ok := s.next()
	if err != nil {
		if failure := preserveControlFailure(s.ctx, err); failure != nil {
			return event, false, failure
		}

		return event, false, documentParsingError(s.original, err)
	}

	if event.closed && len(s.envelopeAncestors) == 0 {
		s.readDocumentElement = true
	}

	if s.accum != nil {
		if event.closed && s.envelope != nil {
			err = s.accum.endStreamShell(s.ctx, s.ec, s.envelope)
		} else if !ok && !s.documentEnded {
			s.documentEnded = true
			err = s.accum.endStreamShell(s.ctx, s.ec, s.document)
		}
	}

	return event, ok, err
}

func (s *documentStreamDispatch) children(node xdm.Node, mode string, params map[string]xdm.Sequence) error {
	if s.ec.streamDispatchMode(mode) != s.mode {
		return ErrSourceStreamingUnavailable
	}

	enclosed := node == s.envelope

	consumed := &s.documentConsumed
	if enclosed {
		consumed = &s.envelopeConsumed
	}

	if err := consumeDocumentEvents(consumed); err != nil {
		return err
	}

	defer s.ec.restoreExecutionFocus(s.ec.captureExecutionFocus())

	saved := s.dispatchingChildren

	s.dispatchingChildren = true
	defer func() { s.dispatchingChildren = saved }()

	position := 0

	for {
		event, ok, err := s.nextEvent()
		if err != nil || !ok || event.closed {
			return err
		}

		if err := s.dispatch(event, enclosed, mode, params, &position); err != nil {
			return err
		}
	}
}

func consumeDocumentEvents(consumed *bool) error {
	if *consumed {
		return ErrSourceStreamingUnavailable
	}

	*consumed = true

	return nil
}

func (s *documentStreamDispatch) dispatch(event documentStreamEvent, enclosed bool, mode string, params map[string]xdm.Sequence, position *int) error {
	if event.envelope != nil {
		(*position)++

		return s.dispatchEnvelope(event.envelope, func(envelope *xdm.Element) error {
			return s.apply(envelope, mode, params, *position)
		})
	}

	item, err := s.wrapEvent(event, enclosed)
	if err != nil || item == nil {
		return err
	}

	(*position)++

	return s.visitRecord(item, func() error { return s.apply(item, mode, params, *position) })
}

func (s *documentStreamDispatch) visitRecord(item xdm.Node, deliver func() error) error {
	if s.accum == nil {
		return deliver()
	}

	document := item.OwnerDocument()
	previous := s.accumulatorRecord

	s.accumulatorRecord = document
	defer func() { s.accumulatorRecord = previous }()
	defer s.accum.attachRecord(s.ec, document)()

	if err := s.accum.visitRecord(s.ctx, s.ec, item); err != nil {
		return err
	}

	return deliver()
}

func (s *documentStreamDispatch) wrapEvent(event documentStreamEvent, enclosed bool) (xdm.Node, error) {
	state := streamedRootMode{ec: s.ec, ctx: s.ctx, doc: s.document, options: s.options, envelopeNode: s.envelopeNode}

	var raw *tree.Node

	version := s.document.Version()

	if event.record != nil {
		_, raw = tree.Unwrap(event.record.Root())
		version = event.record.Version()
	} else {
		leaf := *event.leaf
		raw = &leaf
	}

	var snapshot *tree.Document
	if enclosed && len(s.envelopeAncestors) != 0 {
		snapshot = s.nestedSnapshot(raw, s.ancestorChain(), version)
	} else {
		snapshot = state.recordSnapshot(raw, enclosed, version)
	}

	doc, err := state.wrap(snapshot)
	if err != nil {
		return nil, err
	}

	if enclosed {
		s.ec.stripWhitespaceFromDoc(doc)

		return streamedSnapshotItem(doc, 1+len(s.envelopeAncestors)), nil
	}

	return doc.FirstChild(), nil
}

func (s *documentStreamDispatch) dispatchEnvelope(snapshot *tree.Document, deliver func(*xdm.Element) error) error {
	state := streamedRootMode{ec: s.ec, ctx: s.ctx, doc: s.document, options: s.options}

	_, raw := tree.Unwrap(snapshot.Root())
	ancestors := s.ancestorChain()

	if len(ancestors) != 0 {
		snapshot = s.nestedSnapshot(raw, ancestors, snapshot.Version())
	}

	doc, err := state.wrap(snapshot)
	if err != nil {
		return err
	}

	envelope, ok := streamedSnapshotItem(doc, len(ancestors)).(*xdm.Element)
	if !ok {
		return ErrSourceStreamingUnavailable
	}

	previousEnvelope, previousNode, previousAncestors := s.envelope, s.envelopeNode, s.envelopeAncestors
	consumed, dispatching := s.envelopeConsumed, s.dispatchingChildren

	s.envelope, s.envelopeNode, s.envelopeAncestors = envelope, raw, ancestors
	s.envelopeConsumed, s.dispatchingChildren = false, false

	defer func() {
		s.envelope, s.envelopeNode, s.envelopeAncestors = previousEnvelope, previousNode, previousAncestors
		s.envelopeConsumed, s.dispatchingChildren = consumed, dispatching
	}()

	if s.accum != nil {
		if err := s.accum.beginEnvelope(s.ctx, s.ec, envelope); err != nil {
			return err
		}

		defer s.accum.attachRecord(s.ec, doc)()
	}

	if deliver != nil {
		if err := deliver(envelope); err != nil {
			return err
		}
	}

	if !s.envelopeConsumed {
		return s.skipEnvelope()
	}

	return nil
}

func (s *documentStreamDispatch) skipEnvelope() error {
	for {
		event, ok, err := s.nextEvent()
		if err != nil || !ok || event.closed {
			return err
		}

		if err := s.skipRecord(event, true); err != nil {
			return err
		}
	}
}

func (s *documentStreamDispatch) skipRecord(event documentStreamEvent, enclosed bool) error {
	if s.accum == nil {
		return nil
	}

	item, err := s.wrapEvent(event, enclosed)
	if err != nil || item == nil {
		return err
	}

	return s.visitRecord(item, func() error { return nil })
}

func (s *documentStreamDispatch) ancestorChain() []*tree.Node {
	if s.envelopeNode == nil {
		return nil
	}

	chain := append([]*tree.Node(nil), s.envelopeAncestors...)

	return append(chain, s.envelopeNode)
}

func (s *documentStreamDispatch) nestedSnapshot(root *tree.Node, ancestors []*tree.Node, version string) *tree.Document {
	for _, ancestor := range slices.Backward(ancestors) {
		parent := *ancestor
		parent.Parent = nil
		parent.Children = []*tree.Node{root}
		root.Parent = &parent
		root = &parent
	}

	snapshot := tree.FromNodes([]*tree.Node{root}, s.options.Limits)
	tree.SetDraftXMLVersion(snapshot, version)
	tree.SetBaseURI(snapshot, s.document.URL())

	return snapshot
}

func streamedSnapshotItem(doc *xdm.Document, ancestors int) xdm.Node {
	node := xdm.Node(doc.DocumentElement())
	for i := 0; i < ancestors && node != nil; i++ {
		node = node.FirstChild()
	}

	return node
}

func (s *documentStreamDispatch) apply(node xdm.Node, mode string, params map[string]xdm.Sequence, position int) error {
	if err := xpath.Charge(s.ctx, 1); err != nil {
		return err
	}

	order := s.ec.docOrderCache

	s.ec.docOrderCache = xpath.NewDocOrderCache()
	defer func() { s.ec.docOrderCache = order }()

	s.ec.position, s.ec.size = position, 1

	return s.ec.applyTemplates(s.ctx, node, mode, params)
}

func (s *documentStreamDispatch) finish() error {
	for {
		event, ok, err := s.nextEvent()
		if err != nil || !ok {
			return err
		}

		if err := s.skipDocumentChild(event); err != nil {
			return err
		}
	}
}

func (s *documentStreamDispatch) skipDocumentChild(event documentStreamEvent) error {
	if s.accum == nil || event.closed {
		return nil
	}

	if event.envelope != nil {
		return s.dispatchEnvelope(event.envelope, nil)
	}

	return s.skipRecord(event, false)
}

func (s *documentStreamDispatch) selectRoot(selection tree.RecordStep, mode string, params map[string]xdm.Sequence) error {
	if err := consumeDocumentEvents(&s.documentConsumed); err != nil {
		return err
	}

	defer s.ec.restoreExecutionFocus(s.ec.captureExecutionFocus())

	for {
		event, ok, err := s.nextEvent()
		if err != nil || !ok {
			return err
		}

		if event.envelope != nil {
			if streamStepMatches(selection, event.envelope.Root().Name()) {
				return s.dispatchEnvelope(event.envelope, func(envelope *xdm.Element) error {
					return s.apply(envelope, mode, params, 1)
				})
			}

			return s.skipDocumentChild(event)
		}

		if err := s.skipDocumentChild(event); err != nil {
			return err
		}
	}
}

func (ec *execContext) applyStreamEnvelopeChildren(ctx context.Context, inst *applyTemplatesInst, root *tree.RecordStep) error {
	params, tunnel, err := ec.evaluateTemplateArguments(ctx, inst.Params)
	if err != nil {
		return err
	}

	defer ec.pushTunnelArguments(tunnel)()
	defer ec.leaveStreamedGroupingContext()()

	merge := ec.inMergeAction

	ec.inMergeAction = false
	defer func() { ec.inMergeAction = merge }()

	if root != nil {
		return ec.documentStream.selectRoot(*root, inst.Mode, params)
	}

	return ec.documentStream.children(ec.contextNode, inst.Mode, params)
}

func (ec *execContext) streamEnvelopeTemplate(sheet *Stylesheet, t *template) bool {
	if t.ContextItemUse == ctxItemAbsent || t.ContextItemAs != "" || len(t.Params) != 0 {
		return false
	}

	reads := 0

	return ec.streamEnvelopeBody(sheet, t.Body, streamModeOnlyDocument(t.Match), &reads)
}

func (ec *execContext) streamEnvelopeBody(sheet *Stylesheet, body []instruction, document bool, reads *int) bool {
	for _, inst := range body {
		if !ec.streamEnvelopeInstruction(sheet, inst, document, reads) {
			return false
		}
	}

	return true
}

func (ec *execContext) streamEnvelopeInstruction(sheet *Stylesheet, inst instruction, document bool, reads *int) bool {
	if source, ok := inst.(interface{ usesXSLT10() bool }); ok && source.usesXSLT10() {
		return false
	}

	switch value := inst.(type) {
	case *applyTemplatesInst:
		*reads++

		return *reads == 1 && streamEnvelopeApply(value, document)
	case *forEachGroupInst:
		*reads++

		return *reads == 1 && planEnvelopeGroup(value, false) != nil
	case *forkInst:
		*reads++
		group := streamForkGroup(value)

		return *reads == 1 && streamEnvelopeFork(value, group)
	case *xslSequenceInst:
		*reads++

		return *reads == 1 && planStreamFunctionGroup(sheet, value.Select) != nil
	case *variableInst:
		return ec.streamEnvelopeVariable(sheet, value, document, reads)
	case *forEachInst:
		return streamEnvelopeBoundLoop(value) || boundedStreamAncestorLoop(value, streamModeUse{
			ancestorMetadata: !ec.nonRollbackTry, withVariables: true,
		})
	case *copyInst:
		return streamEnvelopeCopy(value) && ec.streamEnvelopeBody(sheet, value.Body, document, reads)
	case *literalResultElement:
		for _, attribute := range value.Attrs {
			if !streamEnvelopeAVT(attribute.Value) {
				return false
			}
		}

		return len(value.UseAttrSets) == 0 && ec.streamEnvelopeBody(sheet, value.Body, document, reads)
	case *ifInst:
		return rootStreamExpressionWithUsage(value.Test, xpath.StreamDocument|xpath.StreamElement, xpath.StreamInspection, false) &&
			ec.streamEnvelopeBody(sheet, value.Body, document, reads)
	case *copyOfInst:
		return !value.CopyAccumulators && value.TypeName == "" && value.Validation == "" && value.CopyNamespacesAVT == nil &&
			streamEnvelopeAttributes(value.Select)
	case *valueOfInst:
		return streamEnvelopeValue(value)
	case *textInst:
		return value.TVT == nil
	case *literalTextInst:
		return value.TVT == nil
	default:
		return false
	}
}

func streamEnvelopeApply(inst *applyTemplatesInst, document bool) bool {
	return len(inst.Sort) == 0 && streamModeArgumentsIndependent(inst.Params) &&
		(inst.Select == nil || document && streamDocumentElementStep(inst.Select) != nil)
}

func streamDocumentElementStep(expr *xpath.Expression) *tree.RecordStep {
	if expr == nil {
		return nil
	}

	if path, ok := singleStreamFunctionStep(expr, expr.AST()); ok {
		return &path[0]
	}

	return nil
}

func streamEnvelopeFork(inst *forkInst, group *forEachGroupInst) bool {
	if group != nil {
		return planEnvelopeGroup(group, true) != nil
	}

	return planStreamFork(inst, true) != nil
}

func streamEnvelopeValue(inst *valueOfInst) bool {
	return inst.Separator == nil && len(inst.Body) == 0 &&
		rootStreamExpressionWithUsage(inst.Select, xpath.StreamDocument|xpath.StreamElement, xpath.StreamAbsorption, false)
}

func (ec *execContext) streamEnvelopeVariable(sheet *Stylesheet, inst *variableInst, document bool, reads *int) bool {
	if inst.Select != nil || len(inst.Body) != 1 {
		return false
	}

	switch body := inst.Body[0].(type) {
	case *copyInst:
		return len(body.Body) == 0 && streamEnvelopeCopy(body)
	case *applyTemplatesInst:
		// With an explicit sequence type the binding retains the template
		// results directly, including grounded maps and arrays.
		return inst.As != "" && ec.streamEnvelopeInstruction(sheet, body, document, reads)
	default:
		return false
	}
}

func streamEnvelopeBoundLoop(inst *forEachInst) bool {
	if inst.Select == nil {
		return false
	}

	if _, ok := inst.Select.AST().(xpath.VariableExpr); !ok {
		return false
	}

	use := streamModeUse{detached: true, withVariables: true, position: true, knownSize: true}

	return boundedStreamLocalLoop(inst, use)
}

func streamEnvelopeCopy(inst *copyInst) bool {
	return inst.Select == nil && len(inst.UseAttrSets) == 0 && inst.CopyNamespacesAVT == nil &&
		inst.InheritNamespacesAVT == nil && inst.TypeName == "" && inst.Validation == ""
}

func streamEnvelopeAttributes(expr *xpath.Expression) bool {
	if expr == nil {
		return false
	}

	var path xpath.LocationPath

	switch candidate := expr.AST().(type) {
	case xpath.LocationPath:
		path = candidate
	case *xpath.LocationPath:
		path = *candidate
	default:
		return false
	}

	return !path.Absolute && len(path.Steps) == 1 && path.Steps[0].Axis == xpath.AxisAttribute && len(path.Steps[0].Predicates) == 0
}

func streamEnvelopeAVT(value *avt) bool {
	if value == nil {
		return true
	}

	for _, part := range value.parts {
		if part.expr != nil && !rootStreamExpressionWithUsage(part.expr, xpath.StreamDocument|xpath.StreamElement, xpath.StreamAbsorption, false) {
			return false
		}
	}

	return true
}

func streamAppliesToDocument(apply *applyTemplatesInst) bool {
	if len(apply.Sort) != 0 || apply.usesXSLT10() || !streamModeArgumentsIndependent(apply.Params) {
		return false
	}

	if apply.Select == nil {
		return true
	}

	switch apply.Select.AST().(type) {
	case xpath.ContextItemExpr, *xpath.ContextItemExpr, xpath.RootExpr, *xpath.RootExpr:
		return true
	default:
		return false
	}
}

func (ec *execContext) canDispatchStreamedDocument(apply *applyTemplatesInst) bool {
	if len(apply.Sort) != 0 || apply.usesXSLT10() || !streamModeArgumentsIndependent(apply.Params) {
		return false
	}

	mode, restore := ec.pushMode(apply.Mode)
	defer restore()

	sheet := ec.activeModePackage()
	if sheet == nil || sheet != ec.effectiveStylesheet() || len(sheet.usedPackages) != 0 {
		return false
	}

	def := ec.lookupModeDef(mode)
	if def == nil || !def.Streamable || def.Typed != "" && def.Typed != "no" || def.OnNoMatch == onNoMatchDeepCopy {
		return false
	}

	use := streamModeUse{
		mode: mode, defaultMode: sheet.defaultMode, localDispatch: true, position: true,
		withVariables: true, ancestorMetadata: !ec.nonRollbackTry,
	}
	use.localFork = len(ec.forkChildEnvelopes(mode)) != 0

	for _, group := range [][]*template{sheet.modeTemplates[mode], sheet.modeTemplates[modeAll]} {
		for _, rule := range group {
			if streamMapOnlyPattern(rule.Match) {
				continue
			}

			if streamModeOnlyDocument(rule.Match) {
				if !ec.streamEnvelopeTemplate(sheet, rule) {
					return false
				}

				continue
			}

			if !simpleStreamModeMatch(rule.Match) && !rootStreamPattern(rule.Match, false) && !streamRootElementPattern(rule.Match) {
				return false
			}

			if !streamModeRuleParameters(rule.Params, use) || rule.ContextItemAs != "" || !(boundedStreamModeBody(rule.Body, use) || ec.streamEnvelopeTemplate(sheet, rule)) {
				return false
			}
		}
	}

	return true
}

func streamRootElementPattern(match *pattern) bool {
	if match == nil || match.compat {
		return false
	}

	for _, alt := range match.Alternatives {
		var path xpath.LocationPath

		switch value := alt.expr.(type) {
		case xpath.LocationPath:
			path = value
		case *xpath.LocationPath:
			path = *value
		default:
			return false
		}

		if !path.Absolute || len(path.Steps) != 1 || len(path.Steps[0].Predicates) != 0 || path.Steps[0].Axis != xpath.AxisChild {
			return false
		}

		if _, ok := path.Steps[0].NodeTest.(xdm.NameTest); !ok {
			return false
		}
	}

	return len(match.Alternatives) != 0
}

func (ec *execContext) streamDispatchMode(name string) string {
	mode, restore := ec.pushMode(name)
	restore()

	return mode
}

func (ec *execContext) withDocumentStream(ctx context.Context, options xdm.ParseOptions, input io.Reader, limit int64, doc *xdm.Document, original, mode string, accum *rootStreamAccumulators, dispatch func() error) (bool, error) {
	records := tree.RecordOptions{Limits: options.Limits, MaxInputBytes: limit, ResolveXMLBase: xdm.BuildURI}

	if accum == nil && len(ec.effectiveAccumulators()) != 0 {
		ungranted := newRootStreamAccumulators(ec.effectiveStylesheet(), nil)
		accum = &ungranted
	}

	state := &documentStreamDispatch{ec: ec, ctx: ctx, document: doc, options: options, original: original, mode: mode, accum: accum}

	if accum == nil || len(accum.names) == 0 {
		state.childEnvelopes = ec.forkChildEnvelopes(mode)
	}

	if accum != nil {
		if err := accum.beginDocument(ctx, ec, doc); err != nil {
			return false, err
		}

		defer accum.attachRecord(ec, doc)()
	}

	var childEnvelope func(tree.Name) bool
	if len(state.childEnvelopes) != 0 {
		childEnvelope = func(name tree.Name) bool {
			return state.dispatchingChildren && state.childEnvelopes[name]
		}
	}

	next, stop := iter.Pull2(streamDocumentEvents(ctx, input, options, records, childEnvelope))
	state.next = next

	defer stop()

	saved := ec.documentStream

	ec.documentStream = state
	defer func() { ec.documentStream = saved }()

	if err := dispatch(); err != nil {
		return state.readDocumentElement, err
	}

	err := state.finish()

	return err == nil, err
}

// A one-step element selection can dispatch on the root shell without grounding
// the entire document element, including when its rule consumes a grouping.
func (ec *execContext) streamedRootSelection(plan *sourceStreamPlan) *tree.RecordStep {
	if plan.apply == nil || plan.applyCopy || plan.applyProjection || plan.requireItems || len(plan.predicates) != 0 || len(plan.path) != 1 {
		return nil
	}

	step := &plan.path[0]
	if step.Descendants || step.Position > 1 || !ec.canDispatchStreamedDocument(plan.apply) {
		return nil
	}

	return step
}

func (ec *execContext) dispatchStreamedDocument(ctx context.Context, apply *applyTemplatesInst, root *tree.RecordStep) error {
	if root != nil {
		return ec.applyStreamEnvelopeChildren(ctx, apply, root)
	}

	return ec.execApplyTemplates(ctx, apply, nil)
}

func (ec *execContext) executeDocumentStreamMode(ctx context.Context, apply *applyTemplatesInst, root *tree.RecordStep, options xdm.ParseOptions, input io.Reader, reader io.Closer, original, resolved string) error {
	doc := newStreamedDocument(resolved)

	defer ec.restoreExecutionFocus(ec.captureExecutionFocus())
	defer ec.pushDeclarationBaseURI(apply.StaticBaseURI)()

	saved := ec.sourceDoc

	ec.sourceDoc = doc
	defer func() { ec.sourceDoc = saved }()

	ec.setIterateContext(xdm.NodeItem{Node: doc}, 1)
	ec.size = 1

	_, err := ec.withDocumentStream(ctx, options, input, int64(options.Limits.MaxBytes), doc, original, ec.streamDispatchMode(apply.Mode), nil, func() error {
		return ec.dispatchStreamedDocument(ctx, apply, root)
	})

	if err = errors.Join(err, reader.Close(), ctx.Err()); err != nil {
		return err
	}

	markCompletedSourceStream(ctx)

	return nil
}
