package xslt

import (
	"context"
	"errors"
	"io"
	"iter"
	"slices"

	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/transform/xdm"
	"github.com/skarm/xmlsec/internal/transform/xpath"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/xsd"
)

type documentStreamEvent struct {
	envelope   *tree.Document
	record     *tree.Document
	leaf       *tree.Node
	assessment *xsd.Result
	closed     bool
}

var errStopDocumentStream = errors.New("stop streamed document reader")

// streamDocumentEvents preserves the parser's state between dispatch calls.
func streamDocumentEvents(ctx context.Context, input io.Reader, options xdm.ParseOptions, records tree.RecordOptions, childEnvelope func(tree.Name) bool, validation *streamedDocumentValidation) iter.Seq2[documentStreamEvent, error] {
	return func(yield func(documentStreamEvent, error) bool) {
		emit := func(event documentStreamEvent) error {
			if !yield(event, nil) {
				return errStopDocumentStream
			}

			return nil
		}

		hooks := tree.RootRecordHooks{
			ChildEnvelope: childEnvelope,
			OpenEnvelope: func(doc *tree.Document) error {
				if validation != nil {
					if err := validation.open(doc); err != nil {
						return validation.sourceError(err)
					}
				}

				return emit(documentStreamEvent{envelope: doc})
			},
			Leaf: func(node *tree.Node) error { return emit(documentStreamEvent{leaf: node}) },
			CloseEnvelope: func() error {
				if validation != nil {
					if err := validation.close(); err != nil {
						return validation.sourceError(err)
					}
				}

				return emit(documentStreamEvent{closed: true})
			},
		}
		if validation != nil {
			hooks.Text = func(whitespace bool) error {
				return validation.sourceError(validation.instance.text(whitespace))
			}
		}

		err := options.ReadRootRecords(ctx, input, records, hooks, func(doc *tree.Document) error {
			event := documentStreamEvent{record: doc}
			if validation != nil {
				assessment, err := validation.record(doc)
				if err != nil {
					return validation.sourceError(err)
				}

				event.assessment = assessment
			}

			return emit(event)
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
	packageEntry        bool
	pendingChild        *documentStreamEvent
	resultCopy          *copyOfInst
	resultTry           *tryCatchInst
	resultInputError    error
	recordCopies        map[*template]*variableInst
	independentTunnel   independentStreamTunnelValue
	matchChildPresence  bool
	ec                  *execContext
	ctx                 context.Context
	next                func() (documentStreamEvent, error, bool)
	document            *xdm.Document
	envelope            *xdm.Element
	envelopeNode        *tree.Node
	envelopeAncestors   []*tree.Node
	accum               *rootStreamAccumulators
	validation          *streamedDocumentValidation
	sourceDocument      bool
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
	inputFailed         bool
}

func (s *documentStreamDispatch) owns(node xdm.Node) bool {
	return s != nil && (node == s.document || s.envelope != nil && node == s.envelope)
}

func (s *documentStreamDispatch) readEvent() (documentStreamEvent, bool, error) {
	event, err, ok := s.next()
	if err != nil {
		s.inputFailed = true

		if failure := preserveControlFailure(s.ctx, err); failure != nil {
			return event, false, failure
		}

		if _, ok := errors.AsType[*XSLTError](err); !ok {
			err = documentParsingError(s.original, err)
		}

		s.resultInputError = err

		return event, false, err
	}

	return event, ok, nil
}

func (s *documentStreamDispatch) nextEvent() (documentStreamEvent, bool, error) {
	event, ok, err := s.replayEvent()
	if err != nil {
		return event, false, err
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

func (s *documentStreamDispatch) replayEvent() (documentStreamEvent, bool, error) {
	if s.pendingChild != nil {
		event := *s.pendingChild
		s.pendingChild = nil

		return event, true, nil
	}

	return s.readEvent()
}

func (s *documentStreamDispatch) peekChildPresence() (bool, error) {
	for {
		event, ok, err := s.readEvent()
		if err != nil || !ok {
			return false, err
		}

		if event.leaf != nil {
			child, err := s.wrapEvent(event, true)
			if err != nil {
				return false, err
			}

			if child == nil {
				continue
			}
		}

		// Replay the event so dispatch sees the same first retained child
		// and closing events still update the normal reader lifecycle.
		s.pendingChild = &event

		return !event.closed, nil
	}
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

	if s.validation != nil {
		defer s.ec.releaseValidatedStreamNode(item.OwnerDocument())
	}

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

	if !enclosed {
		return doc.FirstChild(), nil
	}

	depth := 1 + len(s.envelopeAncestors)
	if s.validation != nil {
		item := streamedSnapshotItem(doc, depth)
		if err := s.validation.annotateRecord(s.ec, item, event.assessment); err != nil {
			s.ec.releaseValidatedStreamNode(doc)

			return nil, err
		}

		s.ec.stripValidatedSourceWhitespace(doc, s.validation.mixed)
	} else {
		s.ec.stripWhitespaceFromDoc(doc)
	}

	item := streamedSnapshotItem(doc, depth)
	if item == nil && s.validation != nil {
		s.ec.releaseValidatedStreamNode(doc)
	}

	return item, nil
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

	if s.validation != nil {
		defer s.ec.releaseValidatedStreamNode(doc)

		if err := s.validation.annotateEnvelope(s.ec, envelope); err != nil {
			return err
		}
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

	ctx := s.ctx

	if s.matchChildPresence && node == s.envelope {
		present, err := s.peekChildPresence()
		if err != nil {
			return err
		}

		ctx = xpath.WithKnownChildren(ctx, node, present)
	}

	if s.validation != nil && s.envelope != nil && !s.owns(node) && len(s.envelopeAncestors) == 0 {
		ctx = s.withRecordNodeIDs(ctx, node.OwnerDocument())
	}

	return s.ec.applyTemplates(ctx, node, mode, params)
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
	if s.ec.streamDispatchMode(mode) != s.mode {
		return ErrSourceStreamingUnavailable
	}

	return s.visitRoot(selection, func(envelope *xdm.Element) error {
		return s.apply(envelope, mode, params, 1)
	})
}

func (s *documentStreamDispatch) visitRoot(selection tree.RecordStep, visit func(*xdm.Element) error) error {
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
				return s.dispatchEnvelope(event.envelope, visit)
			}

			return s.skipDocumentChild(event)
		}

		if err := s.skipDocumentChild(event); err != nil {
			return err
		}
	}
}

// selectEnvelopePath consumes the envelope's children once. The first
// step chooses complete records, so the remaining steps can follow their
// local child links without consulting the ancestor shells.
func (s *documentStreamDispatch) selectEnvelopePath(selection *streamEnvelopeSelection, mode string, params map[string]xdm.Sequence) error {
	if s.ec.nonRollbackTry || s.ec.streamDispatchMode(mode) != s.mode {
		return ErrSourceStreamingUnavailable
	}

	if err := consumeDocumentEvents(&s.envelopeConsumed); err != nil {
		return err
	}

	defer s.ec.restoreExecutionFocus(s.ec.captureExecutionFocus())

	// Matching records need their full subtree even when a fork elsewhere
	// in the mode would request a nested envelope of the same name.
	dispatching := s.dispatchingChildren
	s.dispatchingChildren = false

	defer func() { s.dispatchingChildren = dispatching }()

	position, matched := 0, 0
	emit := func(node xdm.Node) error {
		if selection.filter != nil {
			keep, err := s.ec.evalXPathEBV(s.ctx, selection.filter, node)
			if err != nil || !keep {
				return err
			}
		}

		position++

		return s.apply(node, mode, params, position)
	}

	for {
		event, ok, err := s.nextEvent()
		if err != nil || !ok || event.closed {
			return err
		}

		if err := s.dispatchPathRecord(event, selection, &matched, emit); err != nil {
			return err
		}
	}
}

func (s *documentStreamDispatch) dispatchPathRecord(event documentStreamEvent, selection *streamEnvelopeSelection, matched *int, emit func(xdm.Node) error) error {
	if event.envelope != nil {
		return ErrSourceStreamingUnavailable
	}

	if event.record == nil {
		return s.skipRecord(event, true)
	}

	if err := xpath.Charge(s.ctx, 1); err != nil {
		return err
	}

	if !streamStepAcceptsPosition(selection.path[0], event.record.Root().Name(), matched) {
		return s.skipRecord(event, true)
	}

	record, err := s.wrapEvent(event, true)
	if err != nil {
		return err
	}

	if s.validation != nil {
		defer s.ec.releaseValidatedStreamNode(record.OwnerDocument())
	}

	if selection.filter != nil {
		defer s.ec.forkRecordOrder()()
	}

	return s.visitRecord(record, func() error { return selectStreamRecordPath(s.ctx, record, selection.path[1:], emit) })
}

func selectStreamRecordPath(ctx context.Context, node xdm.Node, path []tree.RecordStep, emit func(xdm.Node) error) error {
	if len(path) == 0 {
		return emit(node)
	}

	matched := 0

	for child := range xdm.Children(node) {
		if err := xpath.Charge(ctx, 1); err != nil {
			return err
		}

		element, ok := child.(*xdm.Element)
		if !ok || !streamStepAcceptsPosition(path[0], tree.Name{Space: element.URI(), Local: element.LocalName()}, &matched) {
			continue
		}

		if err := selectStreamRecordPath(ctx, element, path[1:], emit); err != nil {
			return err
		}
	}

	return nil
}

func (ec *execContext) applyStreamContextTemplates(ctx context.Context, inst *applyTemplatesInst) (bool, error) {
	stream := ec.documentStream
	if stream == nil {
		return false, nil
	}

	if (inst.Select == nil || streamRecordCopyChildren(inst.Select.AST())) && stream.owns(ec.contextNode) {
		return true, ec.applyStreamEnvelopeChildren(ctx, inst, nil, nil)
	}

	if ec.contextNode == stream.document {
		if root := streamDocumentElementStep(inst.Select); root != nil {
			return true, ec.applyStreamEnvelopeChildren(ctx, inst, root, nil)
		}
	}

	if stream.envelope != nil && ec.contextNode == stream.envelope {
		if selection := planStreamEnvelopeSelection(inst.Select); selection != nil {
			return true, ec.applyStreamEnvelopeChildren(ctx, inst, nil, selection)
		}
	}

	return false, nil
}

func (ec *execContext) applyStreamEnvelopeChildren(ctx context.Context, inst *applyTemplatesInst, root *tree.RecordStep, selection *streamEnvelopeSelection) error {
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

	if selection != nil {
		return ec.documentStream.selectEnvelopePath(selection, inst.Mode, params)
	}

	return ec.documentStream.children(ec.contextNode, inst.Mode, params)
}

type streamEnvelopePlan struct {
	reads           int
	document        bool
	validated       bool
	resultDocuments bool
	argArithmetic   bool
}

func (ec *execContext) streamEnvelopeTemplate(sheet *Stylesheet, t *template, plan streamEnvelopePlan) bool {
	if t.ContextItemUse == ctxItemAbsent || t.ContextItemAs != "" || !streamEnvelopeParameters(t.Params, plan.argArithmetic) {
		return false
	}

	return ec.streamEnvelopeBody(sheet, t.Body, &plan)
}

func streamEnvelopeParameters(params []*param, allowArithmetic bool) bool {
	if !allowArithmetic {
		return len(params) == 0
	}

	for _, param := range params {
		if len(param.Body) != 0 || param.Select != nil && !streamModeArgumentSyntax(param.Select.AST(), true) {
			return false
		}
	}

	return true
}

func (ec *execContext) streamEnvelopeBody(sheet *Stylesheet, body []instruction, plan *streamEnvelopePlan) bool {
	for _, inst := range body {
		if !ec.streamEnvelopeInstruction(sheet, inst, plan) {
			return false
		}
	}

	return true
}

func (p *streamEnvelopePlan) supports(inst instruction) bool {
	if source, ok := inst.(interface{ usesXSLT10() bool }); ok && source.usesXSLT10() {
		return false
	}

	if p.validated {
		switch inst.(type) {
		case *variableInst:
			return p.document
		case *forEachGroupInst, *forkInst, *xslSequenceInst:
			return false
		}
	}

	return true
}

func (ec *execContext) streamEnvelopeInstruction(sheet *Stylesheet, inst instruction, plan *streamEnvelopePlan) bool {
	if !plan.supports(inst) {
		return false
	}

	switch value := inst.(type) {
	case *tryCatchInst, *copyInst, *literalResultElement, *ifInst:
		return ec.streamEnvelopeNestedInstruction(sheet, inst, plan)
	case *performSortInst:
		return plan.beginUntypedElementRead() && streamSortInput(value)
	case *iterateInst:
		return plan.beginUntypedElementRead() && streamEnvelopeIteration(value)
	case *nextMatchInst:
		plan.reads++
		return plan.reads == 1 && len(value.Params) == 0
	case *applyImportsInst:
		plan.reads++
		return plan.reads == 1 && streamModeArgumentsIndependent(value.Params)
	case *applyTemplatesInst:
		if value.Select != nil && streamEnvelopeAttributes(value.Select) && len(value.Params)+len(value.Sort) == 0 {
			return true
		}

		plan.reads++

		return plan.reads == 1 && ec.streamEnvelopeApply(value, plan)
	case *forEachGroupInst:
		plan.reads++

		return plan.reads == 1 && planEnvelopeGroup(value, false) != nil
	case *forkInst:
		plan.reads++
		group := streamForkGroup(value)

		return plan.reads == 1 && streamEnvelopeFork(value, group)
	case *xslSequenceInst:
		plan.reads++

		return plan.reads == 1 && planStreamFunctionGroup(sheet, value.Select) != nil
	case *variableInst:
		return ec.streamEnvelopeVariable(sheet, value, plan)
	case *forEachInst:
		return ec.streamEnvelopeLoop(value, plan)
	case *resultDocumentInst:
		return plan.resultDocuments && ec.streamEnvelopeResultDocument(sheet, value, plan)
	default:
		return ec.streamEnvelopeOutputInstruction(inst, plan)
	}
}

func (p *streamEnvelopePlan) beginUntypedElementRead() bool {
	p.reads++

	return !p.document && !p.validated && p.reads == 1
}

func (ec *execContext) streamEnvelopeOutputInstruction(inst instruction, plan *streamEnvelopePlan) bool {
	switch value := inst.(type) {
	case *messageInst:
		return value.Select == nil && independentOutputAVT(value.Terminate) && value.ErrorCode == nil && motionlessSourceBody(value.Body)
	case *commentInst:
		return value.Select == nil && (motionlessSourceBody(value.Body) || streamPropertyComment(value.Body))
	case *copyOfInst:
		if !plan.document && !plan.validated && value.Select != nil && streamRecordCopyChildren(value.Select.AST()) && streamRecordResultCopy(value) {
			plan.reads++
			return plan.reads == 1
		}

		return streamEnvelopeCopyOf(value)
	case *attributeInst:
		return streamEnvelopeAttribute(value)
	case *valueOfInst:
		if !plan.document && !plan.validated && packageValueLoop(value) {
			plan.reads++
			return plan.reads == 1
		}

		return plan.streamEnvelopeValue(value, ec.canProjectUntypedEnvelope())
	case *textInst:
		return value.TVT == nil
	case *literalTextInst:
		return value.TVT == nil || plan.document && plan.reads == 1 && boundText(value.TVT)
	default:
		return false
	}
}

func (ec *execContext) streamEnvelopeNestedInstruction(sheet *Stylesheet, inst instruction, plan *streamEnvelopePlan) bool {
	switch value := inst.(type) {
	case *tryCatchInst:
		if !plan.document || !value.RollbackOutput || value.Select != nil || len(value.Try) != 1 || !streamProjectionCatches(value.Catches) {
			return false
		}

		apply, ok := value.Try[0].(*applyTemplatesInst)

		return ok && apply.Select == nil && ec.streamEnvelopeInstruction(sheet, apply, plan)
	case *copyInst:
		if !plan.validated && value.Validation == validationPreserve {
			copyInst := *value
			copyInst.Validation = ""
			value = &copyInst
		}

		return streamEnvelopeCopy(value) && ec.streamEnvelopeBody(sheet, value.Body, plan)
	case *literalResultElement:
		for _, attribute := range value.Attrs {
			if !plan.streamEnvelopeAVT(attribute.Value, ec.canProjectUntypedEnvelope()) {
				return false
			}
		}

		return len(value.UseAttrSets) == 0 && ec.streamEnvelopeBody(sheet, value.Body, plan)
	case *ifInst:
		_, variable := value.Test.AST().(xpath.VariableExpr)

		return (variable || rootStreamExpressionWithUsage(value.Test, xpath.StreamDocument|xpath.StreamElement, xpath.StreamInspection, false)) &&
			ec.streamEnvelopeBody(sheet, value.Body, plan)
	default:
		return false
	}
}

func (ec *execContext) streamEnvelopeLoop(inst *forEachInst, plan *streamEnvelopePlan) bool {
	use := streamModeUse{ancestorMetadata: !ec.nonRollbackTry, withVariables: true}
	if streamEnvelopeBoundLoop(inst, plan.validated) || boundedStreamAncestorLoop(inst, use) {
		return true
	}

	if plan.document || plan.validated || plan.reads != 0 ||
		!ec.canConstructUntypedEnvelope() || planUntypedEnvelopeConstructLoop(inst) == nil {
		return false
	}

	plan.reads++

	return true
}

func (ec *execContext) streamEnvelopeApply(inst *applyTemplatesInst, plan *streamEnvelopePlan) bool {
	if len(inst.Sort) != 0 || !streamModeArguments(inst.Params, plan.argArithmetic) {
		return false
	}

	if inst.Select == nil || streamRecordCopyChildren(inst.Select.AST()) {
		return true
	}

	if plan.document {
		return streamDocumentElementStep(inst.Select) != nil
	}

	def := ec.lookupModeDef(ec.currentMode)

	return !ec.nonRollbackTry && ec.streamDispatchMode(inst.Mode) == ec.currentMode &&
		(def == nil || def.UseAccumulators == nil || *def.UseAccumulators == "") &&
		planStreamEnvelopeSelection(inst.Select) != nil
}

type streamEnvelopeSelection struct {
	path   []tree.RecordStep
	filter *xpath.Expression
}

func planStreamEnvelopeSelection(expr *xpath.Expression) *streamEnvelopeSelection {
	if expr == nil || !streamRecordChildPath(expr.AST()) {
		return nil
	}

	if path, ok := expr.StreamingPositionalChildPath(expr.AST()); ok {
		return &streamEnvelopeSelection{path: path}
	}

	path, filter, ok := expr.StreamingRecordFilter()
	if !ok || !boundedStreamProjectionExpression(filter, streamModeUse{withVariables: true, isolatedIdentity: true}) {
		return nil
	}

	return &streamEnvelopeSelection{path: path, filter: filter}
}

func streamStepAcceptsPosition(step tree.RecordStep, name tree.Name, matched *int) bool {
	if !streamStepMatches(step, name) {
		return false
	}

	(*matched)++

	return step.Position == 0 || step.Position == *matched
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

// Only a detached result element is exposed after processing a streamed
// source. Other forms can capture raw items from its incomplete input view.
func streamedResultDocumentConstructor(inst *resultDocumentInst) bool {
	if inst.Href == nil || inst.ParameterDocAVT != nil || len(inst.Body) != 1 {
		return false
	}

	_, element := inst.Body[0].(*literalResultElement)

	return element
}

func (ec *execContext) streamEnvelopeResultDocument(sheet *Stylesheet, inst *resultDocumentInst, plan *streamEnvelopePlan) bool {
	if !streamedResultDocumentConstructor(inst) {
		if !plan.document || inst.Href == nil || inst.ParameterDocAVT != nil || len(inst.Body) != 1 {
			return false
		}

		if apply, ok := inst.Body[0].(*applyTemplatesInst); !ok || apply.Select != nil || ec.streamDispatchMode(apply.Mode) != ec.currentMode {
			return false
		}
	}

	for _, attr := range resultDocumentAVTs(inst) {
		if !plan.streamEnvelopeAVT(attr, ec.canProjectUntypedEnvelope()) {
			return false
		}
	}

	reads := plan.reads

	return ec.streamEnvelopeBody(sheet, inst.Body, plan) && (plan.document || reads == plan.reads)
}

func streamEnvelopeCopyOf(inst *copyOfInst) bool {
	if inst.CopyAccumulators || inst.TypeName != "" || inst.Validation != "" || inst.CopyNamespacesAVT != nil {
		return false
	}

	if streamEnvelopeAttributes(inst.Select) {
		return true
	}

	if !streamGroupSequenceAtomic(inst.Select) {
		return false
	}

	return streamProjectionMetadata(inst.Select, inst.Select.AST()) ||
		rootStreamExpressionWithUsage(inst.Select, xpath.StreamDocument|xpath.StreamElement, xpath.StreamAbsorption, false)
}

func usesChildAttribute(body []instruction) bool {
	for _, inst := range body {
		switch v := inst.(type) {
		case *attributeInst:
			if v.Select != nil && streamChildPresencePredicate(v.Select, v.Select.AST()) {
				return true
			}
		case *copyInst:
			if usesChildAttribute(v.Body) {
				return true
			}
		case *literalResultElement:
			if usesChildAttribute(v.Body) {
				return true
			}
		}
	}

	return false
}

func streamEnvelopeAttribute(inst *attributeInst) bool {
	if inst.Select == nil || len(inst.Body) != 0 || inst.TypeName != "" || inst.Validation != "" {
		return false
	}

	var motionless streamEnvelopePlan
	if !motionless.streamEnvelopeAVT(inst.Name, false) || !motionless.streamEnvelopeAVT(inst.Namespace, false) ||
		!motionless.streamEnvelopeAVT(inst.Separator, false) || motionless.reads != 0 {
		return false
	}

	if streamChildPresencePredicate(inst.Select, inst.Select.AST()) || rootStreamExpressionWithUsage(inst.Select, xpath.StreamDocument|xpath.StreamElement, xpath.StreamAbsorption, false) {
		return true
	}

	call, ok := forkFunctionCall(inst.Select.AST())
	if !ok || len(call.Args) != 0 {
		return false
	}

	name, builtin := inst.Select.StreamingFunction(call)

	return builtin && name == lexicon.FnPosition
}

func (p *streamEnvelopePlan) streamEnvelopeValue(inst *valueOfInst, allowUntypedProjection bool) bool {
	var motionless streamEnvelopePlan

	if len(inst.Body) != 0 || !motionless.streamEnvelopeAVT(inst.Separator, false) {
		return false
	}

	if inst.Select != nil && streamAncestorNameMap(inst.Select) || rootStreamExpressionWithUsage(inst.Select, xpath.StreamDocument|xpath.StreamElement, xpath.StreamAbsorption, false) {
		return true
	}

	if p.document || p.reads != 0 || !p.supportsEnvelopeValue(inst.Select, allowUntypedProjection) {
		return false
	}

	p.reads++

	return true
}

func (p *streamEnvelopePlan) supportsEnvelopeValue(expr *xpath.Expression, allowUntypedProjection bool) bool {
	if p.validated {
		return planTypedEnvelopeExtremum(expr) != nil || planTypedEnvelopeDistinct(expr) != nil
	}

	return allowUntypedProjection && planUntypedEnvelopeComparison(expr) != nil
}

func (ec *execContext) streamEnvelopeVariable(sheet *Stylesheet, inst *variableInst, plan *streamEnvelopePlan) bool {
	if inst.Select != nil || len(inst.Body) != 1 {
		return false
	}

	switch body := inst.Body[0].(type) {
	case *copyInst:
		return len(body.Body) == 0 && streamEnvelopeCopy(body)
	case *forEachInst:
		if inst.As == "" || plan.document || plan.validated || plan.reads != 0 ||
			!ec.canConstructUntypedEnvelope() || planUntypedEnvelopeCopyLoop(body) == nil {
			return false
		}

		plan.reads++

		return true
	case *applyTemplatesInst:
		// With an explicit sequence type the binding retains the template
		// results directly, including grounded maps and arrays.
		return (inst.As != "" || plan.document && body.Select == nil) && ec.streamEnvelopeInstruction(sheet, body, plan)
	default:
		return false
	}
}

func streamEnvelopeBoundLoop(inst *forEachInst, validated bool) bool {
	if inst.Select == nil {
		return false
	}

	if _, ok := inst.Select.AST().(xpath.VariableExpr); !ok {
		return false
	}

	use := streamModeUse{detached: true, withVariables: true, position: true, knownSize: true, validatedRecord: validated}

	return boundedStreamLocalLoop(inst, use)
}

func streamEnvelopeCopy(inst *copyInst) bool {
	return inst.Select == nil && streamEnvelopeCopyOptions(inst)
}

func streamEnvelopeCopyOptions(inst *copyInst) bool {
	return len(inst.UseAttrSets) == 0 && inst.CopyNamespacesAVT == nil && inst.InheritNamespacesAVT == nil &&
		inst.TypeName == "" && inst.Validation == ""
}

func streamEnvelopeAttributes(expr *xpath.Expression) bool {
	return expr != nil && streamEnvelopeAttributeSyntax(expr.AST())
}

func streamEnvelopeAttributeSyntax(syntax xpath.Expr) bool {
	var path xpath.LocationPath

	switch candidate := syntax.(type) {
	case xpath.UnionExpr:
		return streamEnvelopeAttributeSyntax(candidate.Left) && streamEnvelopeAttributeSyntax(candidate.Right)
	case xpath.IntersectExceptExpr:
		return streamEnvelopeAttributeSyntax(candidate.Left) && streamEnvelopeAttributeSyntax(candidate.Right)
	case xpath.LocationPath:
		path = candidate
	case *xpath.LocationPath:
		path = *candidate
	default:
		return false
	}

	return !path.Absolute && len(path.Steps) == 1 && path.Steps[0].Axis == xpath.AxisAttribute && len(path.Steps[0].Predicates) == 0
}

func (p *streamEnvelopePlan) streamEnvelopeAVT(value *avt, allowUntypedProjection bool) bool {
	if value == nil {
		return true
	}

	for _, part := range value.parts {
		if part.expr == nil || streamAncestorNameMap(part.expr) || rootStreamExpressionWithUsage(part.expr, xpath.StreamDocument|xpath.StreamElement, xpath.StreamAbsorption, false) {
			continue
		}

		if p.document || p.reads != 0 || !p.supportsEnvelopeProjection(part.expr, allowUntypedProjection) {
			return false
		}

		p.reads++
	}

	return true
}

func (p *streamEnvelopePlan) supportsEnvelopeProjection(expr *xpath.Expression, allowUntypedProjection bool) bool {
	if p.validated {
		return planStreamEnvelopeAggregate(expr) != nil
	}

	return allowUntypedProjection && planUntypedEnvelopeProjection(expr) != nil
}

func streamAppliesToDocument(apply *applyTemplatesInst, argArithmetic bool) bool {
	if len(apply.Sort) != 0 || apply.usesXSLT10() || !streamModeArguments(apply.Params, argArithmetic) {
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

func (ec *execContext) canDispatchStreamedDocument(apply *applyTemplatesInst, validated, sourceDocument bool) bool {
	argArithmetic := sourceDocument && !ec.nonRollbackTry

	if len(apply.Sort) != 0 || apply.usesXSLT10() || !streamModeArguments(apply.Params, argArithmetic) {
		return false
	}

	mode, restore := ec.pushMode(apply.Mode)
	defer restore()

	sheet := ec.activeModePackage()
	if sheet == nil || sheet != ec.effectiveStylesheet() || len(sheet.usedPackages) != 0 {
		return false
	}

	def := ec.lookupModeDef(mode)
	if !validated && !sourceDocument && untypedModeCheck(sheet, mode, def) {
		return true
	}

	if !streamDocumentModeEligible(def, validated, sourceDocument) {
		return false
	}

	allowMapDispatch := !validated && !ec.nonRollbackTry && untypedStreamConstructor("", ec.defaultValidation)

	use := streamModeUse{
		mode: mode, defaultMode: sheet.defaultMode, localDispatch: true, position: true,
		mapDispatch:   allowMapDispatch && streamModeMapRules(sheet, mode),
		recordCopies:  ec.streamRecordCopiesAllowed(sourceDocument),
		withVariables: true, ancestorMetadata: !ec.nonRollbackTry, localFork: !validated && len(ec.forkChildEnvelopes(mode)) != 0,
		validatedRecord: validated, isolatedIdentity: validated,
		untypedTempDocs: validated && streamModeConstructsUntypedTemporaries(sheet, def, mode, ec.defaultValidation),
		resultDocuments: ec.canDispatchStreamedResultDocuments(), argArithmetic: argArithmetic,
	}

	ec.configureStreamDocumentAlternateModes(sheet, def, sourceDocument, &use)

	allowChildPresence := !validated && !use.localFork && use.textMode != nil

	tunnel := ec.planIndependentStreamTunnel(sheet, mode, sourceDocument, validated)

	for _, group := range [][]*template{sheet.modeTemplates[mode], sheet.modeTemplates[modeAll]} {
		for _, rule := range group {
			if !sourceDocument && streamDocumentAccumulatorRule(sheet, def, rule) {
				continue
			}

			if !ec.streamDocumentRuleAllowed(sheet, rule, use, allowChildPresence, tunnel) {
				return false
			}
		}
	}

	return true
}

func streamDocumentModeEligible(def *modeDef, validated, sourceDocument bool) bool {
	if def == nil || !def.Streamable && !(accumulatorMode(def) && !sourceDocument) || def.Typed != "" && def.Typed != "no" || def.OnNoMatch == onNoMatchDeepCopy {
		return false
	}

	return !validated || def.UseAccumulators == nil || *def.UseAccumulators == ""
}

func streamDocumentAccumulatorRule(sheet *Stylesheet, def *modeDef, rule *template) bool {
	return (accumulatorMode(def) || def.Streamable && len(sheet.accumulators) > 0) && len(rule.Params) == 0 &&
		(streamModeOnlyDocument(rule.Match) || accumulatorPattern(rule.Match)) && accumulatorBody(rule.Body, true)
}

func (ec *execContext) configureStreamDocumentAlternateModes(sheet *Stylesheet, def *modeDef, sourceDocument bool, use *streamModeUse) {
	if use.validatedRecord || ec.nonRollbackTry || def.UseAccumulators != nil && *def.UseAccumulators != "" {
		return
	}

	use.textMode = func(mode string) bool { return ec.canDispatchStreamedTextMode(sheet, mode) }

	if sourceDocument && len(ec.effectiveAccumulators()) == 0 {
		use.recordMode = func(target string) bool { return ec.canDispatchStreamedRecordMode(sheet, target) }
	}
}

// An ordinary source is parsed and validated before its templates run.
// Under xsl:try, an unfinished streamed source could leave secondary results
// that the catch can observe. Keep those invocations on the tree path.
func (ec *execContext) canDispatchStreamedResultDocuments() bool {
	return !ec.inTryBody
}

func (ec *execContext) streamDocumentRuleAllowed(sheet *Stylesheet, rule *template, use streamModeUse, allowChildPresence bool, tunnel *independentStreamTunnel) bool {
	if !allowChildPresence && usesChildAttribute(rule.Body) {
		return false
	}

	if !use.validatedRecord && len(sheet.accumulators) > 0 && evaluatedMetadataRule(rule) {
		return true
	}

	if streamMapOnlyPattern(rule.Match) {
		return true
	}

	if streamModeOnlyDocument(rule.Match) {
		if tunnel != nil && tunnel.rule == rule {
			return true
		}

		return ec.streamEnvelopeTemplate(sheet, rule, streamEnvelopePlan{document: true, validated: use.validatedRecord, resultDocuments: use.resultDocuments, argArithmetic: use.argArithmetic})
	}

	if !metadataPattern(rule.Match) && !streamContextPattern(rule.Match) && !streamAttributeRule(rule.Match) && !boundedStreamModeMatch(rule.Match, 2) && !rootStreamPattern(rule.Match, false) && !streamRootElementPattern(rule.Match) &&
		!(allowChildPresence && streamChildPresencePattern(rule.Match)) {
		return false
	}

	if use.recordCopies && ec.planStreamRecordCopy(sheet, use.mode, rule, use.validatedRecord) != nil {
		return true
	}

	if ec.streamDocumentAppliesToGroundedCopy(rule, use) {
		return true
	}

	use.independentTunnel = tunnel.parameter(rule)

	return streamModeRuleParameters(rule.Params, use) && rule.ContextItemAs == "" &&
		(boundedStreamModeBody(rule.Body, use) || ec.streamEnvelopeTemplate(sheet, rule, streamEnvelopePlan{validated: use.validatedRecord, resultDocuments: use.resultDocuments, argArithmetic: use.argArithmetic}))
}

func (ec *execContext) streamDocumentAppliesToGroundedCopy(rule *template, use streamModeUse) bool {
	if len(rule.Body) != 1 || len(rule.Params) != 0 || rule.ContextItemAs != "" {
		return false
	}

	apply, ok := rule.Body[0].(*applyTemplatesInst)
	if !ok || len(apply.Params) != 0 || len(apply.Sort) != 0 || !streamAppliesToCopy(apply.Select) {
		return false
	}

	target := ec.lookupModeDef(use.resolveMode(apply.Mode))

	return target != nil && !target.Streamable
}

const streamFnHasChildren = "has-children"

func streamChildPresencePattern(match *pattern) bool {
	if match == nil || match.compat || len(match.Alternatives) == 0 {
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

		if !streamChildPresencePatternPath(match, path) {
			return false
		}
	}

	return true
}

func streamChildPresencePatternPath(match *pattern, path xpath.LocationPath) bool {
	if path.Absolute || len(path.Steps) != 1 {
		return false
	}

	step := path.Steps[0]
	_, named := step.NodeTest.(xdm.NameTest)

	if !named || step.Axis != xpath.AxisChild || len(step.Predicates) != 1 {
		return false
	}

	predicate := match.predicates[&step.Predicates[0]]

	return predicate != nil && streamChildPresencePredicate(predicate.compiled, predicate.compiled.AST())
}

func streamChildPresencePredicate(expr *xpath.Expression, syntax xpath.Expr) bool {
	call, ok := forkFunctionCall(syntax)
	if !ok {
		return false
	}

	name, builtin := expr.StreamingFunction(call)
	if !builtin {
		return false
	}

	switch name {
	case streamFnNot:
		return len(call.Args) == 1 && streamChildPresencePredicate(expr, call.Args[0])
	case streamFnHasChildren:
		if len(call.Args) == 0 {
			return true
		}

		if len(call.Args) == 1 {
			_, dot := call.Args[0].(xpath.ContextItemExpr)

			return dot
		}
	}

	return false
}

func (s *documentStreamDispatch) usesChildPresencePatterns() bool {
	if s.validation != nil || s.ec.nonRollbackTry || len(s.childEnvelopes) != 0 || s.accum != nil && len(s.accum.names) != 0 {
		return false
	}

	sheet := s.ec.effectiveStylesheet()

	for _, group := range [][]*template{sheet.modeTemplates[s.mode], sheet.modeTemplates[modeAll]} {
		for _, rule := range group {
			if streamChildPresencePattern(rule.Match) || usesChildAttribute(rule.Body) {
				return true
			}
		}
	}

	return false
}

func (ec *execContext) canDispatchStreamedTextMode(sheet *Stylesheet, mode string) bool {
	def := ec.lookupModeDef(mode)
	if def == nil || def.OwnerPackage != nil ||
		(def.Typed != "" && def.Typed != "no") ||
		(def.UseAccumulators != nil && *def.UseAccumulators != "") {
		return false
	}

	use := streamModeUse{ancestorMetadata: true, withVariables: true, position: true, knownSize: true, nextTextMatch: true}

	for _, group := range [][]*template{sheet.modeTemplates[mode], sheet.modeTemplates[modeAll]} {
		for _, rule := range group {
			if streamModeOnlyDocument(rule.Match) || streamMapOnlyPattern(rule.Match) {
				continue
			}

			if !simpleStreamModeMatch(rule.Match) || rule.ContextItemAs != "" ||
				!streamModeRuleParameters(rule.Params, use) || !boundedStreamModeBody(rule.Body, use) {
				return false
			}
		}
	}

	return true
}

func (ec *execContext) canDispatchStreamedRecordMode(sheet *Stylesheet, mode string) bool {
	use := streamModeUse{
		mode: mode, defaultMode: sheet.defaultMode, localDispatch: true,
		position: true, knownSize: true,
	}

	return ec.streamRecordModeRules(sheet, mode, func(rule *template) bool {
		return boundedStreamModeBody(rule.Body, use)
	})
}

func (ec *execContext) streamRecordModeRules(sheet *Stylesheet, mode string, allow func(*template) bool) bool {
	if def := ec.lookupModeDef(mode); def != nil {
		if def.OwnerPackage != nil || def.Typed != "" && def.Typed != "no" ||
			def.UseAccumulators != nil && *def.UseAccumulators != "" {
			return false
		}
	}

	for _, group := range [][]*template{sheet.modeTemplates[mode], sheet.modeTemplates[modeAll]} {
		for _, rule := range group {
			if streamModeOnlyDocument(rule.Match) || streamMapOnlyPattern(rule.Match) {
				continue
			}

			if !simpleStreamModeMatch(rule.Match) || rule.As != "" || rule.ContextItemAs != "" ||
				len(rule.Params) != 0 || !allow(rule) {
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

func (ec *execContext) withDocumentStream(ctx context.Context, options xdm.ParseOptions, input io.Reader, limit int64, doc *xdm.Document, original, mode string, accum *rootStreamAccumulators, validation *streamedDocumentValidation, sourceDocument bool, dispatch func() error) (bool, error) {
	records := tree.RecordOptions{Limits: options.Limits, MaxInputBytes: limit, ResolveXMLBase: xdm.BuildURI}

	if accum == nil && len(ec.effectiveAccumulators()) != 0 {
		ungranted := newRootStreamAccumulators(ec.effectiveStylesheet(), nil)
		accum = &ungranted
	}

	state := &documentStreamDispatch{ec: ec, ctx: ctx, document: doc, options: options, original: original, mode: mode, accum: accum}

	state.validation = validation
	state.sourceDocument = sourceDocument

	if validation == nil && (accum == nil || len(accum.names) == 0) {
		state.childEnvelopes = ec.forkChildEnvelopes(mode)
	}

	state.recordCopies = state.planRecordCopies()
	state.independentTunnel.plan = ec.planIndependentStreamTunnel(ec.effectiveStylesheet(), mode, sourceDocument, validation != nil)
	state.matchChildPresence = state.usesChildPresencePatterns()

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

	next, stop := iter.Pull2(streamDocumentEvents(ctx, input, options, records, childEnvelope, validation))
	state.next = next

	defer stop()

	saved := ec.documentStream

	ec.documentStream = state
	defer func() { ec.documentStream = saved }()

	if err := dispatch(); err != nil {
		return state.finishAfterDispatchError(err)
	}

	err := state.finish()

	return err == nil, err
}

func (s *documentStreamDispatch) finishAfterDispatchError(err error) (bool, error) {
	if s.sourceDocument && s.ec.nonRollbackTry || s.inputFailed || preserveControlFailure(s.ctx, err) != nil {
		return !s.sourceDocument && s.readDocumentElement, err
	}

	if s.sourceDocument {
		// An ordinary source-document finishes parsing and validation
		// before entering templates. Keep that error priority.
		if sourceErr := s.finish(); sourceErr != nil {
			return false, sourceErr
		}

		return true, err
	}

	// A failed template may leave the current record open. Drain
	// the parser without running further template or accumulator code.
	for {
		_, ok, readErr := s.readEvent()
		if readErr != nil {
			return false, readErr
		}

		if !ok {
			return true, err
		}
	}
}

// A one-step element selection can dispatch on the root shell without grounding
// the entire document element, including when its rule consumes a grouping.
func (ec *execContext) streamedRootSelection(plan *sourceStreamPlan, sourceDocument bool) *tree.RecordStep {
	if plan.apply == nil || plan.applyCopy || plan.applyProjection || plan.requireItems || len(plan.predicates) != 0 || len(plan.path) != 1 {
		return nil
	}

	step := &plan.path[0]
	if step.Descendants || step.Position > 1 || !ec.canDispatchStreamedDocument(plan.apply, false, sourceDocument) {
		return nil
	}

	return step
}

func (ec *execContext) dispatchStreamedDocument(ctx context.Context, apply *applyTemplatesInst, root *tree.RecordStep) error {
	if root != nil {
		return ec.applyStreamEnvelopeChildren(ctx, apply, root, nil)
	}

	return ec.execApplyTemplates(ctx, apply, nil)
}

func (ec *execContext) executeDocumentStreamMode(ctx context.Context, apply *applyTemplatesInst, root *tree.RecordStep, options xdm.ParseOptions, input io.Reader, reader io.Closer, original, resolved string, validated bool) error {
	doc := newStreamedDocument(resolved)

	defer ec.restoreExecutionFocus(ec.captureExecutionFocus())
	defer ec.pushDeclarationBaseURI(apply.StaticBaseURI)()

	saved := ec.sourceDoc

	ec.sourceDoc = doc
	defer func() { ec.sourceDoc = saved }()

	ec.setIterateContext(xdm.NodeItem{Node: doc}, 1)
	ec.size = 1

	var validation *streamedDocumentValidation
	if validated {
		validation = newStreamedDocumentValidation(ctx, ec.effectiveStylesheet())
	}

	completed, err := ec.withDocumentStream(ctx, options, input, int64(options.Limits.MaxBytes), doc, original, ec.streamDispatchMode(apply.Mode), nil, validation, true, func() error {
		return ec.dispatchStreamedDocument(ctx, apply, root)
	})

	if completed || validation != nil && validation.failed {
		markCompletedSourceStream(ctx)
	}

	return errors.Join(err, reader.Close(), ctx.Err())
}

func streamPropertyComment(body []instruction) bool {
	if len(body) != 1 {
		return false
	}

	text, ok := body[0].(*literalTextInst)
	if !ok || text.TVT == nil {
		return false
	}

	for _, part := range text.TVT.parts {
		if part.expr == nil {
			continue
		}

		call, ok := forkFunctionCall(part.expr.AST())

		name, builtin := part.expr.StreamingFunction(call)
		if !ok || !builtin || name != "system-property" || len(call.Args) != 1 {
			return false
		}

		if _, ok := call.Args[0].(xpath.LiteralExpr); !ok {
			return false
		}
	}

	return true
}

func streamContextPattern(p *pattern) bool {
	if p == nil || len(p.Alternatives) != 1 {
		return false
	}

	_, ok := p.Alternatives[0].expr.(xpath.ContextItemExpr)

	return ok
}

func streamAttributeRule(p *pattern) bool {
	if p == nil || len(p.Alternatives) != 1 {
		return false
	}

	path := outputPath(p.Alternatives[0].expr)

	return !path.Absolute && len(path.Steps) == 2 && path.Steps[0].Axis == xpath.AxisChild && path.Steps[1].Axis == xpath.AxisAttribute && len(path.Steps[0].Predicates)+len(path.Steps[1].Predicates) == 0
}

func boundText(a *avt) bool {
	for _, part := range a.parts {
		if part.expr == nil {
			continue
		}

		test, ok := part.expr.AST().(xpath.InstanceOfExpr)
		if !ok {
			return false
		}

		filter, ok := test.Expr.(xpath.FilterExpr)
		if !ok || len(filter.Predicates) != 1 || streamPositiveInt(filter.Predicates[0]) == 0 {
			return false
		}

		path, ok := filter.Expr.(xpath.PathExpr)
		if !ok || path.Path == nil || !boundedStreamModePath(*path.Path, streamModeUse{}) {
			return false
		}

		if _, ok := path.Filter.(xpath.VariableExpr); !ok {
			return false
		}
	}

	return true
}

// A focus-independent predicate inspecting only names and attributes
// can be matched on the root shell and on records with ancestor shells.
func metadataPattern(p *pattern) bool {
	if p == nil || p.compat || len(p.predicates) == 0 {
		return false
	}

	for _, a := range p.Alternatives {
		path := outputPath(a.expr)
		if path.Absolute || len(path.Steps) != 1 || path.Steps[0].Axis != xpath.AxisChild {
			return false
		}

		if _, ok := path.Steps[0].NodeTest.(xdm.NameTest); !ok {
			return false
		}
	}

	for _, pred := range p.predicates {
		if !pred.focusFree || !metadataPredicate(pred.compiled) {
			return false
		}
	}

	return true
}

func metadataPredicate(e *xpath.Expression) bool {
	if e == nil {
		return false
	}

	valid := true

	xpath.WalkExpr(e.AST(), func(n xpath.Expr) bool {
		if !valid {
			return false
		}

		switch v := n.(type) {
		case xpath.LocationPath:
			valid = !v.Absolute
			for _, s := range v.Steps {
				switch s.Axis {
				case xpath.AxisParent, xpath.AxisAncestor, xpath.AxisAttribute, xpath.AxisSelf:
				default:
					valid = false
				}
			}
		case xpath.FunctionCall:
			name, builtin := e.StreamingFunction(v)
			valid = builtin && (name == lexicon.FnCurrent || name == streamFnNamespaceURI || name == streamFnNodeName || name == streamFnLocalName)
		case xpath.FilterExpr, xpath.PathExpr, xpath.PathStepExpr, xpath.ContextItemExpr, xpath.LiteralExpr, xpath.BinaryExpr:
		default:
			valid = false
		}

		return valid
	})

	return valid
}
