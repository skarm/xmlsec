package xslt

import (
	"context"
	"io"
	"math"

	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/transform/xdm"
	"github.com/skarm/xmlsec/internal/transform/xpath"
	"github.com/skarm/xmlsec/internal/tree"
)

type streamForkValue struct {
	sequence     xdm.Sequence
	applies      []streamIterationApply
	err          error
	continuation *xpath.Expression
}

type streamForkOutput struct {
	instructions map[instruction]streamForkValue
	expressions  map[*xpath.Expression]streamForkValue
	guard        streamConstructorGuard
}

func (ec *execContext) hasForkExpression(expr *xpath.Expression) bool {
	if ec.forkOutput == nil {
		return false
	}

	_, ok := ec.forkOutput.expressions[expr]

	return ok
}

type streamForkBranch struct {
	plan      streamForkInput
	output    *outputFrame
	iteration *streamIteration
	copies    xdm.ItemSlice
	arguments streamedModeArguments
	streamAggregate
	seen int
	err  error
}

// All branches subscribe to the same parser. An enclosing selected subtree
// can also contain records selected by other branches. Those records are
// visited in document order without reopening or reparsing the input.
func (ec *execContext) readStreamFork(ctx context.Context, plan *documentSelection, options xdm.ParseOptions, input io.Reader, records tree.RecordOptions) error {
	branches, err := ec.openStreamFork(ctx, plan.fork)
	if err != nil {
		return err
	}

	var path []tree.Name

	pop := func() { path = path[:len(path)-1] }
	hooks := tree.NestedRecordHooks{
		Start: func(name tree.Name, _ []tree.Attribute) (bool, error) {
			path = append(path, name)

			if err := xpath.Charge(ctx, max(1, len(branches))); err != nil {
				return false, err
			}

			if forkNeedsRecord(branches, path) {
				return true, nil
			}

			for i := range branches {
				branch := &branches[i]
				if branch.err == nil && forkPathMatches(branch.plan.path, path) {
					branch.count++
				}
			}

			return false, nil
		},
		Text: func(bool) error { return nil },
		End: func() error {
			pop()

			return nil
		},
	}

	var processingErr error

	err = options.ReadNestedRecords(ctx, input, records, hooks, func(snapshot *tree.Document) error {
		defer pop()

		node, err := ec.wrapStreamRecord(ctx, options, snapshot)
		if err != nil {
			processingErr = err

			return err
		}

		doc := node.OwnerDocument()
		xdm.SetNodeBaseURI(doc, tree.BaseURI(snapshot))
		doc.SetURL(options.BaseURI)

		defer ec.forkRecordOrder()()

		processingErr = ec.sendStreamForkRecord(ctx, branches, node, path, nil)

		return processingErr
	})
	if err != nil {
		if processingErr != nil {
			return processingErr
		}

		if failure := preserveControlFailure(ctx, err); failure != nil {
			return failure
		}

		return documentParsingError(plan.label, err)
	}

	plan.completed = true

	return ec.finishStreamFork(ctx, plan.fork, branches)
}

func (ec *execContext) forkRecordOrder() func() {
	order := ec.docOrderCache

	ec.docOrderCache = xpath.NewDocOrderCache()

	return func() { ec.docOrderCache = order }
}

func forkNeedsRecord(branches []streamForkBranch, path []tree.Name) bool {
	for i := range branches {
		branch := &branches[i]
		if branch.err == nil && !branch.plan.startTagOnly() && forkPathMatches(branch.plan.path, path) {
			return true
		}
	}

	return false
}

func forkPathMatches(steps []tree.RecordStep, path []tree.Name) bool {
	if len(steps) == 0 || len(path) < len(steps) {
		return false
	}

	offset := len(path) - len(steps)
	if offset != 0 && !steps[0].Descendants {
		return false
	}

	for i, step := range steps {
		if !streamStepMatches(step, path[offset+i]) {
			return false
		}
	}

	return true
}

func (ec *execContext) openStreamFork(ctx context.Context, plan *streamForkPlan) ([]streamForkBranch, error) {
	branches := make([]streamForkBranch, len(plan.inputs))
	for i, input := range plan.inputs {
		branch := &branches[i]
		branch.plan = input
		branch.streamAggregate = newStreamAggregate(input.aggregate)

		if input.inst == nil {
			continue
		}

		out, err := ec.newSequenceOutput()
		if err != nil {
			return nil, err
		}

		branch.output = out

		if iterate, ok := input.inst.(*iterateInst); ok {
			branch.iteration, branch.err = ec.newStreamIteration(ctx, iterate)
			if branch.err == nil && len(input.iterationMapApply) != 0 {
				branch.iteration.replay = &streamIterationReplay{permitted: input.iterationMapApply, output: out}
			}
		}

		if apply, ok := input.inst.(*applyTemplatesInst); ok {
			if !ec.forkModeStreamable(apply.Mode) {
				return nil, ErrSourceStreamingUnavailable
			}

			branch.arguments.regular, branch.arguments.tunnel, branch.err = ec.evaluateTemplateArguments(ctx, apply.Params)
		}
	}

	return branches, nil
}

func (ec *execContext) sendStreamForkRecord(ctx context.Context, branches []streamForkBranch, node xdm.Node, path []tree.Name, suppress []bool) error {
	if err := xpath.Charge(ctx, len(branches)); err != nil {
		return err
	}

	active := 0

	for i := range branches {
		branch := &branches[i]
		if branch.err != nil || len(suppress) != 0 && suppress[i] {
			continue
		}

		if forkPathMatches(branch.plan.path, path) {
			if err := ec.deliverForkItem(ctx, branch, node); err != nil {
				return err
			}

			if branch.plan.outermost {
				if len(suppress) == 0 {
					suppress = make([]bool, len(branches))
				}

				suppress[i] = true
				defer func() { suppress[i] = false }()

				continue
			}
		}

		if len(branch.plan.path) > len(path) || len(branch.plan.path) != 0 && branch.plan.path[0].Descendants {
			active++
		}
	}

	if active == 0 {
		return nil
	}

	for child := node.FirstChild(); child != nil; child = child.NextSibling() {
		if element, ok := child.(*xdm.Element); ok {
			name := tree.Name{Local: element.LocalName(), Space: element.URI()}
			if err := ec.sendStreamForkRecord(ctx, branches, child, append(path, name), suppress); err != nil {
				return err
			}
		}
	}

	return nil
}

func (ec *execContext) deliverForkItem(ctx context.Context, branch *streamForkBranch, node xdm.Node) error {
	if err := xpath.Charge(ctx, 1); err != nil {
		return err
	}

	before := 0
	if branch.output != nil {
		before = len(branch.output.pendingItems)
	}

	err := ec.consumeForkItem(ctx, branch, node)
	if err != nil {
		if failure := preserveControlFailure(ctx, err); failure != nil {
			return failure
		}

		// Commit branch results in declaration order. Deliver errors to the
		// original instruction, so local and surrounding xsl:try can catch them.
		branch.err = err
	}

	if branch.output != nil {
		return chargeForkAtomics(ctx, branch.output.pendingItems[before:])
	}

	return nil
}

func chargeForkAtomics(ctx context.Context, items xdm.ItemSlice) error {
	for _, item := range items {
		if atomic, ok := item.(xdm.AtomicValue); ok {
			if err := xpath.ChargeTreeNodes(ctx, 1); err != nil {
				return err
			}

			if text, ok := atomic.Value.(string); ok {
				if err := xpath.ChargeString(ctx, len(text)); err != nil {
					return err
				}
			}
		}
	}

	return nil
}

func (ec *execContext) consumeForkItem(ctx context.Context, branch *streamForkBranch, node xdm.Node) error {
	if filter := branch.plan.filter; filter != nil {
		keep, err := ec.evalXPathEBV(ctx, filter, node)
		if err != nil || !keep {
			return err
		}
	}

	branch.count++

	if branch.plan.aggregate != "" {
		return branch.addAggregate(ctx, node)
	}

	if branch.plan.expression != nil {
		copied, err := ec.copyFunctionNode(ctx, node)
		if err != nil {
			return err
		}

		branch.copies = append(branch.copies, xdm.NodeItem{Node: copied})

		return nil
	}

	defer ec.pushSequenceOutput(branch.output)()
	defer ec.restoreExecutionFocus(ec.captureExecutionFocus())

	switch inst := branch.plan.inst.(type) {
	case *copyOfInst:
		defer ec.pushDeclarationBaseURI(inst.StaticBaseURI)()

		return ec.execCopyOfNode(ctx, inst, node, inst.CopyNamespaces, ec.effectiveValidation(inst.Validation))
	case *forEachInst:
		return ec.executeStreamLoopItem(ctx, inst, node, branch.count)
	case *iterateInst:
		return ec.stepStreamIteration(ctx, branch.iteration, node)
	case *applyTemplatesInst:
		defer ec.pushDeclarationBaseURI(inst.StaticBaseURI)()

		if !branch.plan.checkedMode {
			defer ec.pushForkRecordDispatch()()
		}
		defer ec.pushTunnelArguments(branch.arguments.tunnel)()
		defer ec.leaveStreamedGroupingContext()()

		ec.size = 1
		ec.setIterateContext(xdm.NodeItem{Node: node}, branch.count)

		return ec.applyTemplates(ctx, node, inst.Mode, branch.arguments.regular)
	default:
		return ErrSourceStreamingUnavailable
	}
}

func (ec *execContext) forkModeStreamable(name string) bool {
	mode, restore := ec.pushMode(name)
	defer restore()

	def := ec.lookupModeDef(mode)

	return def != nil && def.Streamable && (def.Typed == "" || def.Typed == "no") && len(ec.effectiveAccumulators()) == 0
}

func (ec *execContext) pushForkRecordDispatch() func() {
	saved, savedScope := ec.streamRecordDispatch, ec.forkRecordDispatch

	ec.streamRecordDispatch, ec.forkRecordDispatch = make(map[string]bool), true

	return func() {
		ec.streamRecordDispatch, ec.forkRecordDispatch = saved, savedScope
	}
}

type streamAggregate struct {
	operation string
	count     int
	total     float64
	text      string
}

func newStreamAggregate(operation string) streamAggregate {
	return streamAggregate{operation: operation, total: math.Copysign(0, -1)}
}

func (b *streamAggregate) addAggregate(ctx context.Context, node xdm.Node) error {
	switch b.operation {
	case fnNameString, streamFnStartsWith:
		if b.count > 1 {
			return dynamicError("XPTY0004", "%s() requires at most one item", b.operation)
		}

		b.text = xdm.StringValue(node)

		return xpath.ChargeString(ctx, len(b.text))
	case sourceAggregateAverage, sourceAggregateSum, sourceAggregateMinimum, sourceAggregateMaximum:
		return b.addUntypedNumber(ctx, xdm.AtomicValue{TypeName: xdm.TypeUntypedAtomic, Value: xdm.StringValue(node)})
	}

	return nil
}

func (b *streamAggregate) addUntypedNumber(ctx context.Context, atomic xdm.AtomicValue) error {
	value, err := xpath.CastAtomicContext(ctx, atomic, xdm.TypeDouble)
	if err != nil {
		return err
	}

	number := value.ToFloat64()

	switch b.operation {
	case sourceAggregateMinimum:
		if b.count == 1 || number < b.total || math.IsNaN(number) {
			b.total = number
		}
	case sourceAggregateMaximum:
		if b.count == 1 || number > b.total || math.IsNaN(number) {
			b.total = number
		}
	default:
		b.total += number
	}

	return nil
}

func (b *streamAggregate) aggregateResult() xdm.Sequence {
	switch b.operation {
	case fnNameString:
		return xdm.SingleString(b.text)
	case sourceAggregateCount:
		return xdm.SingleInteger(int64(b.count))
	case sourceAggregateExists, lexicon.TypeBoolean:
		return xdm.SingleBoolean(b.count != 0)
	case sourceAggregateEmpty, streamFnNot:
		return xdm.SingleBoolean(b.count == 0)
	case sourceAggregateSum:
		if b.count == 0 {
			return xdm.SingleInteger(0)
		}

		return xdm.SingleDouble(b.total)
	case sourceAggregateAverage:
		if b.count != 0 {
			return xdm.SingleDouble(b.total / float64(b.count))
		}
	case sourceAggregateMinimum, sourceAggregateMaximum:
		if b.count != 0 {
			return xdm.SingleDouble(b.total)
		}
	}

	return nil
}

func (ec *execContext) finishStreamFork(ctx context.Context, plan *streamForkPlan, branches []streamForkBranch) error {
	values := &streamForkOutput{
		instructions: make(map[instruction]streamForkValue),
		expressions:  make(map[*xpath.Expression]streamForkValue),
	}

	for i := range branches {
		branch := &branches[i]
		value := streamForkValue{err: branch.err}

		if branch.plan.inst != nil {
			if branch.iteration != nil && value.err == nil {
				before := len(branch.output.pendingItems)
				restore := ec.pushSequenceOutput(branch.output)
				value.err = ec.finishStreamIteration(ctx, branch.iteration)

				restore()

				if err := chargeForkAtomics(ctx, branch.output.pendingItems[before:]); err != nil {
					return err
				}
			}

			value.sequence = branch.output.pendingItems
			if branch.iteration != nil && branch.iteration.replay != nil {
				value.applies = branch.iteration.replay.applies
			}

			values.instructions[branch.plan.inst] = value

			continue
		}

		if value.err == nil {
			if branch.plan.aggregate == "" {
				value.sequence = branch.copies
			} else {
				value.sequence = branch.aggregateResult()
			}

			if len(branch.plan.round) != 0 {
				args := append([]xdm.Sequence(nil), branch.plan.round...)
				args[0] = value.sequence
				value.sequence, value.err = xpath.HostBuiltin(ec.stylesheet.xpathVersion(), "round").Call(ctx, args)
			}
		}

		values.expressions[branch.plan.expression] = value
	}

	saved := ec.forkOutput

	ec.forkOutput = values
	defer func() { ec.forkOutput = saved }()

	return ec.execForkBranches(ctx, plan.inst)
}

func (s *documentStreamDispatch) runFork(ctx context.Context, inst *forkInst) error {
	plan := planStreamFork(inst, true)
	if s.ec.contextNode != s.envelope || plan == nil {
		return ErrSourceStreamingUnavailable
	}

	if err := consumeDocumentEvents(&s.envelopeConsumed); err != nil {
		return err
	}

	branches, err := s.ec.openStreamFork(ctx, plan)
	if err != nil {
		return err
	}

	for {
		event, ok, err := s.nextEvent()
		if err != nil {
			return err
		}

		if !ok || event.closed {
			return s.ec.finishStreamFork(ctx, plan, branches)
		}

		if err := s.sendForkChild(ctx, branches, event); err != nil {
			return err
		}
	}
}

func (s *documentStreamDispatch) sendForkChild(ctx context.Context, branches []streamForkBranch, event documentStreamEvent) error {
	node, err := s.wrapEvent(event, true)
	if err != nil || node == nil {
		return err
	}

	defer s.ec.forkRecordOrder()()

	return s.visitRecord(node, func() error { return s.deliverForkChild(ctx, branches, event, node) })
}

func (s *documentStreamDispatch) deliverForkChild(ctx context.Context, branches []streamForkBranch, event documentStreamEvent, node xdm.Node) error {
	for i := range branches {
		branch := &branches[i]
		if branch.err != nil || !branch.selectsForkChild(event) {
			continue
		}

		if err := s.ec.deliverForkItem(ctx, branch, node); err != nil {
			return err
		}
	}

	return nil
}

func (b *streamForkBranch) selectsForkChild(event documentStreamEvent) bool {
	if len(b.plan.path) == 0 {
		return true // Default xsl:apply-templates on the document element.
	}

	step := b.plan.path[0]
	if event.record == nil || !streamStepMatches(step, event.record.Root().Name()) {
		return false
	}

	b.seen++

	return step.Position == 0 || step.Position == b.seen
}
