package xslt

import (
	"context"
	"errors"
	"io"

	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/transform/xdm"
	"github.com/skarm/xmlsec/internal/transform/xpath"
	"github.com/skarm/xmlsec/internal/tree"
)

type streamConstructorProjection struct {
	expression *xpath.Expression
	condition  *xpath.Expression
	whenTrue   streamProjectionBranch
	whenFalse  streamProjectionBranch
	presence   *streamProjectionPresence
}

type streamProjectionPresence struct {
	path      []tree.RecordStep
	whenTrue  *xpath.Expression
	whenFalse *xpath.Expression
	aggregate string
	invert    bool
}

type streamProjectionBranch struct {
	path         []tree.RecordStep
	mapRight     *xpath.Expression
	filter       *xpath.Expression
	siblingFocus bool
	comparison   *streamProjectionComparison
	quantifier   *streamProjectionQuantifier
	set          *streamProjectionSet
	copiedSet    *xpath.Expression
	disjointSet  *streamProjectionDisjointSet
	aggregate    string
	copyNodes    bool
	explicitCopy bool
}

type streamProjectionUse uint8

const (
	streamProjectionValueOf streamProjectionUse = iota
	streamProjectionCopyOf
	streamProjectionSequence
	streamProjectionConstructedContent
)

func planStreamConstructorProjection(expr *xpath.Expression, use streamProjectionUse) *streamConstructorProjection {
	plan := &streamConstructorProjection{expression: expr}
	selection := expr.AST()

	operation := streamProjectionAggregate(expr, selection)
	if operation != "" {
		call, _ := forkFunctionCall(selection)
		selection = call.Args[0]
	}

	if conditional, ok := selection.(xpath.IfExpr); ok {
		condition, err := expr.CompileFragment(conditional.Cond)
		if err != nil {
			return nil
		}

		if !independentConstructorExpression(condition) {
			plan.presence = planProjectionPresence(expr, conditional, operation)
			if plan.presence == nil {
				return nil
			}

			return plan
		}

		plan.condition = condition

		if !plan.whenTrue.plan(expr, conditional.Then, operation, use) ||
			!plan.whenFalse.plan(expr, conditional.Else, operation, use) {
			return nil
		}
	} else if !plan.whenTrue.plan(expr, selection, operation, use) {
		return nil
	}

	return plan
}

func planProjectionPresence(expr *xpath.Expression, conditional xpath.IfExpr, aggregate string) *streamProjectionPresence {
	selection := conditional.Cond
	invert := false

	if call, ok := forkFunctionCall(selection); ok {
		name, builtin := expr.StreamingFunction(call)
		if !builtin || len(call.Args) != 1 || name != sourceAggregateExists && name != sourceAggregateEmpty {
			return nil
		}

		selection, invert = call.Args[0], name == sourceAggregateEmpty
	}

	path, ok := expr.StreamingCountPath(selection)
	if !ok {
		return nil
	}

	whenTrue := compileStreamProjectionGroundedArm(expr, conditional.Then)
	whenFalse := compileStreamProjectionGroundedArm(expr, conditional.Else)

	if whenTrue == nil || whenFalse == nil {
		return nil
	}

	return &streamProjectionPresence{
		path: path, whenTrue: whenTrue, whenFalse: whenFalse, aggregate: aggregate, invert: invert,
	}
}

func compileStreamProjectionGroundedArm(expr *xpath.Expression, arm xpath.Expr) *xpath.Expression {
	valid := true

	xpath.WalkExpr(arm, func(node xpath.Expr) bool {
		switch node.(type) {
		case xpath.LiteralExpr, xpath.VariableExpr, xpath.SequenceExpr, xpath.UnaryExpr:
			return valid
		default:
			valid = false

			return false
		}
	})

	if !valid {
		return nil
	}

	fragment, err := expr.CompileFragment(arm)
	if err != nil {
		return nil
	}

	return fragment
}

func streamProjectionAggregate(expr *xpath.Expression, syntax xpath.Expr) string {
	call, ok := forkFunctionCall(syntax)
	if !ok || len(call.Args) != 1 {
		return ""
	}

	name, builtin := expr.StreamingFunction(call)
	if builtin {
		switch name {
		case sourceAggregateCount, sourceAggregateEmpty, sourceAggregateExists, sourceAggregateSum, sourceAggregateAverage:
			return name
		}
	}

	return ""
}

func (p *streamProjectionBranch) plan(expr *xpath.Expression, selection xpath.Expr, aggregate string, use streamProjectionUse) bool {
	copyNodes := use == streamProjectionCopyOf || use == streamProjectionConstructedContent

	if empty, ok := selection.(xpath.SequenceExpr); ok && len(empty.Items) == 0 {
		p.aggregate = aggregate

		return true
	}

	if aggregate != "" {
		if p.planSet(expr, selection, aggregate, false) || p.planCopiedSet(expr, selection, aggregate) {
			return true
		}

		if streamHeaderAggregate(aggregate) && p.planDisjointSet(expr, selection, aggregate) {
			return true
		}

		path, ok := expr.StreamingCountPath(selection)
		if !ok || path[0].Descendants && len(path) != 1 && !streamHeaderAggregate(aggregate) {
			return false
		}

		p.aggregate, p.path = aggregate, path

		return true
	}

	if operation := streamProjectionAggregate(expr, selection); operation != "" {
		call, _ := forkFunctionCall(selection)

		return p.plan(expr, call.Args[0], operation, use)
	}

	if use != streamProjectionSequence && p.planSet(expr, selection, "", copyNodes) {
		return true
	}

	if p.planCopiedSet(expr, selection, "") {
		return true
	}

	if comparison, ok := selection.(xpath.BinaryExpr); ok {
		return p.planComparison(expr, comparison)
	}

	if quantified, ok := selection.(xpath.QuantifiedExpr); ok {
		return p.planQuantifier(expr, quantified)
	}

	if mapping, ok := selection.(xpath.SimpleMapExpr); ok {
		return p.planMap(expr, mapping, use)
	}

	if filter, ok := selection.(xpath.FilterExpr); ok {
		return use != streamProjectionSequence && p.planFilter(expr, filter, copyNodes)
	}

	if call, ok := forkFunctionCall(selection); ok {
		return p.planFunction(expr, call, use)
	}

	if use != streamProjectionSequence && p.planNodes(expr, selection, copyNodes) {
		return true
	}

	return (use == streamProjectionValueOf || use == streamProjectionConstructedContent) &&
		p.planContentPath(expr, selection, use == streamProjectionConstructedContent)
}

func (p *streamProjectionBranch) planContentPath(expr *xpath.Expression, selection xpath.Expr, copyNodes bool) bool {
	path, filter, local, ok := planStreamComparisonOperand(expr, selection)
	if !ok {
		return false
	}

	if _, direct := local.(xpath.ContextItemExpr); !direct {
		if path[0].Descendants {
			return false
		}

		suffix, err := expr.CompileFragment(local)
		if err != nil {
			return false
		}

		focus := xpath.StreamClass{Kinds: xpath.StreamElement}

		class := suffix.ClassifyStream(xpath.StreamContext{Focus: focus, Current: focus})
		if class.Unknown || class.Kinds != xpath.StreamElement || !streamProjectionLocalExpression(suffix) {
			return false
		}

		p.mapRight = suffix

		// Atomize only elements. Simple content merges adjacent text nodes
		// before atomization, which requires seeing the original sequence.
		if !copyNodes {
			atomized, err := expr.CompileFragment(xpath.FunctionCall{
				Name: "Q{" + xpath.NSFn + "}" + fnNameData,
				Args: []xpath.Expr{local},
			})
			if err != nil || !streamProjectionLocalExpression(atomized) {
				return false
			}

			p.mapRight = atomized
		}
	}

	p.path, p.filter, p.siblingFocus, p.copyNodes = path, filter, filter != nil, copyNodes

	return true
}

func (p *streamProjectionBranch) planNodes(expr *xpath.Expression, selection xpath.Expr, copyNodes bool) bool {
	path, ok := expr.StreamingChildPath(selection)
	if ok {
		p.path, p.copyNodes = path, copyNodes
	}

	return ok
}

func (p *streamProjectionBranch) planFunction(expr *xpath.Expression, call xpath.FunctionCall, use streamProjectionUse) bool {
	name, builtin := expr.StreamingFunction(call)
	if !builtin || len(call.Args) != 1 {
		return false
	}

	switch name {
	case fnNameData:
		return p.planNodes(expr, call.Args[0], false) ||
			p.planSet(expr, call.Args[0], "", false) ||
			p.planCopiedSet(expr, call.Args[0], fnNameData)
	case lexicon.FnCopyOf:
		if use == streamProjectionValueOf || !p.planNodes(expr, call.Args[0], true) {
			return false
		}

		p.explicitCopy = true

		return true
	default:
		return false
	}
}

func (p *streamProjectionBranch) planMap(expr *xpath.Expression, mapping xpath.SimpleMapExpr, use streamProjectionUse) bool {
	right, err := expr.CompileFragment(mapping.Right)
	if err != nil || !streamProjectionLocalExpression(right) {
		return false
	}

	atomic := streamGroupSequenceAtomic(right)
	if !atomic && (use != streamProjectionCopyOf || !streamProjectionMapNodeResult(right)) {
		return false
	}

	if !p.planNodes(expr, mapping.Left, !atomic) {
		return false
	}

	p.mapRight = right

	return true
}

func streamProjectionMapNodeResult(expr *xpath.Expression) bool {
	focus := xpath.StreamClass{Kinds: xpath.StreamElement}
	result := expr.ClassifyStream(xpath.StreamContext{Focus: focus, Current: focus})
	allowed := xpath.StreamNodes | xpath.StreamAtomic | xpath.StreamNumeric

	return !result.Unknown && result.Kinds&xpath.StreamNodes != 0 && result.Kinds&^allowed == 0
}

func (p *streamProjectionBranch) planFilter(expr *xpath.Expression, filter xpath.FilterExpr, allowNodes bool) bool {
	if len(filter.Predicates) != 1 {
		return false
	}

	predicate, err := expr.CompileFragment(filter.Predicates[0])
	if err != nil || !streamProjectionLocalExpression(predicate) ||
		!streamGroupSequencePosture(predicate, xpath.StreamAtomic) || !p.planNodes(expr, filter.Expr, allowNodes) {
		return false
	}

	p.filter = predicate

	return true
}

func streamProjectionLocalExpression(expr *xpath.Expression) bool {
	return boundedStreamProjectionExpression(expr, streamModeUse{position: true, withVariables: true})
}

func boundedStreamProjectionExpression(expr *xpath.Expression, use streamModeUse) bool {
	if !boundedStreamModeXPath(expr, use) {
		return false
	}

	for _, ref := range expr.StaticReferences(nil).FunctionNames {
		// current() refers to the document at entry to the select expression.
		// copy-of() would need the source's accumulator grant.
		if ref.URI == xpath.NSFn && (ref.Name == lexicon.FnCurrent || ref.Name == lexicon.FnCopyOf) {
			return false
		}
	}

	return true
}

func (p *streamConstructorProjection) copiesNodes() bool {
	return p.whenTrue.copyNodes || p.whenFalse.copyNodes
}

func (ec *execContext) executeStreamConstructorProjection(ctx context.Context, body []instruction, plan *streamConstructorProjection, doc *xdm.Document, options xdm.ParseOptions, input io.Reader, reader io.Closer, records tree.RecordOptions, original string) error {
	defer ec.pushStreamConstructorFocus(doc)()

	records.ResolveXMLBase = xdm.BuildURI

	value, readErr := ec.readStreamProjectionValue(ctx, options, input, records, doc, plan, original)
	if err := errors.Join(readErr, reader.Close(), ctx.Err()); err != nil {
		return err
	}

	defer ec.pushStreamConstructorProjection(plan.expression, value)()

	markCompletedSourceStream(ctx)

	return ec.executeSequenceConstructor(ctx, body)
}

func (ec *execContext) readStreamProjectionValue(ctx context.Context, options xdm.ParseOptions, input io.Reader, records tree.RecordOptions, doc *xdm.Document, plan *streamConstructorProjection, original string) (streamForkValue, error) {
	if plan.presence != nil {
		return ec.readStreamProjectionPresence(ctx, options, input, records, doc, plan.presence, original)
	}

	branch, conditionErr := ec.selectStreamProjectionBranch(ctx, plan, doc)
	if failure := preserveControlFailure(ctx, conditionErr); failure != nil {
		return streamForkValue{}, failure
	}

	value := streamForkValue{err: conditionErr}
	readErr := ec.readStreamConstructorProjection(ctx, options, input, records, branch, &value, original)

	return value, readErr
}

func (ec *execContext) readStreamProjectionPresence(ctx context.Context, options xdm.ParseOptions, input io.Reader, records tree.RecordOptions, doc *xdm.Document, plan *streamProjectionPresence, original string) (streamForkValue, error) {
	count, err := readStreamRecords(ctx, options, input, records, plan.path, true, original, nil)
	if err != nil {
		return streamForkValue{}, err
	}

	if err := xpath.Charge(ctx, count); err != nil {
		return streamForkValue{}, err
	}

	arm := plan.whenFalse
	if (count != 0) != plan.invert {
		arm = plan.whenTrue
	}

	result, err := ec.evalXPath(ctx, arm, doc)
	if err != nil {
		return streamForkValue{err: err}, preserveControlFailure(ctx, err)
	}

	seq := result.Sequence()
	if plan.aggregate != "" {
		seq, err = xpath.HostBuiltin(ec.stylesheet.xpathVersion(), plan.aggregate).Call(ctx, []xdm.Sequence{seq})
	}

	return streamForkValue{sequence: seq, err: err}, preserveControlFailure(ctx, err)
}

func (ec *execContext) selectStreamProjectionBranch(ctx context.Context, plan *streamConstructorProjection, doc *xdm.Document) (streamProjectionBranch, error) {
	if plan.condition == nil {
		return plan.whenTrue, nil
	}

	condition, err := ec.evalXPathEBV(ctx, plan.condition, doc)
	if err != nil {
		return streamProjectionBranch{}, err
	}

	if condition {
		return plan.whenTrue, nil
	}

	return plan.whenFalse, nil
}

func (ec *execContext) readStreamConstructorProjection(ctx context.Context, options xdm.ParseOptions, input io.Reader, records tree.RecordOptions, branch streamProjectionBranch, result *streamForkValue, original string) error {
	if branch.set != nil {
		return ec.readStreamSet(ctx, options, input, records, branch, result, original)
	}

	if branch.disjointSet != nil {
		return ec.readStreamDisjointSet(ctx, options, input, records, branch, result, original)
	}

	if len(branch.path) == 0 || streamHeaderAggregate(branch.aggregate) {
		return readStreamProjectionHeaders(ctx, options, input, records, branch, result, original)
	}

	state := streamProjectionOutput{aggregate: newStreamAggregate(branch.aggregate)}
	records.TrackPosition = branch.siblingFocus
	records.StopSelection = state.settled

	_, err := readStreamRecords(ctx, options, input, records, branch.path, false, original, func(snapshot *tree.Document) error {
		node, err := ec.wrapStreamProjectionRecord(ctx, options, snapshot)
		if err != nil {
			return err
		}

		state.recordPosition = tree.RecordPosition(snapshot)

		visit := func(record xdm.Node) error {
			return ec.collectStreamProjection(ctx, branch, &state, record)
		}
		if branch.path[0].Descendants {
			return walkSelectedRecords(ctx, node, branch.path[0], visit)
		}

		return visit(node)
	})

	if err == nil && state.err == nil && branch.comparison != nil {
		return ec.finishStreamProjectionComparison(ctx, state, branch.comparison, result)
	}

	if err == nil && state.err == nil && branch.quantifier != nil {
		result.sequence = xdm.SingleBoolean(state.matched == branch.quantifier.some)

		return nil
	}

	if err == nil && state.err == nil && branch.copiedSet != nil {
		return ec.finishStreamCopiedSet(ctx, branch.copiedSet, state.values, result)
	}

	result.sequence, result.err = state.result(), state.err

	return err
}

func (ec *execContext) wrapStreamProjectionRecord(ctx context.Context, options xdm.ParseOptions, snapshot *tree.Document) (xdm.Node, error) {
	node, err := ec.wrapStreamRecord(ctx, options, snapshot)
	if err != nil {
		return nil, err
	}

	doc := node.OwnerDocument()
	xdm.SetNodeBaseURI(doc, tree.BaseURI(snapshot))
	doc.SetURL(options.BaseURI)

	return node, nil
}

func streamHeaderAggregate(name string) bool {
	switch name {
	case sourceAggregateCount, sourceAggregateExists, sourceAggregateEmpty:
		return true
	default:
		return false
	}
}

func readStreamProjectionHeaders(ctx context.Context, options xdm.ParseOptions, input io.Reader, records tree.RecordOptions, branch streamProjectionBranch, result *streamForkValue, original string) error {
	path := branch.path
	if len(path) == 0 {
		path = []tree.RecordStep{{AnyLocal: true, AnyNamespace: true}}
	}

	count, err := readStreamRecords(ctx, options, input, records, path, true, original, nil)
	if err != nil {
		return err
	}

	if len(branch.path) == 0 {
		count = 0
	}

	aggregate := streamAggregate{operation: branch.aggregate, count: count}
	result.sequence = aggregate.aggregateResult()

	return xpath.Charge(ctx, count)
}

type streamProjectionOutput struct {
	aggregate      streamAggregate
	values         xdm.ItemSlice
	position       int
	recordPosition int
	err            error
	matched        bool
	compared       bool
}

func (s *streamProjectionOutput) result() xdm.Sequence {
	if s.aggregate.operation != "" {
		return s.aggregate.aggregateResult()
	}

	return s.values
}

func (s *streamProjectionOutput) settled() bool {
	return s.matched || s.err != nil
}

func (ec *execContext) collectStreamProjection(ctx context.Context, branch streamProjectionBranch, state *streamProjectionOutput, node xdm.Node) error {
	if state.settled() {
		return nil
	}

	if err := xpath.Charge(ctx, 1); err != nil {
		return err
	}

	state.position++

	err := ec.evaluateStreamProjectionRecord(ctx, branch, state, node)
	if failure := preserveControlFailure(ctx, err); failure != nil {
		return failure
	}

	if err != nil {
		// Validate the rest of the input before replaying the dynamic error
		// at the XPath expression inside the result constructor.
		state.err, state.values = err, nil
	}

	return nil
}

func (ec *execContext) evaluateStreamProjectionRecord(ctx context.Context, branch streamProjectionBranch, state *streamProjectionOutput, node xdm.Node) error {
	if branch.aggregate != "" {
		state.aggregate.count++

		return state.aggregate.addAggregate(ctx, node)
	}

	defer ec.restoreExecutionFocus(ec.captureExecutionFocus())
	defer ec.forkRecordOrder()()

	document := ec.contextNode

	position := state.position
	if branch.siblingFocus {
		position = state.recordPosition
	}

	ec.setIterateContext(xdm.NodeItem{Node: node}, position)
	ec.size = 0 // The population size is unavailable. The planner excludes last().

	if branch.filter != nil {
		keep, err := ec.evalXPathEBV(ctx, branch.filter, node)
		if err != nil || !keep {
			return err
		}
	}

	if branch.comparison != nil {
		matched, err := ec.evalXPathEBV(ctx, branch.comparison.record, node)
		state.matched, state.compared = matched, true

		return err
	}

	if branch.quantifier != nil {
		decisive, err := ec.evaluateStreamQuantifier(ctx, branch.quantifier, node, document)
		state.matched = decisive

		return err
	}

	switch {
	case branch.mapRight != nil:
		value, err := ec.evalXPath(ctx, branch.mapRight, node)
		if err != nil {
			return err
		}

		return ec.appendStreamProjectionItems(ctx, branch, state, value.Sequence())
	case branch.copyNodes:
		return ec.appendStreamProjectionItems(ctx, branch, state, xdm.ItemSlice{xdm.NodeItem{Node: node}})
	default:
		return ec.appendStreamProjectionItems(ctx, branch, state, xdm.ItemSlice{xdm.AtomicValue{TypeName: xdm.TypeUntypedAtomic, Value: xdm.StringValue(node)}})
	}
}

func (ec *execContext) appendStreamProjectionItems(ctx context.Context, branch streamProjectionBranch, state *streamProjectionOutput, seq xdm.Sequence) error {
	for item := range xdm.SequenceItems(seq) {
		if member, ok := item.(xdm.NodeItem); ok && branch.copyNodes {
			copied, err := ec.copyFunctionNode(ctx, member.Node)
			if err != nil {
				return err
			}

			if !branch.explicitCopy {
				preserveStreamProjectionBase(member.Node, copied)
			}

			item = xdm.NodeItem{Node: copied}
		} else if err := chargeForkAtomics(ctx, xdm.ItemSlice{item}); err != nil {
			return err
		}

		state.values = append(state.values, item)
	}

	return nil
}

func preserveStreamProjectionBase(source, copied xdm.Node) {
	switch node := copied.(type) {
	case *xdm.Element:
		if _, own := node.GetAttributeNS(lexicon.AttrBase, lexicon.NamespaceXML); own {
			return
		}
	case *xdm.ProcessingInstruction:
	default:
		return
	}

	xdm.SetNodeBaseURI(copied, xpath.NodeBaseURI(source))
}
