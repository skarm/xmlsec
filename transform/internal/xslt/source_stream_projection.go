package xslt

import (
	"context"
	"errors"
	"io"
	"slices"

	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/transform/xdm"
	"github.com/skarm/xmlsec/internal/transform/xpath"
	"github.com/skarm/xmlsec/internal/tree"
)

type streamConstructorProjection struct {
	consumer     instruction
	related      map[*xpath.Expression]*xpath.Expression
	expression   *xpath.Expression
	continuation *xpath.Expression
	condition    *xpath.Expression
	whenTrue     streamProjectionBranch
	whenFalse    streamProjectionBranch
	presence     *streamProjectionPresence
	guard        *ifInst
}

type streamConstructorGuard struct {
	inst *ifInst
	keep bool
	err  error
}

type streamProjectionPresence struct {
	path      []tree.RecordStep
	whenTrue  *xpath.Expression
	whenFalse *xpath.Expression
	aggregate string
	invert    bool
}

type streamProjectionBranch struct {
	continuation    *xpath.Expression
	outermost       bool
	firstText       bool
	allText         bool
	path            []tree.RecordStep
	mapRight        *xpath.Expression
	filter          *xpath.Expression
	siblingFocus    bool
	comparison      *streamProjectionComparison
	quantifier      *streamProjectionQuantifier
	instance        *streamProjectionInstance
	set             *streamProjectionSet
	copiedSet       *xpath.Expression
	disjointSet     *streamProjectionDisjointSet
	aggregate       string
	window          streamProjectionWindow
	copyNodes       bool
	detachedMap     bool
	explicitCopy    bool
	keepAncestors   bool
	shallowMetadata bool
	requireItems    bool
	textSelection   *xpath.Expression
	ancestors       *streamAncestorProjection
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

	if operation == sourceAggregateCount || operation == sourceAggregateEmpty || operation == sourceAggregateExists || operation == lexicon.TypeBoolean || operation == streamFnNot {
		if mixed := planMixedBoolean(expr, selection); mixed != nil {
			return mixed
		}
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
		return planStreamProjectionContinuation(expr)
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
		case sourceAggregateCount, sourceAggregateEmpty, sourceAggregateExists,
			sourceAggregateSum, sourceAggregateAverage, sourceAggregateMinimum, sourceAggregateMaximum,
			lexicon.TypeBoolean, streamFnNot:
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

	if p.planNonEmptyPath(expr, selection, aggregate, use) {
		return true
	}

	if streamAncestorValueUse(use, aggregate) && p.planAncestorProjection(expr, selection, aggregate, nil) {
		return true
	}

	if aggregate != "" {
		return p.planAggregateSelection(expr, selection, aggregate)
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

	if instance, ok := selection.(xpath.InstanceOfExpr); ok {
		return p.planInstance(expr, instance)
	}

	if mapping, ok := selection.(xpath.SimpleMapExpr); ok {
		return p.planMap(expr, mapping, use)
	}

	if base, path := streamGroupPath(selection); path != nil {
		// A child path normalizes its node input into document order. Unlike
		// simple mapping, the insertion position cannot affect this result.
		if left, right, _, ok := streamSpliceOperands(expr, base); ok {
			base = xpath.UnionExpr{Left: left, Right: right}
		}

		if p.planSetChild(expr, base, *path, use) {
			return true
		}
	}

	if step, ok := selection.(xpath.PathStepExpr); ok {
		return p.planRecordValue(expr, step)
	}

	if filter, ok := selection.(xpath.FilterExpr); ok {
		return use != streamProjectionSequence && p.planFilter(expr, filter, copyNodes)
	}

	if call, ok := forkFunctionCall(selection); ok {
		return p.planWindow(expr, selection, use, "") || p.planFunction(expr, call, use)
	}

	if use != streamProjectionSequence && p.planNodes(expr, selection, copyNodes) {
		return true
	}

	return (use == streamProjectionValueOf || copyNodes) && p.planContentPath(expr, selection, copyNodes)
}

// For a plain node selection, the cardinality check only needs to know
// whether a record was matched. Escaping source nodes still require an
// explicit copy, which is handled by the grounded continuation planner.
func (p *streamProjectionBranch) planNonEmptyPath(expr *xpath.Expression, selection xpath.Expr, aggregate string, use streamProjectionUse) bool {
	if aggregate == "" && use == streamProjectionSequence {
		return false
	}

	operand := streamNonEmptyOperand(expr, selection)
	if operand == nil {
		return false
	}

	path, ok := streamProjectionElementPath(expr, operand, aggregate)
	if !ok {
		path, ok = expr.StreamingPositionalChildPath(operand)
	}

	if !ok {
		copyText := aggregate == "" && (use == streamProjectionCopyOf || use == streamProjectionConstructedContent)

		return (copyText || aggregate == sourceAggregateCount) && p.planNonEmptyText(expr, operand, aggregate, copyText)
	}

	p.path = path
	p.aggregate = aggregate
	p.requireItems = true
	p.copyNodes = aggregate == "" && use != streamProjectionValueOf

	return true
}

func (p *streamProjectionBranch) planNonEmptyText(expr *xpath.Expression, operand xpath.Expr, aggregate string, copyText bool) bool {
	if operand == nil {
		return false
	}

	path, text, ok := expr.StreamingTextProjection(operand)
	if !ok {
		return false
	}

	p.path, p.textSelection, p.aggregate = path, text, aggregate
	p.copyNodes, p.requireItems = copyText, true

	return true
}

func streamNonEmptyOperand(expr *xpath.Expression, selection xpath.Expr) xpath.Expr {
	call, ok := forkFunctionCall(selection)
	if !ok || len(call.Args) != 1 {
		return nil
	}

	if name, builtin := expr.StreamingFunction(call); builtin && name == streamFnOneOrMore {
		return call.Args[0]
	}

	return nil
}

func (p *streamProjectionBranch) planAggregateSelection(expr *xpath.Expression, selection xpath.Expr, aggregate string) bool {
	if p.planWindow(expr, selection, streamProjectionSequence, aggregate) ||
		p.planSet(expr, selection, aggregate, false) || p.planCopiedSet(expr, selection, aggregate) {
		return true
	}

	headers := streamHeaderAggregate(aggregate)
	if headers && p.planDisjointSet(expr, selection, aggregate) {
		return true
	}

	if path, ok := streamProjectionElementPath(expr, selection, aggregate); ok {
		p.aggregate, p.path = aggregate, path

		return true
	}

	if headers {
		path, filter, ok := planStreamComparisonPath(expr, selection)
		if !ok {
			return false
		}

		p.path, p.filter, p.siblingFocus, p.aggregate = path, filter, filter != nil, aggregate

		return true
	}

	if !p.planContentPath(expr, selection, false) && !p.planLeafProjection(expr, selection, true) {
		return false
	}

	p.aggregate = aggregate

	return true
}

func streamProjectionElementPath(expr *xpath.Expression, selection xpath.Expr, aggregate string) ([]tree.RecordStep, bool) {
	path, ok := expr.StreamingCountPath(selection)

	return path, ok && (!path[0].Descendants || len(path) == 1 || streamHeaderAggregate(aggregate))
}

// A terminal XPath step can compute an atomic sequence from each selected
// element. A guaranteed atomic result also excludes mixed node/atomic path
// results. The local expression may navigate within the complete record.
func (p *streamProjectionBranch) planRecordValue(expr *xpath.Expression, step xpath.PathStepExpr) bool {
	if step.DescOrSelf {
		return false
	}

	local, err := expr.CompileFragment(step.Right)
	if err != nil || !streamGroupSequenceAtomic(local) {
		return false
	}

	metadata := streamProjectionMetadata(local, local.AST())
	if !metadata && !boundedStreamProjectionExpression(local, streamModeUse{withVariables: true}) {
		return false
	}

	if !metadata && p.planSetProjection(expr, step.Left, "", false, local) {
		return true
	}

	path, filter, ok := planStreamComparisonPath(expr, step.Left)
	if !ok || metadata && path[0].Descendants {
		return false
	}

	p.path, p.filter, p.mapRight, p.siblingFocus = path, filter, local, filter != nil
	p.keepAncestors = metadata

	return true
}

func (p *streamProjectionBranch) planContentPath(expr *xpath.Expression, selection xpath.Expr, copyNodes bool) bool {
	if copyNodes && p.planLeafProjection(expr, selection, false) {
		return true
	}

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

func (p *streamProjectionBranch) planLeafProjection(expr *xpath.Expression, selection xpath.Expr, atomize bool) bool {
	parent, suffix, ok := expr.StreamingLeafProjection(selection)
	if !ok {
		return false
	}

	path, filter, ok := planStreamComparisonPath(parent, parent.AST())
	if !ok || path[0].Descendants {
		return false
	}

	if atomize {
		var err error

		suffix, err = expr.CompileFragment(xpath.FunctionCall{
			Name: "Q{" + xpath.NSFn + "}" + fnNameData,
			Args: []xpath.Expr{suffix.AST()},
		})
		if err != nil {
			return false
		}
	}

	if !boundedStreamProjectionExpression(suffix, streamModeUse{position: true, knownSize: true, withVariables: true}) {
		return false
	}

	p.path, p.filter, p.mapRight, p.siblingFocus, p.copyNodes = path, filter, suffix, filter != nil, !atomize

	return true
}

func (p *streamProjectionBranch) planNodes(expr *xpath.Expression, selection xpath.Expr, copyNodes bool) bool {
	if operand := streamNonEmptyOperand(expr, selection); operand != nil {
		path, ok := expr.StreamingPositionalChildPath(operand)
		p.path, p.copyNodes, p.requireItems = path, copyNodes, ok

		return ok
	}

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
			p.planLeafProjection(expr, call.Args[0], true) ||
			p.planSet(expr, call.Args[0], "", false) ||
			p.planCopiedSet(expr, call.Args[0], fnNameData)
	case lexicon.FnCopyOf:
		if use == streamProjectionValueOf || !p.planContentPath(expr, call.Args[0], true) {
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
	if err != nil {
		return false
	}

	if p.planSetChild(expr, mapping.Left, mapping.Right, use) {
		return true
	}

	if use == streamProjectionCopyOf && streamProjectionLocalExpression(right) {
		_, union := mapping.Right.(xpath.UnionExpr)
		_, otherSet := mapping.Right.(xpath.IntersectExceptExpr)

		_, _, _, splice := streamSpliceOperands(expr, mapping.Right)
		if union || otherSet || splice {
			if path, ok := expr.StreamingPositionalChildPath(mapping.Left); ok {
				p.path, p.mapRight, p.copyNodes = path, right, true
				return true
			}
		}
	}

	if streamAncestorInspection(right) && p.planAncestorInspection(expr, mapping.Left, right) {
		return true
	}

	atomic := streamGroupSequenceAtomic(right)
	if !atomic && use == streamProjectionValueOf && detachedMapProjection(right) && p.planNodes(expr, mapping.Left, false) {
		p.mapRight = right
		p.detachedMap = true

		return true
	}

	metadata := !streamProjectionLocalExpression(right)
	if metadata && !streamProjectionMetadata(right, right.AST()) {
		return false
	}

	if !atomic && (use != streamProjectionCopyOf || !streamProjectionMapNodeResult(right)) {
		return false
	}

	if atomic && !metadata && p.planSetProjection(expr, mapping.Left, "", false, right) {
		return true
	}

	if !p.planNodes(expr, mapping.Left, !atomic) && !p.planTextMap(expr, mapping.Left, atomic, metadata) {
		return atomic && streamAncestorNameMap(right) && p.planAncestorProjection(expr, mapping.Left, "", right)
	}

	if metadata && p.path[0].Descendants {
		return false
	}

	p.mapRight = right
	p.keepAncestors = metadata

	return true
}

// A detached map can assemble grounded values and locally computed atomics
// without keeping the input record. xsl:value-of performs normal atomization
// after XPath evaluation has finished, including for array members.
func detachedMapProjection(expr *xpath.Expression) bool {
	switch value := expr.AST().(type) {
	case xpath.SequenceExpr:
		return detachedMapOperands(expr, value.Items)
	case xpath.ArrayConstructorExpr:
		return value.SquareBracket && detachedMapOperands(expr, value.Items)
	case xpath.FunctionCall:
		name, builtin := expr.StreamingFunction(value)
		if builtin && name == streamFnInsertBefore && len(value.Args) == 3 {
			position, err := expr.CompileFragment(value.Args[1])

			return err == nil && streamProjectionLocalExpression(position) &&
				detachedMapOperands(expr, []xpath.Expr{value.Args[0], value.Args[2]})
		}
	}

	return false
}

func detachedMapOperands(expr *xpath.Expression, operands []xpath.Expr) bool {
	for _, operand := range operands {
		switch operand.(type) {
		case xpath.LiteralExpr, xpath.VariableExpr:
			// A referenced variable is bound outside the map's focus.
			continue
		}

		part, err := expr.CompileFragment(operand)
		if err != nil || !detachedMapProjection(part) &&
			!(streamProjectionLocalExpression(part) && streamGroupSequenceAtomic(part)) {
			return false
		}
	}

	return true
}

func (p *streamProjectionBranch) planTextMap(expr *xpath.Expression, operand xpath.Expr, atomic, metadata bool) bool {
	return atomic && !metadata && p.planNonEmptyText(expr, streamNonEmptyOperand(expr, operand), "", false)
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
	if err != nil || !streamProjectionLocalExpression(predicate) || !streamGroupSequencePosture(predicate, xpath.StreamAtomic) {
		return false
	}

	if !p.planNodes(expr, filter.Expr, allowNodes) && !p.planSet(expr, filter.Expr, "", allowNodes) &&
		(!allowNodes || !p.planNonEmptyText(expr, streamNonEmptyOperand(expr, filter.Expr), "", true)) {
		return false
	}

	// Climbing sets retain only projected values. Predicates on the
	// original nodes cannot run after the ancestor shells have gone.
	if p.set != nil && p.set.climbing() {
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

	guard := streamConstructorGuard{inst: plan.guard, keep: true}
	if guard.inst != nil {
		guard.keep, guard.err = ec.evalXPathEBV(ctx, guard.inst.Test, doc)
	}

	value, readErr := ec.readGuardedConstructorProjection(ctx, guard, plan, doc, options, input, records, original)
	if err := errors.Join(readErr, reader.Close(), ctx.Err()); err != nil {
		return err
	}

	if plan.continuation != nil {
		value.continuation = plan.continuation
	}

	defer ec.pushStreamConstructorProjection(plan, value)()

	if guard.inst != nil {
		ec.forkOutput.guard = guard
	}

	markCompletedSourceStream(ctx)

	return ec.executeSequenceConstructor(ctx, body)
}

func (ec *execContext) readGuardedConstructorProjection(ctx context.Context, guard streamConstructorGuard, plan *streamConstructorProjection, doc *xdm.Document, options xdm.ParseOptions, input io.Reader, records tree.RecordOptions, original string) (streamForkValue, error) {
	if failure := preserveControlFailure(ctx, guard.err); failure != nil {
		return streamForkValue{}, failure
	}

	if guard.keep && guard.err == nil {
		return ec.readStreamProjectionValue(ctx, options, input, records, doc, plan, original)
	}

	path := []tree.RecordStep{{AnyLocal: true, AnyNamespace: true}}
	_, err := readStreamRecords(ctx, options, input, records, path, true, original, nil)

	return streamForkValue{}, err
}

func (ec *execContext) readStreamProjectionValue(ctx context.Context, options xdm.ParseOptions, input io.Reader, records tree.RecordOptions, doc *xdm.Document, plan *streamConstructorProjection, original string) (streamForkValue, error) {
	if plan.presence != nil {
		return ec.readStreamProjectionPresence(ctx, options, input, records, doc, plan.presence, original)
	}

	branch, conditionErr := ec.selectStreamProjectionBranch(ctx, plan, doc)
	if failure := preserveControlFailure(ctx, conditionErr); failure != nil {
		return streamForkValue{}, failure
	}

	value := streamForkValue{err: conditionErr, continuation: branch.continuation}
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
	if branch.instance != nil && branch.instance.allDescendants {
		return ec.readDescendantInstance(ctx, options, input, branch.instance, result, original)
	}

	if branch.ancestors != nil {
		return ec.readStreamAncestorProjection(ctx, options, input, records, branch, result, original)
	}

	if branch.set != nil {
		return ec.readStreamSet(ctx, options, input, records, branch, result, original)
	}

	if branch.disjointSet != nil {
		return ec.readStreamDisjointSet(ctx, options, input, records, branch, result, original)
	}

	if branch.usesHeaderScan() {
		return readStreamProjectionHeaders(ctx, options, input, records, branch, result, original)
	}

	state := streamProjectionOutput{aggregate: newStreamAggregate(branch.aggregate)}
	records.TrackPosition = branch.siblingFocus
	records.KeepAncestorChain = branch.keepAncestors

	last := branch.window.last

	records.StopSelection = func() bool {
		return branch.projectionSettled(&state) || last != 0 && state.position >= last
	}
	if !branch.path[0].Descendants {
		records.StopSelection = func() bool { return branch.projectionSettled(&state) }
		branch.window = branch.window.applyToRecords(&records)
	}

	_, err := readStreamRecords(ctx, options, input, records, branch.path, branch.shallowMetadata, original, func(snapshot *tree.Document) error {
		node, err := ec.wrapStreamProjectionRecord(ctx, options, snapshot, max(1, tree.RecordDepth(snapshot)))
		if err != nil {
			return err
		}

		state.recordPosition = tree.RecordPosition(snapshot)

		visit := func(record xdm.Node) error {
			return ec.collectStreamProjection(ctx, branch, &state, record)
		}
		if branch.path[0].Descendants && !branch.outermost && branch.textSelection == nil && !branch.shallowMetadata {
			return walkSelectedRecords(ctx, node, branch.path[0], visit)
		}

		return visit(node)
	})

	if err == nil && state.err == nil {
		// These projections produce a result from the entire selection.
		switch {
		case branch.comparison != nil:
			return ec.finishStreamProjectionComparison(ctx, state, branch.comparison, result)
		case branch.quantifier != nil:
			result.sequence = xdm.SingleBoolean(state.matched == branch.quantifier.some)

			return nil
		case branch.instance != nil:
			result.sequence = xdm.SingleBoolean(branch.instance.matches(state.typedItems, state.typeMismatch))

			return nil
		case branch.copiedSet != nil:
			return ec.finishStreamCopiedSet(ctx, branch.copiedSet, state.values, result)
		case state.deferredErr == nil && branch.requireItems && state.selectedItemCount(branch) == 0:
			result.err = streamNonEmptyError(ctx)

			return nil
		}
	}

	result.sequence, result.err = state.result(), state.err
	if result.err == nil {
		result.err = state.deferredErr
	}

	return err
}

func (p streamProjectionBranch) usesHeaderScan() bool {
	return len(p.path) == 0 || streamHeaderAggregate(p.aggregate) && p.filter == nil && p.textSelection == nil
}

func (ec *execContext) wrapStreamProjectionRecord(ctx context.Context, options xdm.ParseOptions, snapshot *tree.Document, depth int) (xdm.Node, error) {
	node, err := ec.wrapStreamRecordAtDepth(ctx, options, snapshot, depth)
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
	case sourceAggregateCount, sourceAggregateExists, sourceAggregateEmpty, lexicon.TypeBoolean, streamFnNot:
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

	if branch.requireItems && count == 0 {
		result.err = streamNonEmptyError(ctx)

		return nil
	}

	aggregate := streamAggregate{operation: branch.aggregate, count: branch.window.count(count)}
	result.sequence = aggregate.aggregateResult()

	return xpath.Charge(ctx, count)
}

func streamNonEmptyError(ctx context.Context) error {
	_, err := xpath.HostBuiltin(0, streamFnOneOrMore).Call(ctx, []xdm.Sequence{xdm.EmptySequence()})

	return err
}

type streamProjectionOutput struct {
	aggregate      streamAggregate
	values         xdm.ItemSlice
	position       int
	recordPosition int
	err            error
	operandErr     error
	deferredErr    error
	matched        bool
	compared       bool
	typedItems     int
	typeMismatch   bool
	textItems      int
}

func (s *streamProjectionOutput) selectedItemCount(branch streamProjectionBranch) int {
	if branch.textSelection != nil {
		return s.textItems
	}

	if branch.shallowMetadata {
		// Every matching anchor contributes exactly one count or boolean.
		return len(s.values)
	}

	return s.position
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

func (p streamProjectionBranch) projectionSettled(state *streamProjectionOutput) bool {
	return state.err != nil || state.matched && (p.comparison == nil || p.comparison.selected == nil)
}

func (ec *execContext) collectStreamProjection(ctx context.Context, branch streamProjectionBranch, state *streamProjectionOutput, node xdm.Node) error {
	if branch.projectionSettled(state) {
		return nil
	}

	if err := xpath.Charge(ctx, 1); err != nil {
		return err
	}

	state.position++
	if !branch.window.includes(state.position) {
		return nil
	}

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
	if branch.textSelection != nil {
		return ec.collectProjectedText(ctx, branch, state, node)
	}

	if branch.aggregate != "" && branch.filter == nil && branch.mapRight == nil {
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
		return ec.compareStreamProjectionRecord(ctx, node, branch.comparison, state)
	}

	if branch.quantifier != nil {
		decisive, err := ec.evaluateStreamQuantifier(ctx, branch.quantifier, node, document)
		state.matched = decisive

		return err
	}

	if branch.instance != nil {
		return ec.testStreamProjectionItem(ctx, branch.instance, state, node)
	}

	if branch.aggregate != "" {
		return ec.aggregateStreamProjectionRecord(ctx, branch, state, node)
	}

	switch {
	case branch.mapRight != nil:
		return ec.appendMappedStreamProjection(ctx, branch, state, node)
	case branch.copyNodes:
		return ec.appendStreamProjectionItems(ctx, branch, state, xdm.ItemSlice{xdm.NodeItem{Node: node}})
	default:
		return ec.appendStreamProjectionItems(ctx, branch, state, xdm.ItemSlice{xdm.AtomicValue{TypeName: xdm.TypeUntypedAtomic, Value: xdm.StringValue(node)}})
	}
}

func (ec *execContext) appendMappedStreamProjection(ctx context.Context, branch streamProjectionBranch, state *streamProjectionOutput, node xdm.Node) error {
	if branch.shallowMetadata && state.deferredErr != nil {
		return nil //nolint:nilerr // Keep evaluating the left-hand filter after deferring the right-hand error.
	}

	value, err := ec.evalXPath(ctx, branch.mapRight, node)
	if err != nil {
		if branch.shallowMetadata && branch.filter != nil {
			return state.deferResultError(ctx, err)
		}

		return err
	}

	return ec.appendStreamProjectionItems(ctx, branch, state, value.Sequence())
}

func (ec *execContext) collectProjectedText(ctx context.Context, branch streamProjectionBranch, state *streamProjectionOutput, node xdm.Node) error {
	defer ec.restoreExecutionFocus(ec.captureExecutionFocus())
	defer ec.forkRecordOrder()()

	ec.setIterateContext(xdm.NodeItem{Node: node}, 1)
	ec.size = 1

	result, err := ec.evalXPath(ctx, branch.textSelection, node)
	if err != nil {
		return err
	}

	seq := result.Sequence()
	if branch.filter == nil && branch.mapRight == nil {
		state.textItems += xdm.SequenceLen(seq)
		if branch.aggregate == sourceAggregateCount {
			state.aggregate.count = state.textItems

			return nil
		}

		return ec.appendStreamProjectionItems(ctx, branch, state, seq)
	}

	for item := range xdm.SequenceItems(seq) {
		text, ok := item.(xdm.NodeItem)
		if !ok {
			return ErrSourceStreamingUnavailable
		}

		state.textItems++
		ec.setIterateContext(text, state.textItems)
		ec.size = 0

		if err := ec.emitProjectedText(ctx, branch, state, text); err != nil {
			return err
		}
	}

	return nil
}

func (ec *execContext) emitProjectedText(ctx context.Context, branch streamProjectionBranch, state *streamProjectionOutput, text xdm.NodeItem) error {
	if branch.filter != nil {
		keep, err := ec.evalXPathEBV(ctx, branch.filter, text.Node)
		if err != nil || !keep {
			return err
		}
	}

	if branch.mapRight != nil {
		result, err := ec.evalXPath(ctx, branch.mapRight, text.Node)
		if err != nil {
			return err
		}

		return ec.appendStreamProjectionItems(ctx, branch, state, result.Sequence())
	}

	return ec.appendStreamProjectionItems(ctx, branch, state, xdm.ItemSlice{text})
}

func (ec *execContext) aggregateStreamProjectionRecord(ctx context.Context, branch streamProjectionBranch, state *streamProjectionOutput, node xdm.Node) error {
	if branch.mapRight == nil {
		if state.deferredErr != nil {
			return nil
		}

		state.aggregate.count++

		return state.deferResultError(ctx, state.aggregate.addAggregate(ctx, node))
	}

	value, err := ec.evalXPath(ctx, branch.mapRight, node)
	if err != nil {
		return err
	}

	if state.deferredErr != nil {
		return nil
	}

	for item := range xdm.SequenceItems(value.Sequence()) {
		atomic, ok := item.(xdm.AtomicValue)
		if !ok || atomic.TypeName != xdm.TypeUntypedAtomic {
			return ErrSourceStreamingUnavailable
		}

		state.aggregate.count++

		if err := state.aggregate.addUntypedNumber(ctx, atomic); err != nil {
			return state.deferResultError(ctx, err)
		}
	}

	return nil
}

func (s *streamProjectionOutput) deferResultError(ctx context.Context, err error) error {
	if failure := preserveControlFailure(ctx, err); failure != nil {
		return failure
	}

	// XPath evaluates the whole selection before mapping or reducing its
	// items. A later selection error takes priority over this error.
	s.deferredErr = err

	return nil
}

func (ec *execContext) appendStreamProjectionItems(ctx context.Context, branch streamProjectionBranch, state *streamProjectionOutput, seq xdm.Sequence) error {
	if branch.detachedMap {
		if err := chargeDetachedMap(ctx, seq); err != nil {
			return err
		}

		state.values = slices.AppendSeq(state.values, xdm.SequenceItems(seq))

		return nil
	}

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

// Account for sequence slots and array members retained until value-of
// consumes the projection. Referenced node trees are already grounded.
func chargeDetachedMap(ctx context.Context, seq xdm.Sequence) error {
	pending := []xdm.Sequence{seq}
	for len(pending) != 0 {
		last := len(pending) - 1
		value := pending[last]

		pending = pending[:last]

		for item := range xdm.SequenceItems(value) {
			switch part := item.(type) {
			case xdm.ArrayItem:
				members := part.MembersView()
				if err := xpath.ChargeTreeNodes(ctx, len(members)+1); err != nil {
					return err
				}

				pending = append(pending, members...)
			case xdm.AtomicValue:
				if err := chargeForkAtomics(ctx, xdm.ItemSlice{part}); err != nil {
					return err
				}
			default:
				if err := xpath.ChargeTreeNodes(ctx, 1); err != nil {
					return err
				}
			}
		}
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
