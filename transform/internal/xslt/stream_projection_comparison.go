package xslt

import (
	"context"

	"github.com/skarm/xmlsec/internal/lexicon"

	"github.com/skarm/xmlsec/internal/transform/xdm"
	"github.com/skarm/xmlsec/internal/transform/xpath"
	"github.com/skarm/xmlsec/internal/tree"
)

type streamProjectionComparison struct {
	record       *xpath.Expression
	empty        *xpath.Expression
	selected     *xpath.Expression
	parentFilter bool
}

func (p *streamProjectionBranch) planComparison(expr *xpath.Expression, comparison xpath.BinaryExpr) bool {
	if !generalStreamComparison(comparison.Op) {
		return false
	}

	return p.planSelectedComparison(expr, comparison) || p.planDirectComparison(expr, comparison)
}

func (p *streamProjectionBranch) planDirectComparison(expr *xpath.Expression, comparison xpath.BinaryExpr) bool {
	record := comparison

	var (
		path   []tree.RecordStep
		filter *xpath.Expression
		ok     bool
	)

	if compileStreamProjectionGroundedArm(expr, comparison.Right) != nil {
		path, filter, record.Left, ok = planStreamComparisonOperand(expr, comparison.Left)
	} else if compileStreamProjectionGroundedArm(expr, comparison.Left) != nil {
		path, filter, record.Right, ok = planStreamComparisonOperand(expr, comparison.Right)
	}

	if !ok {
		return false
	}

	partial, err := expr.CompileFragment(record)
	if err != nil || !streamProjectionLocalExpression(partial) {
		return false
	}

	empty, err := expr.CompileFragment(comparison)
	if err != nil {
		return false
	}

	p.path, p.filter = path, filter
	p.siblingFocus = filter != nil
	p.comparison = &streamProjectionComparison{record: partial, empty: empty}

	return true
}

func planStreamComparisonOperand(expr *xpath.Expression, operand xpath.Expr) ([]tree.RecordStep, *xpath.Expression, xpath.Expr, bool) {
	if path, filter, ok := planStreamComparisonPath(expr, operand); ok {
		return path, filter, xpath.ContextItemExpr{}, true
	}

	prefix, suffix, ok := expr.StreamingPredicatePrefix(operand)
	if !ok {
		return nil, nil, nil, false
	}

	path, filter, ok := planStreamComparisonPath(prefix, prefix.AST())

	return path, filter, suffix, ok
}

func planStreamComparisonPath(expr *xpath.Expression, operand xpath.Expr) ([]tree.RecordStep, *xpath.Expression, bool) {
	if path, ok := expr.StreamingCountPath(operand); ok && (!path[0].Descendants || len(path) == 1) {
		return path, nil, true
	}

	selection, err := expr.CompileFragment(operand)
	if err != nil {
		return nil, nil, false
	}

	path, filter, ok := selection.StreamingRecordFilter()

	return path, filter, ok && streamProjectionLocalExpression(filter)
}

func (p *streamProjectionBranch) planSelectedComparison(expr *xpath.Expression, comparison xpath.BinaryExpr) bool {
	projected := comparison

	var (
		path          []tree.RecordStep
		filter, local *xpath.Expression
	)

	if compileEnvelopeNumericLiteral(expr, comparison.Right) != nil {
		path, filter, local = streamComparisonProjection(expr, comparison.Left)
		projected.Left = xpath.VariableExpr{Name: streamProjectionInput}
	} else if compileEnvelopeNumericLiteral(expr, comparison.Left) != nil {
		path, filter, local = streamComparisonProjection(expr, comparison.Right)
		projected.Right = xpath.VariableExpr{Name: streamProjectionInput}
	}

	if local == nil {
		return false
	}

	record, err := expr.CompileFragment(projected)
	if err != nil {
		return false
	}

	empty, err := expr.CompileFragment(comparison)
	if err != nil {
		return false
	}

	p.path, p.filter = path, filter
	p.siblingFocus = filter != nil
	p.comparison = &streamProjectionComparison{record: record, empty: empty, selected: local, parentFilter: filter != nil}

	return true
}

func streamComparisonProjection(expr *xpath.Expression, syntax xpath.Expr) ([]tree.RecordStep, *xpath.Expression, *xpath.Expression) {
	parent, local, ok := expr.StreamingLeafProjection(syntax)
	if !ok {
		parent, local, ok = streamComparisonAtomicStep(expr, syntax)
	}

	if !ok || !boundedStreamProjectionExpression(local, streamModeUse{localDispatch: true, isolatedIdentity: true}) {
		return nil, nil, nil
	}

	// A crawling path could select nested parents and reorder their text
	// when each parent is grounded separately. Child paths are disjoint.
	path, filter, ok := planStreamComparisonPath(parent, parent.AST())
	if !ok || path[0].Descendants {
		return nil, nil, nil
	}

	return path, filter, local
}

func streamComparisonAtomicStep(expr *xpath.Expression, syntax xpath.Expr) (*xpath.Expression, *xpath.Expression, bool) {
	step, ok := syntax.(xpath.PathStepExpr)
	if !ok || step.DescOrSelf {
		return nil, nil, false
	}

	parent, err := expr.CompileFragment(step.Left)
	if err != nil {
		return nil, nil, false
	}

	local, err := expr.CompileFragment(step.Right)

	return parent, local, err == nil && streamGroupSequenceAtomic(local)
}

func (ec *execContext) compareStreamProjectionRecord(ctx context.Context, node xdm.Node, plan *streamProjectionComparison, state *streamProjectionOutput) error {
	if plan.selected == nil {
		matched, err := ec.evalXPathEBV(ctx, plan.record, node)
		state.matched, state.compared = matched, true

		return err
	}

	if state.operandErr != nil {
		return nil
	}

	// XPath evaluates parent predicates before the local step, then the
	// whole operand before comparison. Preserve that order across records.
	value, err := ec.evalXPath(ctx, plan.selected, node)
	if err != nil {
		if !plan.parentFilter {
			return err
		}

		if failure := preserveControlFailure(ctx, err); failure != nil {
			return failure
		}

		state.operandErr = err

		return nil
	}

	if state.matched || state.deferredErr != nil {
		return nil
	}

	ec.pushVarScope()
	defer ec.popVarScope()

	ec.setVar(streamProjectionInput, value.Sequence())

	matched, err := ec.evalXPathEBV(ctx, plan.record, node)
	if err != nil {
		return state.deferResultError(ctx, err)
	}

	state.matched, state.compared = matched, true

	return nil
}

func (ec *execContext) finishStreamProjectionComparison(ctx context.Context, state streamProjectionOutput, plan *streamProjectionComparison, result *streamForkValue) error {
	if state.operandErr != nil {
		result.err = state.operandErr

		return preserveControlFailure(ctx, result.err)
	}

	if state.deferredErr != nil {
		result.err = state.deferredErr

		return preserveControlFailure(ctx, result.err)
	}

	if state.compared {
		result.sequence = xdm.SingleBoolean(state.matched)

		return nil
	}

	// With no selected records the document shell gives the ordinary XPath
	// evaluator an empty path while still evaluating the grounded operand.
	value, err := ec.evalXPath(ctx, plan.empty, ec.contextNode)
	if err != nil {
		result.err = err

		return preserveControlFailure(ctx, err)
	}

	result.sequence = value.Sequence()

	return nil
}

const streamProjectionComparisonBound = "stream projection comparison bound"

type untypedEnvelopeComparison struct {
	every        bool
	selection    *xpath.Expression
	bound        *xpath.Expression
	continuation *xpath.Expression
}

func planUntypedEnvelopeComparison(expr *xpath.Expression) *untypedEnvelopeComparison {
	if expr == nil {
		return nil
	}

	if q, ok := expr.AST().(xpath.QuantifiedExpr); ok && len(q.Bindings) == 1 && boundedStreamModeSyntax(expr, q.Satisfies, streamModeUse{withVariables: true}) {
		binding := q.Bindings[0]

		domain := compileEnvelopeElementPath(expr, binding.Domain)
		if domain == nil {
			return nil
		}

		binding.Domain = xpath.VariableExpr{Name: streamProjectionInput}
		q.Bindings = []xpath.QuantifiedBinding{binding}

		cont, err := expr.CompileFragment(q)
		if err != nil {
			return nil
		}

		return &untypedEnvelopeComparison{selection: domain, continuation: cont, every: !q.Some}
	}

	comparison, ok := expr.AST().(xpath.BinaryExpr)
	if !ok || !generalStreamComparison(comparison.Op) {
		return nil
	}

	selection, bound := compileEnvelopeComparisonOperands(expr, comparison.Left, comparison.Right)
	if selection != nil {
		comparison.Left = xpath.VariableExpr{Name: streamProjectionInput}
		comparison.Right = xpath.VariableExpr{Name: streamProjectionComparisonBound}
	} else {
		selection, bound = compileEnvelopeComparisonOperands(expr, comparison.Right, comparison.Left)
		if selection == nil {
			return nil
		}

		comparison.Left = xpath.VariableExpr{Name: streamProjectionComparisonBound}
		comparison.Right = xpath.VariableExpr{Name: streamProjectionInput}
	}

	continuation, err := expr.CompileFragment(comparison)
	if err != nil {
		return nil
	}

	return &untypedEnvelopeComparison{selection: selection, bound: bound, continuation: continuation}
}

func generalStreamComparison(op xpath.TokenType) bool {
	switch op {
	case xpath.TokenEquals, xpath.TokenNotEquals, xpath.TokenLess, xpath.TokenLessEq, xpath.TokenGreater, xpath.TokenGreaterEq:
		return true
	default:
		return false
	}
}

func compileEnvelopeComparisonOperands(expr *xpath.Expression, selection, bound xpath.Expr) (*xpath.Expression, *xpath.Expression) {
	step, ok := selection.(xpath.PathStepExpr)
	if !ok || step.DescOrSelf {
		return nil, nil
	}

	cast, ok := forkFunctionCall(step.Right)
	if !ok || len(cast.Args) != 1 || !independentEnvelopeCastPath(expr, step.Left, cast.Args[0]) {
		return nil, nil
	}

	name := expr.StreamingFunctionName(cast)
	if name.URI != lexicon.NamespaceXSD {
		return nil, nil
	}

	compiledBound := compileEnvelopeComparisonBound(expr, name.Name, bound)
	if compiledBound == nil {
		return nil, nil
	}

	compiledSelection, err := expr.CompileFragment(selection)
	if err != nil {
		return nil, nil
	}

	return compiledSelection, compiledBound
}

func independentEnvelopeCastPath(expr *xpath.Expression, source, argument xpath.Expr) bool {
	if compileEnvelopeElementPath(expr, source) != nil {
		return streamEnvelopeAttributeSyntax(argument)
	}

	if _, dot := argument.(xpath.ContextItemExpr); !dot {
		return false
	}

	selection, err := expr.CompileFragment(source)
	if err != nil {
		return false
	}

	parent, _, ok := selection.StreamingAttributeSelection()

	return ok && compileEnvelopeElementPath(parent, parent.AST()) != nil
}

func compileEnvelopeComparisonBound(expr *xpath.Expression, name string, syntax xpath.Expr) *xpath.Expression {
	switch name {
	case lexicon.TypeDecimal:
		if values, ok := syntax.(xpath.SequenceExpr); ok {
			for _, item := range values.Items {
				if !streamModeArgumentSyntax(item, false) {
					return nil
				}
			}

			bound, _ := expr.CompileFragment(values)

			return bound
		}

		return compileEnvelopeNumericLiteral(expr, syntax)
	case lexicon.TypeDate:
		call, ok := forkFunctionCall(syntax)
		if !ok || len(call.Args) != 0 {
			return nil
		}

		if name, builtin := expr.StreamingFunction(call); !builtin || name != "current-date" {
			return nil
		}

		bound, err := expr.CompileFragment(syntax)
		if err == nil {
			return bound
		}
	}

	return nil
}

func (s *documentStreamDispatch) evaluateUntypedEnvelopeComparison(ctx context.Context, plan *untypedEnvelopeComparison) (*xpath.Result, error) {
	if err := consumeDocumentEvents(&s.envelopeConsumed); err != nil {
		return nil, err
	}

	s.ec.pushVarScope()
	defer s.ec.popVarScope()

	if plan.bound != nil {
		bound, err := s.ec.evalXPath(ctx, plan.bound, s.envelope)
		if err != nil {
			return nil, err
		}

		s.ec.setVar(streamProjectionComparisonBound, bound.Sequence())
	}

	matched := plan.every
	if err := s.visitEnvelopeSelections(ctx, plan.selection, func(sequence xdm.Sequence) error {
		if matched != plan.every {
			return nil
		}

		s.ec.setVar(streamProjectionInput, sequence)

		result, err := s.ec.evalXPath(ctx, plan.continuation, s.envelope)
		if err == nil {
			matched, _ = result.IsBoolean()
		}

		return err
	}); err != nil {
		return nil, err
	}

	return xpath.SequenceResult(xdm.SingleBoolean(matched)), nil
}
