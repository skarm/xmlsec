package xslt

import (
	"context"

	"github.com/skarm/xmlsec/internal/transform/xdm"
	"github.com/skarm/xmlsec/internal/transform/xpath"
	"github.com/skarm/xmlsec/internal/tree"
)

type streamProjectionComparison struct {
	record *xpath.Expression
	empty  *xpath.Expression
}

func (p *streamProjectionBranch) planComparison(expr *xpath.Expression, comparison xpath.BinaryExpr) bool {
	switch comparison.Op {
	case xpath.TokenEquals, xpath.TokenNotEquals, xpath.TokenLess, xpath.TokenLessEq, xpath.TokenGreater, xpath.TokenGreaterEq:
	default:
		return false
	}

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

func (ec *execContext) finishStreamProjectionComparison(ctx context.Context, state streamProjectionOutput, plan *streamProjectionComparison, result *streamForkValue) error {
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
