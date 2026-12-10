package xpath

import (
	"context"
	"math/big"

	"github.com/skarm/xmlsec/transform/internal/xdm"
)

// A comparison of the built-in position() with a constant integer range
// selects a contiguous window without visiting entries outside that window.
func (v *vm) evalPositionRangeFilter(ctx context.Context, ec *evalContext, filter FilterExpr) (xdm.Sequence, bool, error) {
	if ec.xpath10CompatMode() || len(filter.Predicates) != 1 {
		return nil, false, nil
	}

	// Predicates are compiled for effective boolean value. Inspect the
	// comparison itself here without changing that lowering.
	var predicate any = filter.Predicates[0]
	if ref, ok := predicate.(compiledExprRef); ok {
		predicate = v.program.instructions[ref.index].payload
	}

	comparison, ok := predicate.(BinaryExpr)
	if !ok || comparison.Op != TokenEquals {
		return nil, false, nil
	}

	rangeExpr, ok := comparison.Right.(RangeExpr)
	position := comparison.Left

	if !ok {
		rangeExpr, ok = comparison.Left.(RangeExpr)
		position = comparison.Right
	}

	if !ok || !v.isIntegerRangeLiteral(rangeExpr.Start) || !v.isIntegerRangeLiteral(rangeExpr.End) {
		return nil, false, nil
	}

	const positionFunction = "position"

	call, ok := instructionExpr[FunctionCall](v, position)
	if !ok || len(call.Args) != 0 || localFunctionName(ec, call.Prefix, call.Name) != positionFunction || builtinFunctionShadowed(ec, call, positionFunction) {
		return nil, false, nil
	}

	base, err := v.evalExpr(ctx, ec, filter.Expr)
	if err != nil || xdm.SequenceLen(base) == 0 {
		return nil, true, err
	}

	// The range endpoints are evaluated at the same depth as in the
	// ordinary general comparison, once instead of for each focus item.
	inner := *ec
	inner.depth++

	start, end, empty, err := evalRangeBounds(v.evalExpr, ctx, &inner, rangeExpr)
	if err != nil || empty {
		return nil, true, err
	}

	size := int64(base.Len())
	if end.Sign() <= 0 || start.Cmp(big.NewInt(size)) > 0 {
		return nil, true, nil
	}

	first, last := int64(1), size
	if start.Sign() > 0 {
		first = start.Int64()
	}

	if end.IsInt64() {
		last = min(end.Int64(), size)
	}

	selected, err := appendIndexedSequence(ctx, ec, nil, base, int(first-1), int(last))

	return selected, true, err
}

func (v *vm) isIntegerRangeLiteral(expr Expr) bool {
	if unary, ok := instructionExpr[UnaryExpr](v, expr); ok {
		expr = unary.Operand
	}

	literal, _ := instructionExpr[LiteralExpr](v, expr)
	_, ok := literal.Value.(*big.Int)

	return ok
}
