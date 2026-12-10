package xpath

import (
	"context"
	"math"
	"math/big"
	"strings"

	"github.com/skarm/xmlsec/transform/internal/xdm"
)

// A single for binding with a literal result produces identical strings. Join
// directly into the final string without allocating an item for each tuple.
func (v *vm) callStringJoinRange(ctx context.Context, ec *evalContext, call FunctionCall) (xdm.Sequence, bool, error) {
	forExpr, ok := instructionExpr[FLWORExpr](v, call.Args[0])
	if !ok || len(forExpr.Clauses) != 1 {
		return nil, false, nil
	}

	clause, ok := forExpr.Clauses[0].(ForClause)
	if !ok {
		return nil, false, nil
	}

	result, ok := instructionExpr[LiteralExpr](v, forExpr.Return)
	if !ok {
		return nil, false, nil
	}

	value, ok := result.Value.(string)
	if !ok {
		return nil, false, nil
	}

	plan := v.rangePlan(ec, clause.Expr)
	if plan == nil {
		return nil, false, nil
	}

	inner := *ec
	inner.depth++

	if err := fnCountOps(ctx, &inner, flworClauseWork); err != nil {
		return nil, true, err
	}

	values, err := v.evalRangePlan(ctx, &inner, plan)
	if err != nil {
		return nil, true, err
	}

	args := make([]xdm.Sequence, len(call.Args))
	if len(args) > builtinArityOne {
		separator, err := v.evalExpr(ctx, ec, call.Args[1])
		if err != nil {
			return nil, true, err
		}

		sig := lookupFunctionSignature(ec.version, NSFn, fnNameStringJoin, len(args))

		args[1], err = coerceFuncallArg(ctx, enrichNodeItems(ctx, ec, separator), sig.ParamTypes[1], fnNameStringJoin, 1, ec)
		if err != nil {
			return nil, true, err
		}
	}

	separator, err := stringJoinSeparator(ec.fnContext(ctx), args)
	if err != nil {
		return nil, true, err
	}

	if values.first == nil || value == "" && separator == "" {
		return xdm.SingleString(""), true, nil
	}

	resultText, err := joinRepeatedString(ctx, ec, values.size(), value, separator)
	if err != nil {
		return nil, true, err
	}

	return xdm.SingleString(resultText), true, nil
}

func joinRepeatedString(ctx context.Context, ec *evalContext, count *big.Int, value, separator string) (string, error) {
	const cancellationInterval = 4096

	if !count.IsInt64() || count.Int64() > math.MaxInt {
		return "", ErrBudget
	}

	n := int(count.Int64()) // #nosec G115 -- The positive range count fits int.

	valueBytes, separatorBytes := len(value), len(separator)
	if valueBytes > math.MaxInt/n || n > 1 && separatorBytes > (math.MaxInt-n*valueBytes)/(n-1) {
		return "", ErrBudget
	}

	if err := fnCountOps(ctx, ec, n); err != nil {
		return "", err
	}

	total := n*valueBytes + (n-1)*separatorBytes
	if err := ChargeString(ctx, total); err != nil {
		return "", err
	}

	if separator == "" {
		return strings.Repeat(value, n), ctx.Err()
	}

	if value == "" {
		return strings.Repeat(separator, n-1), ctx.Err()
	}

	var result strings.Builder
	result.Grow(total)
	result.WriteString(value)

	for i := 1; i < n; i++ {
		if i%cancellationInterval == 0 {
			if err := ctx.Err(); err != nil {
				return "", err
			}
		}

		result.WriteString(separator)
		result.WriteString(value)
	}

	return result.String(), ctx.Err()
}

// Repeating an addition of a literal xs:integer to an integer accumulator is
// exact. The result is initial + range length * step, in either traversal order.
// Typed functions and anything that might depend on the input item or another
// value still use the ordinary higher-order evaluator.
func (v *vm) callIntegerRangeFold(ctx context.Context, ec *evalContext, call FunctionCall, name string) (xdm.Sequence, bool, error) {
	// Compatibility-mode arithmetic uses double operands and results.
	if ec.xpath10CompatMode() {
		return nil, false, nil
	}

	initial, ok := instructionExpr[LiteralExpr](v, call.Args[1])
	if !ok {
		return nil, false, nil
	}

	start, ok := initial.Value.(*big.Int)
	if !ok {
		return nil, false, nil
	}

	step := v.integerFoldStep(call.Args[2], name)
	if step == nil {
		return nil, false, nil
	}

	plan := v.rangePlan(ec, call.Args[0])
	if plan == nil {
		return nil, false, nil
	}

	values, err := v.evalRangePlan(ctx, ec, plan)
	if err != nil {
		return nil, true, err
	}

	initialValue, err := v.evalExpr(ctx, ec, call.Args[1])
	if err != nil {
		return nil, true, err
	}

	if _, err := v.evalExpr(ctx, ec, call.Args[2]); err != nil {
		return nil, true, err
	}

	if values.first == nil || step.Sign() == 0 {
		return initialValue, true, nil
	}

	n := values.size()

	stepBits := n.BitLen() + step.BitLen()
	if err := preflightNumeric(ctx, stepBits, max(start.BitLen(), stepBits)+1); err != nil {
		return nil, true, err
	}

	increments := new(big.Int).Mul(n, step)
	if err := ChargeNumber(ctx, xdm.AtomicValue{TypeName: xdm.TypeInteger, Value: increments}); err != nil {
		return nil, true, err
	}

	return xdm.SingleIntegerBig(increments.Add(increments, start)), true, nil
}

func (v *vm) integerFoldStep(callback Expr, name string) *big.Int {
	fn, ok := instructionExpr[InlineFunctionExpr](v, callback)
	if !ok || len(fn.Params) != binaryCallbackArity || fn.ReturnType != nil ||
		fn.Params[0].TypeHint != nil || fn.Params[1].TypeHint != nil {
		return nil
	}

	acc := fn.Params[0].Name
	if name == nameFoldRight {
		acc = fn.Params[1].Name
	}

	body, ok := instructionExpr[BinaryExpr](v, fn.Body)
	if !ok || body.Op != TokenPlus {
		return nil
	}

	left, ok := instructionExpr[VariableExpr](v, body.Left)
	if !ok || left.Prefix != "" || left.Name != acc {
		return nil
	}

	right, ok := instructionExpr[LiteralExpr](v, body.Right)
	if !ok {
		return nil
	}

	literal, _ := right.Value.(*big.Int)

	return literal
}

// Sum a mapped integer range before its square sequence is materialized.
// The multiplication must be exactly the two context items so it cannot
// observe a different focus, depend on a binding, or raise its own type error.
func (v *vm) callIntegerSquareSum(ctx context.Context, ec *evalContext, arg Expr) (xdm.Sequence, bool, error) {
	if ec.xpath10CompatMode() {
		return nil, false, nil
	}

	mapped, ok := instructionExpr[SimpleMapExpr](v, arg)
	if !ok {
		return nil, false, nil
	}

	square, ok := instructionExpr[BinaryExpr](v, mapped.Right)
	if !ok || square.Op != TokenStar {
		return nil, false, nil
	}

	_, leftDot := instructionExpr[ContextItemExpr](v, square.Left)
	_, rightDot := instructionExpr[ContextItemExpr](v, square.Right)

	if !leftDot || !rightDot {
		return nil, false, nil
	}

	plan := v.rangePlan(ec, mapped.Left)
	if plan == nil {
		return nil, false, nil
	}

	inner := *ec
	inner.depth++

	values, err := v.evalRangePlan(ctx, &inner, plan)
	if err != nil {
		return nil, true, err
	}

	if values.first == nil {
		return xdm.SingleInteger(0), true, nil
	}

	// The skipped multiplication and its context item each take an expression
	// frame in the ordinary evaluator.
	if inner.maxRecursionDepth > disabledLocalRecursionLimit && inner.depth+2 > inner.maxRecursionDepth {
		return nil, true, ErrRecursionLimit
	}

	if values.first.Cmp(values.last) == 0 {
		if values.first.IsInt64() {
			n := values.first.Int64()
			result, err := integerArithInt64(ctx, TokenStar, n, n)

			return result, true, err
		}

		result, err := integerArith(ctx, TokenStar, values.first, values.first)

		return result, true, err
	}

	// The polynomial n(n+1)(2n+1)/6 has finite difference n² for all
	// integers, including negative n. Bound its operands and intermediates
	// before constructing them.
	bound := addBits(max(values.first.BitLen(), values.last.BitLen()), 2)
	product := addBits(addBits(bound, bound), bound)

	if err := preflightNumeric(ctx, bound, bound, bound, product, product); err != nil {
		return nil, true, err
	}

	before := new(big.Int).Sub(values.first, big.NewInt(1))
	total := integerSquarePrefix(values.last)
	total.Sub(total, integerSquarePrefix(before))

	return xdm.SingleIntegerBig(total), true, nil
}

func integerSquarePrefix(n *big.Int) *big.Int {
	next := new(big.Int).Add(n, big.NewInt(1))
	factor := new(big.Int).Lsh(n, 1)
	factor.Add(factor, big.NewInt(1))

	product := new(big.Int).Mul(n, next)
	product.Mul(product, factor)

	return product.Quo(product, big.NewInt(6))
}
