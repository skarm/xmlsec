package xpath

import (
	"context"
	"math"
	"math/big"

	"github.com/skarm/xmlsec/transform/internal/xdm"
)

// A range plan stays inside built-in range consumers and never exposes an oversized
// XDM sequence to a variable, callback, or general-purpose iterator.
type vmRangePlan struct {
	leaf  *RangeExpr
	input *vmRangePlan
	slice FunctionCall
}

type integerRange struct {
	first, last *big.Int
}

func (v *vm) callRangeConsumer(ctx context.Context, ec *evalContext, call FunctionCall) (xdm.Sequence, bool, error) {
	name := rangeConsumerName(ec, call)
	if name == "" {
		return nil, false, nil
	}

	switch name {
	case fnNameStringJoin:
		return v.callStringJoinRange(ctx, ec, call)
	case nameFoldLeft, nameFoldRight:
		return v.callIntegerRangeFold(ctx, ec, call, name)
	case nameSum:
		return v.callIntegerSquareSum(ctx, ec, call.Args[0])
	}

	plan := v.rangePlan(ec, call.Args[0])
	if plan == nil {
		return nil, false, nil
	}

	values, err := v.evalRangePlan(ctx, ec, plan)
	if err != nil {
		return nil, true, err
	}

	if name == fnNameCount {
		if values.first == nil {
			return xdm.SingleInteger(0), true, nil
		}

		n := values.size()
		if n.IsInt64() {
			return xdm.SingleInteger(n.Int64()), true, nil
		}

		return xdm.SingleIntegerBig(n), true, nil
	}

	if name == fnNameCodepointsToString {
		result, err := rangeCodepointsToString(ctx, ec, values)

		return result, true, err
	}

	values, err = v.sliceRange(ctx, ec, values, call)
	if err != nil || values.first == nil {
		return nil, true, err
	}

	seq, err := materializeIntegerRange(ctx, ec, values.first, values.last)
	if err != nil {
		return nil, true, err
	}

	out, err := appendIndexedSequence(ctx, ec, nil, seq, 0, seq.Len())

	return out, true, err
}

// Resolve only known built-ins in the standard namespace. That lookup cannot
// invoke a host resolver before evaluation of the arguments. Registered
// functions shadowing these names retain the ordinary evaluator.
func rangeConsumerName(ec *evalContext, call FunctionCall) string {
	name := localFunctionName(ec, call.Prefix, call.Name)

	arity := len(call.Args)

	eligible := name == fnNameCount && arity == builtinArityOne ||
		name == nameSum && arity == builtinArityOne ||
		name == fnNameCodepointsToString && arity == builtinArityOne ||
		name == fnNameSubsequence && (arity == builtinArityTwo || arity == builtinArityThree) ||
		name == fnNameStringJoin && (arity == builtinArityOne || arity == builtinArityTwo) ||
		(name == nameFoldLeft || name == nameFoldRight) && arity == builtinArityThree
	if ec.version == xpathVersion10 || !eligible {
		return ""
	}

	for _, arg := range call.Args {
		if _, placeholder := arg.(PlaceholderExpr); placeholder {
			return ""
		}
	}

	if builtinFunctionShadowed(ec, call, name) || !functionVisible(ec.version, NSFn, name, arity) {
		return ""
	}

	return name
}

func (v *vm) rangePlan(ec *evalContext, expr Expr) *vmRangePlan {
	ref, ok := expr.(compiledExprRef)
	if !ok {
		return nil
	}

	inst := v.program.instructions[ref.index]
	if inst.ebv {
		return nil
	}

	switch payload := inst.payload.(type) {
	case RangeExpr:
		return &vmRangePlan{leaf: &payload}
	case FunctionCall:
		if rangeConsumerName(ec, payload) != fnNameSubsequence {
			return nil
		}

		if input := v.rangePlan(ec, payload.Args[0]); input != nil {
			return &vmRangePlan{input: input, slice: payload}
		}
	}

	return nil
}

func (v *vm) evalRangePlan(ctx context.Context, ec *evalContext, plan *vmRangePlan) (integerRange, error) {
	// Each plan node is an ordinary expression for depth accounting purposes.
	inner := *ec
	inner.depth++

	if inner.maxRecursionDepth > disabledLocalRecursionLimit && inner.depth > inner.maxRecursionDepth {
		return integerRange{}, ErrRecursionLimit
	}

	if plan.leaf != nil {
		first, last, err := evalIntegerRangeBounds(v.evalExpr, ctx, &inner, *plan.leaf)

		return integerRange{first: first, last: last}, err
	}

	values, err := v.evalRangePlan(ctx, &inner, plan.input)
	if err != nil {
		return integerRange{}, err
	}

	return v.sliceRange(ctx, &inner, values, plan.slice)
}

func (v *vm) sliceRange(ctx context.Context, ec *evalContext, values integerRange, call FunctionCall) (integerRange, error) {
	args := make([]xdm.Sequence, len(call.Args))
	for i := 1; i < len(call.Args); i++ {
		value, err := v.evalExpr(ctx, ec, call.Args[i])
		if err != nil {
			return integerRange{}, err
		}

		args[i] = enrichNodeItems(ctx, ec, value)
	}

	sig := lookupFunctionSignature(ec.version, NSFn, fnNameSubsequence, len(args))
	for i := 1; i < len(args); i++ {
		coerced, err := coerceFuncallArg(ctx, args[i], sig.ParamTypes[i], fnNameSubsequence, i, ec)
		if err != nil {
			return integerRange{}, err
		}

		args[i] = coerced
	}

	window, err := subsequencePositions(args, ec.xpath10CompatMode())
	if err != nil || window.empty || values.first == nil {
		return integerRange{}, err
	}

	return values.trim(ctx, ec, window)
}

func (r integerRange) size() *big.Int {
	n := new(big.Int).Sub(r.last, r.first)

	return n.Add(n, big.NewInt(1))
}

func rangeCodepointsToString(ctx context.Context, ec *evalContext, r integerRange) (xdm.Sequence, error) {
	if r.first == nil {
		return xdm.SingleString(""), nil
	}

	first, err := itemToCodepoint(xdm.AtomicValue{TypeName: xdm.TypeInteger, Value: r.first})
	if err != nil {
		return nil, err
	}

	// Because the range is contiguous, its first character identifies the
	// entire permitted block. Check both endpoints before streaming any output.
	blockEnd := xmlCodepointBlockEnd(first, ec.allowXML11Chars)
	if blockEnd == 0 {
		return nil, invalidXMLCodepoint(first)
	}

	if r.last.Cmp(big.NewInt(int64(blockEnd))) > 0 {
		_, err := itemToCodepoint(xdm.AtomicValue{TypeName: xdm.TypeInteger, Value: int64(blockEnd) + 1})
		if err != nil {
			return nil, err
		}

		return nil, invalidXMLCodepoint(blockEnd + 1)
	}

	rangeItems := xdm.NewRangeSequence(int64(first), r.last.Int64())

	return fnCodepointsToString(ec.fnContext(ctx), []xdm.Sequence{rangeItems})
}

func (r integerRange) trim(ctx context.Context, ec *evalContext, window sequenceWindow) (integerRange, error) {
	one := big.NewInt(1)
	stop := r.size()
	stop.Add(stop, one)

	first, err := firstRangePosition(ctx, ec, stop, window.start)
	if err != nil {
		return integerRange{}, err
	}

	last := stop
	if window.bounded {
		last, err = firstRangePosition(ctx, ec, stop, window.end)
		if err != nil {
			return integerRange{}, err
		}
	}

	if first.Cmp(last) >= 0 {
		return integerRange{}, nil
	}

	startValue := new(big.Int).Add(r.first, first)
	startValue.Sub(startValue, one)

	endValue := new(big.Int).Add(r.first, last)
	endValue.Sub(endValue, big.NewInt(2))

	return integerRange{first: startValue, last: endValue}, nil
}

// Binary search uses the same integer-to-double position comparison as ordinary
// subsequence, including positions above the exactly representable 53-bit range.
// The search is bounded by the double exponent range even for huge integers.
func firstRangePosition(ctx context.Context, ec *evalContext, stop *big.Int, boundary float64) (*big.Int, error) {
	const (
		doubleInfinityExponent     = 1024
		doubleExactIntegerBoundary = 1 << xdm.PrecisionDouble
	)

	lo := big.NewInt(1)
	if boundary <= 1 {
		return lo, nil
	}

	if boundary <= doubleExactIntegerBoundary {
		position := big.NewInt(int64(boundary))
		if position.Cmp(stop) > 0 {
			position.Set(stop)
		}

		return position, nil
	}

	var hi *big.Int
	if math.IsInf(boundary, 1) {
		hi = new(big.Int).Lsh(big.NewInt(1), doubleInfinityExponent)
	} else {
		hi, _ = new(big.Float).SetFloat64(boundary).Int(nil)
	}

	if hi.Cmp(stop) > 0 {
		hi.Set(stop)
	}

	one := big.NewInt(1)

	var mid big.Int

	for lo.Cmp(hi) < 0 {
		if err := fnCountOp(ctx, ec); err != nil {
			return nil, err
		}

		mid.Add(lo, hi)
		mid.Rsh(&mid, 1)

		position, _ := mid.Float64()
		if position >= boundary {
			hi.Set(&mid)
		} else {
			lo.Add(&mid, one)
		}
	}

	return lo, nil
}
