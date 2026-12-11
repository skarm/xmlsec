package xpath

import (
	"context"
	"errors"
	"math/big"
	"strings"

	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/transform/xdm"
)

// Reuse a proven pure element-name projection on the right of a quantified
// equality. The loop changes only its bound variable, whereas the projection
// reads a scope-independent path in the unchanged focus. Evaluate it lazily
// so an empty domain or an earlier error keeps ordinary evaluation semantics.
func (v *vm) evalQuantified(ctx context.Context, ec *evalContext, expr QuantifiedExpr) (xdm.Sequence, error) {
	test, comparison, projection, ok := v.quantifiedNameProjection(ctx, ec, expr)
	if !ok {
		return evalQuantifiedExpr(v.evalExpr, ctx, ec, expr)
	}

	var (
		cached   xdm.Sequence
		computed bool
	)

	operands := func(ctx context.Context, scope *evalContext, operand Expr) (xdm.Sequence, error) {
		ref, ok := operand.(compiledExprRef)
		if !ok || ref != projection {
			return v.evalExpr(ctx, scope, operand)
		}

		if computed {
			return cached, ctx.Err()
		}

		result, err := v.evalExpr(ctx, scope, operand)
		if err == nil {
			cached, computed = result, true
		}

		return result, err
	}
	compare := func(ctx context.Context, scope *evalContext, _ Expr) (xdm.Sequence, error) {
		return evalGeneralComparison(operands, ctx, scope, comparison)
	}
	evaluate := func(ctx context.Context, scope *evalContext, operand Expr) (xdm.Sequence, error) {
		if ref, ok := operand.(compiledExprRef); ok && ref == test {
			return evalWith(compare, ctx, scope, operand)
		}

		return v.evalExpr(ctx, scope, operand)
	}

	return evalQuantifiedExpr(evaluate, ctx, ec, expr)
}

func (v *vm) quantifiedNameProjection(ctx context.Context, ec *evalContext, expr QuantifiedExpr) (compiledExprRef, BinaryExpr, compiledExprRef, bool) {
	test, ok := expr.Satisfies.(compiledExprRef)
	if !ok || len(expr.Bindings) != 1 || ec.schemaDeclarations != nil {
		return compiledExprRef{}, BinaryExpr{}, compiledExprRef{}, false
	}

	comparison, ok := v.program.instructions[test.index].payload.(BinaryExpr)
	if !ok || comparison.Op != TokenEquals {
		return compiledExprRef{}, BinaryExpr{}, compiledExprRef{}, false
	}

	variable, ok := instructionExpr[VariableExpr](v, comparison.Left)
	if !ok || variable.Prefix != "" || variable.Name != expr.Bindings[0].Var {
		return compiledExprRef{}, BinaryExpr{}, compiledExprRef{}, false
	}

	projection, ok := comparison.Right.(compiledExprRef)
	if !ok {
		return compiledExprRef{}, BinaryExpr{}, compiledExprRef{}, false
	}

	call, ok := instructionExpr[FunctionCall](v, projection)
	if !ok || len(call.Args) != builtinArityOne || !isPureElementNameCall(ctx, ec, call) {
		return compiledExprRef{}, BinaryExpr{}, compiledExprRef{}, false
	}

	path, ok := instructionExpr[vmLocationPathExpr](v, call.Args[0])

	return test, comparison, projection, ok && v.scopeIndependentPath(ec, path)
}

func isPureElementNameCall(ctx context.Context, ec *evalContext, call FunctionCall) bool {
	name := call.Name

	var uri string

	if call.Prefix == "" {
		if !strings.HasPrefix(name, lexicon.EQNamePrefix) {
			return false
		}

		var ok bool

		uri, name, ok = strings.Cut(name[len(lexicon.EQNamePrefix):], "}")
		if !ok {
			return false
		}
	} else {
		var err error

		uri, err = resolvePrefix(ec, call.Prefix)
		if err != nil {
			return false
		}
	}

	f, ok := ec.fnsNS[QualifiedName{URI: uri, Name: name}].(interface {
		PureElementNameProjection(context.Context) bool
	})

	return ok && f.PureElementNameProjection(ctx)
}

var errFLWORItemFound = errors.New("FLWOR result is not empty")

// When a comparison only needs to know whether a for expression yielded any
// items, stop the tuple pipeline on its first nonempty return. The expression
// that produces the tuples is still evaluated normally. Eligibility checks the
// return expression because later iterations must not have observable callbacks.
func (v *vm) evalFLWOREmptyComparison(ctx context.Context, ec *evalContext, e BinaryExpr) (xdm.Sequence, bool, error) {
	if e.Op != TokenEquals && e.Op != TokenEq {
		return nil, false, nil
	}

	zero, ok := instructionExpr[LiteralExpr](v, e.Right)
	if !ok {
		return nil, false, nil
	}

	value, ok := zero.Value.(*big.Int)
	if !ok || value.Sign() != 0 {
		return nil, false, nil
	}

	call, ok := instructionExpr[FunctionCall](v, e.Left)
	if !ok || rangeConsumerName(ec, call) != fnNameCount {
		return nil, false, nil
	}

	forExpr, ok := instructionExpr[FLWORExpr](v, call.Args[0])
	if !ok || len(forExpr.Clauses) != 1 {
		return nil, false, nil
	}

	binding, ok := forExpr.Clauses[0].(ForClause)
	if !ok || !v.isPureFLWORReturn(ec, forExpr.Return, VariableKey(binding.Var, ec.namespaces)) {
		return nil, false, nil
	}

	inner := *ec
	// count() and its FLWOR argument each take an expression frame.
	inner.depth += 2

	if inner.maxRecursionDepth > disabledLocalRecursionLimit && inner.depth > inner.maxRecursionDepth {
		return nil, true, ErrRecursionLimit
	}

	consumer := tupleConsumerFunc(func(scope *variableScope) error {
		oldScope := inner.pushScope(scope)
		result, err := v.evalExpr(ctx, &inner, forExpr.Return)
		inner.restoreScope(oldScope)

		if err != nil {
			return err
		}

		if xdm.SequenceLen(result) != 0 {
			return errFLWORItemFound
		}

		return nil
	})

	err := iterateFLWORClauses(v.evalExpr, ctx, &inner, forExpr.Clauses, 0, inner.vars, consumer)
	if err != nil && !errors.Is(err, errFLWORItemFound) {
		return nil, true, err
	}

	return xdm.SingleBoolean(err == nil), true, ctx.Err()
}

func (v *vm) isPureFLWORReturn(ec *evalContext, expr Expr, binding string) bool {
	payload, ok := instructionExpr[Expr](v, expr)
	if !ok {
		return false
	}

	switch e := payload.(type) {
	case LiteralExpr:
		return true
	case SequenceExpr:
		return len(e.Items) == 0
	case VariableExpr:
		key := VariableKey(e.Name, ec.namespaces)
		if key == binding {
			return true
		}

		// Looking up an existing local binding has no variable resolver call.
		if ec.vars == nil {
			return false
		}

		_, found := ec.vars.Lookup(key)

		return found
	case BinaryExpr:
		switch e.Op {
		case TokenEquals, TokenEq, TokenStar, TokenDiv, TokenMod:
			return v.isPureFLWORReturn(ec, e.Left, binding) && v.isPureFLWORReturn(ec, e.Right, binding)
		}
	case FunctionCall:
		if len(e.Args) == 1 && localFunctionName(ec, e.Prefix, e.Name) == nameFloor && !builtinFunctionShadowed(ec, e, nameFloor) {
			return v.isPureFLWORReturn(ec, e.Args[0], binding)
		}
	case IfExpr:
		return v.isPureFLWORReturn(ec, e.Cond, binding) && v.isPureFLWORReturn(ec, e.Then, binding) && v.isPureFLWORReturn(ec, e.Else, binding)
	}

	return false
}

// For bindings change the variable scope without changing the focus. Reuse
// later, scope-independent location paths across tuples of one FLWOR
// evaluation. Evaluate on first use, so an empty preceding binding suppresses
// the same evaluations and errors as the ordinary tuple pipeline.
func (v *vm) evalFLWOR(ctx context.Context, ec *evalContext, e FLWORExpr) (xdm.Sequence, error) {
	if len(e.Clauses) < 2 || ec.schemaDeclarations != nil {
		return evalFLWOR(v.evalExpr, ctx, ec, e)
	}

	type cachedDomain struct {
		result   xdm.Sequence
		computed bool
	}

	var domains map[compiledExprRef]cachedDomain

	for _, clause := range e.Clauses[1:] {
		binding, ok := clause.(ForClause)
		if !ok {
			continue
		}

		ref, ok := binding.Expr.(compiledExprRef)
		if !ok {
			continue
		}

		if path, ok := instructionExpr[vmLocationPathExpr](v, ref); ok && v.scopeIndependentPath(ec, path) {
			if domains == nil {
				domains = make(map[compiledExprRef]cachedDomain)
			}

			domains[ref] = cachedDomain{}
		}
	}

	if len(domains) == 0 {
		return evalFLWOR(v.evalExpr, ctx, ec, e)
	}

	evaluate := func(ctx context.Context, ec *evalContext, expr Expr) (xdm.Sequence, error) {
		ref, ok := expr.(compiledExprRef)
		if !ok {
			return v.evalExpr(ctx, ec, expr)
		}

		domain, cached := domains[ref]
		if !cached {
			return v.evalExpr(ctx, ec, expr)
		}

		if domain.computed {
			return domain.result, ctx.Err()
		}

		seq, err := v.evalExpr(ctx, ec, expr)
		if err == nil {
			domains[ref] = cachedDomain{result: seq, computed: true}
		}

		return seq, err
	}

	return evalFLWOR(evaluate, ctx, ec, e)
}

func (v *vm) scopeIndependentPath(ec *evalContext, path vmLocationPathExpr) bool {
	for _, step := range path.Steps {
		switch step.NodeTest.(type) {
		case xdm.NameTest, xdm.TypeTest, xdm.PITest:
		default:
			return false
		}

		for _, predicate := range step.Predicates {
			if !v.scopeIndependentPathOperand(ec, predicate) {
				return false
			}
		}
	}

	return true
}

// Keep eligibility structural. Variable lookups, dynamic calls and other
// operations with host callbacks or dependencies require ordinary evaluation.
func (v *vm) scopeIndependentPathOperand(ec *evalContext, expr Expr) bool {
	payload, ok := instructionExpr[Expr](v, expr)
	if !ok {
		return false
	}

	switch e := payload.(type) {
	case LiteralExpr, RootExpr, ContextItemExpr, vmPositionPredicateExpr:
		return true
	case vmLocationPathExpr:
		return v.scopeIndependentPath(ec, e)
	case FunctionCall:
		name := localFunctionName(ec, e.Prefix, e.Name)
		switch name {
		case fnNameContains, fnNameStartsWith, fnNameEndsWith:
			if len(e.Args) != builtinArityTwo || builtinFunctionShadowed(ec, e, name) {
				return false
			}

			return v.scopeIndependentPathOperand(ec, e.Args[0]) && v.scopeIndependentPathOperand(ec, e.Args[1])
		}
	}

	return false
}
