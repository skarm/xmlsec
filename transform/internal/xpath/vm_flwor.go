package xpath

import (
	"context"

	"github.com/skarm/xmlsec/transform/internal/xdm"
)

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
