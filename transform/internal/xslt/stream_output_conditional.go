package xslt

import (
	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/transform/xpath"
)

// Select the forward path before opening the input. The continuation of
// the selected arm alone runs after the XML has been validated.
func (p *streamOutputPlan) conditionalOutput(e *xpath.Expression, apply bool) bool {
	plan := &streamConstructorProjection{expression: e}
	syntax := e.AST()
	wrap := func(x xpath.Expr) xpath.Expr { return x }

	switch v := syntax.(type) {
	case xpath.SimpleMapExpr:
		syntax = v.Left
		wrap = func(x xpath.Expr) xpath.Expr {
			v.Left = x
			return v
		}
	case xpath.FunctionCall:
		name, builtin := e.StreamingFunction(v)
		if !builtin || name != sourceAggregateCount || len(v.Args) != 1 {
			return false
		}

		syntax = v.Args[0]
		wrap = func(x xpath.Expr) xpath.Expr {
			v.Args = []xpath.Expr{x}
			return v
		}
	}

	cond, ok := syntax.(xpath.IfExpr)
	if !ok {
		return false
	}

	if outputLocal(e, cond.Cond) {
		test, err := e.CompileFragment(cond.Cond)
		if err != nil || !plan.whenTrue.outputArm(e, wrap(cond.Then), apply) || !plan.whenFalse.outputArm(e, wrap(cond.Else), apply) {
			return false
		}

		plan.condition = test
	} else if !plan.whenTrue.outputArm(e, e.AST(), false) || !outputLocal(e, cond.Then) || !outputLocal(e, cond.Else) {
		return false
	}

	p.projection, p.targeted = plan, true

	return true
}

func (p *streamProjectionBranch) outputArm(e *xpath.Expression, arm xpath.Expr, apply bool) bool {
	if !outputLocal(e, arm) {
		var ok bool
		if apply {
			arm, ok = outputMap(e, arm, xpath.FunctionCall{Name: "Q{" + xpath.NSFn + "}" + lexicon.FnSnapshot}, p, false)
		} else {
			arm, ok = outputProjection(e, arm, p)
		}

		if !ok || p.firstText || p.allText {
			return false
		}
	}

	cont, err := e.CompileFragment(arm)
	p.continuation = cont

	return err == nil
}
