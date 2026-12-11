package xslt

import (
	"context"
	"slices"

	"github.com/skarm/xmlsec/internal/transform/xdm"
	"github.com/skarm/xmlsec/internal/transform/xpath"
)

// The space prevents an XPath variable in the stylesheet from shadowing the
// internal binding for the projected domain.
const streamQuantifierDomain = "stream quantifier domain"

type streamProjectionQuantifier struct {
	domain *xpath.Expression
	test   *xpath.Expression
	some   bool
}

func (p *streamProjectionBranch) planQuantifier(expr *xpath.Expression, quantified xpath.QuantifiedExpr) bool {
	if len(quantified.Bindings) != 1 {
		return false
	}

	population, local, ok := streamQuantifierPopulation(expr, quantified.Bindings[0].Domain)
	if !ok {
		return false
	}

	path, ok := expr.StreamingCountPath(population)
	if !ok || path[0].Descendants && len(path) != 1 {
		return false
	}

	domain, err := expr.CompileFragment(local)
	if err != nil {
		return false
	}

	quantified.Bindings = slices.Clone(quantified.Bindings)
	quantified.Bindings[0].Domain = xpath.VariableExpr{Name: streamQuantifierDomain}

	test, err := expr.CompileFragment(quantified)
	if err != nil || !streamProjectionLocalExpression(test) {
		return false
	}

	focus := xpath.StreamClass{Posture: xpath.StreamStriding, Kinds: xpath.StreamDocument}

	class := test.ClassifyStream(xpath.StreamContext{Focus: focus, Current: focus})
	if class.Posture != xpath.StreamGrounded || class.Sweep != xpath.StreamMotionless {
		return false
	}

	p.path = path
	p.quantifier = &streamProjectionQuantifier{domain: domain, test: test, some: quantified.Some}

	return true
}

func streamQuantifierPopulation(expr *xpath.Expression, population xpath.Expr) (xpath.Expr, xpath.Expr, bool) {
	var projection xpath.Expr

	switch selection := population.(type) {
	case xpath.PathStepExpr:
		if selection.DescOrSelf {
			return nil, nil, false
		}

		population, projection = selection.Left, selection.Right
	case xpath.SimpleMapExpr:
		population, projection = selection.Left, selection.Right
	default:
		return population, xpath.ContextItemExpr{}, true
	}

	// Each admitted projection returns atomic values. A slash step that
	// mixes nodes and atomic values across records needs global validation.
	call, ok := forkFunctionCall(projection)
	if !ok || len(call.Args) != 0 {
		return nil, nil, false
	}

	name, builtin := expr.StreamingFunction(call)

	return population, projection, builtin && (name == fnNameString || name == fnNameData)
}

func (ec *execContext) evaluateStreamQuantifier(ctx context.Context, plan *streamProjectionQuantifier, record, document xdm.Node) (bool, error) {
	domain, err := ec.evalXPath(ctx, plan.domain, record)
	if err != nil {
		return false, err
	}

	ec.pushVarScope()
	defer ec.popVarScope()

	ec.setVar(streamQuantifierDomain, domain.Sequence())
	ec.setIterateContext(xdm.NodeItem{Node: document}, 1)
	ec.size = 1

	result, err := ec.evalXPathEBV(ctx, plan.test, document)

	return result == plan.some, err
}
