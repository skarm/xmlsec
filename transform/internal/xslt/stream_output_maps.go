package xslt

import (
	"slices"
	"strconv"

	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/transform/xpath"
	"github.com/skarm/xmlsec/internal/tree"
)

// A map may have several consuming entries over the same population.
// Project their atomic columns together, retaining no input nodes.
type streamColumns struct {
	path  []tree.RecordStep
	outer bool
	row   xpath.MapConstructorExpr
}

func (c *streamColumns) column(e *xpath.Expression, x xpath.Expr) (xpath.Expr, bool) {
	if call, ok := forkFunctionCall(x); ok && len(call.Args) == 1 {
		name, builtin := e.StreamingFunction(call)
		if !builtin || name != sourceAggregateMinimum && name != sourceAggregateMaximum {
			return nil, false
		}

		inner, ok := c.column(e, call.Args[0])
		call.Args = []xpath.Expr{inner}

		return call, ok
	}

	step, ok := x.(xpath.PathStepExpr)
	if !ok || step.DescOrSelf {
		return nil, false
	}

	conversion, ok := forkFunctionCall(step.Right)
	if !ok || len(conversion.Args) != 0 {
		return nil, false
	}

	name, builtin := e.StreamingFunction(conversion)
	if !builtin || name != fnNameString && name != lexicon.TypeNumber {
		return nil, false
	}

	path, outer, local := columnPopulation(e, step)
	if len(path) == 0 {
		return nil, false
	}

	if c.path != nil && (!slices.EqualFunc(c.path, path, func(a, b tree.RecordStep) bool {
		return a.Name == b.Name && a.AnyLocal == b.AnyLocal && a.AnyNamespace == b.AnyNamespace && a.Descendants == b.Descendants && a.Position == b.Position && a.MatchAttributes == nil && b.MatchAttributes == nil
	}) || c.outer != outer) {
		return nil, false
	}

	c.path, c.outer = path, outer
	key := xpath.LiteralExpr{Value: strconv.Itoa(len(c.row.Pairs))}
	c.row.Pairs = append(c.row.Pairs, xpath.MapConstructorPair{Key: key, Value: local})

	return xpath.LookupExpr{Expr: xpath.VariableExpr{Name: streamProjectionInput}, Key: key}, true
}

func columnPopulation(e *xpath.Expression, step xpath.PathStepExpr) ([]tree.RecordStep, bool, xpath.Expr) {
	if call, ok := forkFunctionCall(step.Left); ok && len(call.Args) == 1 {
		name, builtin := e.StreamingFunction(call)
		if builtin && name == fnNameOutermost {
			path, ok := e.StreamingSingleDescendantPath(call.Args[0])
			if ok {
				return path, true, step.Right
			}
		}
	}

	path, ok := e.StreamingChildPath(step.Left)
	if !ok || len(path) < 3 {
		return nil, false, nil
	}

	steps := outputPath(step.Left).Steps
	step.Left = xpath.LocationPath{Steps: steps[len(steps)-1:]}

	return path[:len(path)-1], false, step
}

func (p *streamOutputPlan) mapExpression(e *xpath.Expression) bool {
	m, ok := e.AST().(xpath.MapConstructorExpr)
	if !ok || p.projection != nil || len(m.Pairs) < 2 {
		return false
	}

	m.Pairs = slices.Clone(m.Pairs)

	var c streamColumns

	for i, pair := range m.Pairs {
		if !outputLocal(e, pair.Key) {
			return false
		}

		value, ok := c.column(e, pair.Value)
		if !ok {
			return false
		}

		m.Pairs[i].Value = value
	}

	cont, err := e.CompileFragment(m)

	return err == nil && p.installColumns(&c, &streamConstructorProjection{expression: e, continuation: cont})
}

func (p *streamOutputPlan) sharedMap(m *mapInst) bool {
	if p.projection != nil || len(m.Body) < 2 {
		return false
	}

	var c streamColumns

	plan := &streamConstructorProjection{related: make(map[*xpath.Expression]*xpath.Expression)}

	for _, inst := range m.Body {
		entry, ok := inst.(*mapEntryInst)
		if !ok || entry.Select == nil || !outputIndependent(entry.Key) {
			return false
		}

		e := entry.Select

		value, ok := c.column(e, e.AST())
		if !ok {
			return false
		}

		cont, err := e.CompileFragment(value)
		if err != nil {
			return false
		}

		if plan.expression == nil {
			plan.expression, plan.continuation = e, cont
		} else {
			plan.related[e] = cont
		}
	}

	return p.installColumns(&c, plan)
}

func (p *streamOutputPlan) installColumns(c *streamColumns, plan *streamConstructorProjection) bool {
	row, err := plan.expression.CompileFragment(c.row)
	if err != nil {
		return false
	}

	plan.whenTrue = streamProjectionBranch{path: c.path, mapRight: row, outermost: c.outer}
	p.projection, p.targeted = plan, true

	return true
}
