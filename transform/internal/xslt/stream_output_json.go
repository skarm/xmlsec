package xslt

import (
	"slices"

	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/transform/xdm"
	"github.com/skarm/xmlsec/internal/transform/xpath"
)

func (p *streamOutputPlan) planJSON(e *xpath.Expression) bool {
	call, ok := forkFunctionCall(e.AST())
	if !ok || len(call.Args) < 1 || len(call.Args) > 2 {
		return false
	}

	if name, builtin := e.StreamingFunction(call); !builtin || name != streamFnXMLToJSON {
		return false
	}

	if p.planJSONChildren(e, call) {
		return true
	}

	if _, dot := call.Args[0].(xpath.ContextItemExpr); !dot {
		path, ok := e.StreamingPositionalChildPath(call.Args[0])
		if !ok || len(path) != 1 || !path[0].AnyLocal || !path[0].AnyNamespace || len(outputPath(call.Args[0]).Steps[0].Predicates) > 0 {
			return false
		}
	}

	if len(call.Args) == 2 {
		opts, ok := call.Args[1].(xpath.MapConstructorExpr)
		if !ok || len(opts.Pairs) != 1 {
			return false
		}

		key, ok := opts.Pairs[0].Key.(xpath.LiteralExpr)
		if !ok || key.Value != "indent" {
			return false
		}

		flag, ok := forkFunctionCall(opts.Pairs[0].Value)
		if !ok || len(flag.Args) > 0 {
			return false
		}

		name, builtin := e.StreamingFunction(flag)
		if !builtin || name != lexicon.ValueTrue && name != lexicon.ValueFalse {
			return false
		}

		p.indentJSON = name == lexicon.ValueTrue
	}

	p.jsonComposite = true
	p.projection = &streamConstructorProjection{expression: e}

	return true
}

// The second result identifies a trailing [1] on the descendant step.
func jsonChildPredicate(path xpath.LocationPath) (xpath.Expr, bool) {
	steps := path.Steps
	if !path.Absolute || len(steps) == 0 {
		return nil, false
	}

	kind, ok := steps[0].NodeTest.(xdm.TypeTest)
	if !ok || kind.Kind != xdm.NodeKindNode {
		return nil, false
	}

	if len(steps) == 1 && steps[0].Axis == xpath.AxisDescendant && len(steps[0].Predicates) == 2 && streamPositiveInt(steps[0].Predicates[1]) == 1 {
		return steps[0].Predicates[0], true
	}

	if len(steps) != 3 || steps[0].Axis != xpath.AxisDescendantOrSelf || len(steps[0].Predicates) != 0 || len(steps[1].Predicates) != 1 || len(steps[2].Predicates) != 0 {
		return nil, false
	}

	for _, step := range steps[1:] {
		n, ok := step.NodeTest.(xdm.NameTest)
		if !ok || n.Local != "*" || n.Prefix != "" || n.URIQualified || step.Axis != xpath.AxisChild {
			return nil, false
		}
	}

	return steps[1].Predicates[0], false
}

func (p *streamOutputPlan) planJSONChildren(e *xpath.Expression, call xpath.FunctionCall) bool {
	test, first := jsonChildPredicate(outputPath(call.Args[0]))

	eq, ok := test.(xpath.BinaryExpr)
	if !ok || eq.Op != xpath.TokenEquals {
		return false
	}

	if _, ok := eq.Right.(xpath.LiteralExpr); !ok {
		return false
	}

	attr := outputPath(eq.Left)
	if first {
		if len(attr.Steps) != 2 || attr.Steps[0].Axis != xpath.AxisParent || len(attr.Steps[0].Predicates) != 0 {
			return false
		}

		// Only an unconstrained parent::node() can be removed.
		parent, ok := attr.Steps[0].NodeTest.(xdm.TypeTest)
		if !ok || parent.Kind != xdm.NodeKindNode || attr.Absolute {
			return false
		}

		attr.Steps = attr.Steps[1:]
	}

	if !streamStartTagAttribute(attr) {
		return false
	}

	eq.Left = attr

	filter, err := e.CompileFragment(eq)
	if err != nil {
		return false
	}

	call.Args = slices.Clone(call.Args)
	call.Args[0] = xpath.VariableExpr{Name: streamProjectionInput}

	cont, err := e.CompileFragment(call)
	if err != nil {
		return false
	}

	p.jsonChild, p.jsonFirst, p.jsonComposite = filter, first, true
	p.projection = &streamConstructorProjection{expression: e, continuation: cont}

	return true
}

// xml-to-json accepts at most one node. Retaining two matches suffices
// for the normal function conversion to report a cardinality error.
func (s *documentStreamDispatch) readJSONChildren(p *streamOutputPlan, value *streamForkValue) error {
	var items xdm.ItemSlice

	limit := 2
	if p.jsonFirst {
		limit = 1
	}

	var visit func(xdm.Node) error

	visit = func(n xdm.Node) error {
		if n == nil || len(items) >= limit {
			return nil
		}

		if (p.jsonFirst || n.Type() == xdm.ElementNode) && n.Parent() != nil {
			yes, err := s.ec.evalXPathEBV(s.ctx, p.jsonChild, n.Parent())
			if err != nil {
				return err
			}

			if yes {
				node, err := s.ec.copyFunctionNode(s.ctx, n)
				if err != nil {
					return err
				}

				items = append(items, xdm.NodeItem{Node: node})
			}
		}

		for child := range xdm.Children(n) {
			if err := visit(child); err != nil {
				return err
			}
		}

		return nil
	}
	err := s.visitDescendants(func(xdm.Node) error { return nil }, visit)
	value.sequence, value.continuation = items, p.projection.continuation

	return err
}
