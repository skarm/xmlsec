package xslt

import (
	"context"

	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/transform/xdm"
	"github.com/skarm/xmlsec/internal/transform/xpath"
	"github.com/skarm/xmlsec/internal/tree"
)

// An absorbing function can take its population directly from an open
// element. Its first parameter is used only as the input of one grouping
// instruction, which pulls records while the function's frame is active.
func planStreamFunctionGroup(sheet *Stylesheet, expr *xpath.Expression) *documentSelectionPlan {
	if expr == nil {
		return nil
	}

	call, ok := streamGroupingFunctionCall(expr.AST())
	if !ok || len(call.Args) == 0 {
		return nil
	}

	key := funcKey{Name: expr.StreamingFunctionName(call), Arity: len(call.Args)}

	fn := sheet.functions[key]
	if fn == nil || fn.Streamability != lexicon.StreamAbsorbing || fn.Cache || len(fn.paramTypes) == 0 {
		return nil
	}

	for _, arg := range call.Args[1:] {
		switch arg.(type) {
		case xpath.LiteralExpr, xpath.VariableExpr:
		default:
			return nil
		}
	}

	group := streamFunctionGroupBody(fn.Body)
	if group == nil || group.Select == nil || len(group.Sort) != 0 || !streamFunctionUsesPopulationOnly(sheet, group, fn.Params[0].Name) {
		return nil
	}

	path, ok := streamFunctionGroupPath(expr, call.Args[0], group.Select, fn.Params[0].Name, fn.paramTypes[0])
	if !ok {
		return nil
	}

	return &documentSelectionPlan{group: group, path: path}
}

func streamGroupingFunctionCall(expr xpath.Expr) (xpath.FunctionCall, bool) {
	if array, ok := expr.(xpath.ArrayConstructorExpr); ok && len(array.Items) == 1 {
		expr = array.Items[0]
	}

	return forkFunctionCall(expr)
}

func streamFunctionGroupBody(body []instruction) *forEachGroupInst {
	if len(body) != 1 {
		return nil
	}

	switch inst := body[0].(type) {
	case *forEachGroupInst:
		return inst
	case *literalResultElement:
		if len(inst.UseAttrSets) == 0 && streamFunctionConstantAttributes(inst.Attrs) {
			return streamFunctionGroupBody(inst.Body)
		}
	case *wherePopulatedInst:
		return streamFunctionGroupBody(inst.Body)
	case *forkInst:
		return streamForkGroup(inst)
	}

	return nil
}

func streamFunctionConstantAttributes(attrs []*literalAttribute) bool {
	for _, attr := range attrs {
		for _, part := range attr.Value.parts {
			if part.expr != nil {
				return false
			}
		}
	}

	return true
}

func streamFunctionUsesPopulationOnly(sheet *Stylesheet, group *forEachGroupInst, parameter string) bool {
	check := streamCheck{ctx: context.Background(), sheet: sheet}
	focus := xpath.StreamClass{Kinds: xpath.StreamNodes}
	scope := check.scope(focus, "")
	scope.xpath.Group = focus

	referenced := false
	scope.xpath.Variable = func(name xpath.QualifiedName) (xpath.StreamClass, bool) {
		key := name.Name
		if name.URI != "" {
			key = xdm.ClarkName(name.URI, name.Name)
		}

		referenced = referenced || key == parameter

		return xpath.StreamClass{}, true
	}

	scope.expression(group.GroupBy)
	scope.expression(group.GroupAdjacent)
	scope.avt(group.Collation)
	scope.pattern(group.GroupStartingWith, "streamed function grouping")
	scope.pattern(group.GroupEndingWith, "streamed function grouping")
	scope.body(group.Body)

	return !referenced && check.failure() == nil
}

func streamFunctionGroupPath(call *xpath.Expression, arg xpath.Expr, selectExpr *xpath.Expression, parameter string, typ xdm.SequenceType) ([]tree.RecordStep, bool) {
	// The stream is provided by the group, so the first parameter is
	// otherwise a shell (.) or an empty node sequence (child::...).
	switch selection := selectExpr.AST().(type) {
	case xpath.VariableExpr:
		kind, isNode := typ.ItemTest.(xdm.TypeTest)
		element, typed := typ.ItemTest.(xdm.ElementTest)

		_, anyItem := typ.ItemTest.(xdm.AnyItemTest)
		if selectExpr.StreamingVariableKey(selection) != parameter || typ.Occurrence != xdm.OccurrenceZeroOrMore ||
			!(isNode && kind.Kind == xdm.NodeKindNode || typed && element.TypeName == "" || anyItem) {
			return nil, false
		}

		if typed && element.Name != "" {
			step, ok := singleStreamFunctionStep(call, arg)
			if !ok || step[0].AnyLocal || step[0].AnyNamespace || "Q{"+step[0].Space+"}"+step[0].Local != element.Name {
				return nil, false
			}
		}

		switch child := arg.(type) {
		case xpath.LocationPath:
			if !child.Absolute {
				return singleStreamFunctionStep(call, child)
			}
		case *xpath.LocationPath:
			if !child.Absolute {
				return singleStreamFunctionStep(call, child)
			}
		}
	case xpath.PathExpr:
		variable, ok := selection.Filter.(xpath.VariableExpr)

		element, typedElement := typ.ItemTest.(xdm.ElementTest)
		if !ok || selectExpr.StreamingVariableKey(variable) != parameter ||
			!typedElement || element.Name != "" || element.TypeName != "" || typ.Occurrence != xdm.OccurrenceExactlyOne {
			return nil, false
		}

		switch arg.(type) {
		case xpath.ContextItemExpr, *xpath.ContextItemExpr:
			return singleStreamFunctionStep(selectExpr, selection.Path)
		}
	}

	return nil, false
}

func singleStreamFunctionStep(expr *xpath.Expression, ast xpath.Expr) ([]tree.RecordStep, bool) {
	path, ok := expr.StreamingChildPath(ast)
	if !ok || len(path) != 1 || path[0].Descendants || path[0].Position != 0 {
		return nil, false
	}

	return path, true
}

func (s *documentStreamDispatch) functionGrouping(ctx context.Context) error {
	plan := s.functionGroup
	s.functionGroup = nil

	return s.consumeGroup(ctx, plan)
}
