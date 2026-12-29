package xslt

import (
	"slices"

	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/transform/xdm"
	"github.com/skarm/xmlsec/internal/transform/xpath"
	"github.com/skarm/xmlsec/internal/tree"
)

// Split path expressions at the first independently readable record.
// Mapping and predicates below that boundary run with the actual record
// as focus. An enclosing positional filter still sees the combined result.
func (ss *Stylesheet) principalFunctionBody(body []instruction) *streamConstructorProjection {
	if len(body) != 1 {
		return nil
	}

	var e *xpath.Expression

	switch v := body[0].(type) {
	case *literalResultElement:
		if len(v.Attrs)+len(v.UseAttrSets) == 0 {
			return ss.principalFunctionBody(v.Body)
		}
	case *ifInst:
		if ss.documentInspection(v.Test) {
			return ss.principalFunctionBody(v.Body)
		}
	case *copyOfInst:
		if streamRecordResultCopy(v) {
			e = v.Select
		}
	case *forEachInst:
		if len(v.Sort) == 0 && outputRecordBody(v.Body, streamModeUse{ancestorMetadata: true}) {
			e = v.Select
		}
	}

	if e == nil {
		return nil
	}

	plan := ss.principalFunctionExpression(e)
	if _, loop := body[0].(*forEachInst); loop && plan != nil && !plan.whenTrue.snapshotSelection(e) {
		return nil
	}

	return plan
}

func (ss *Stylesheet) principalFunctionExpression(e *xpath.Expression) *streamConstructorProjection {
	plan := &streamConstructorProjection{expression: e}

	x := e.AST()
	if pred, ok := x.(xpath.FilterExpr); ok {
		if len(pred.Predicates) != 1 {
			return nil
		}

		if _, ok := pred.Predicates[0].(xpath.LiteralExpr); !ok {
			return nil
		}

		x = pred.Expr
		pred.Expr = xpath.VariableExpr{Name: streamProjectionInput}

		cont, err := e.CompileFragment(pred)
		if err != nil {
			return nil
		}

		plan.continuation = cont
	}

	if call, ok := forkFunctionCall(x); ok && len(call.Args) == 1 {
		if inner := ss.documentCopyPath(e, call); inner != nil {
			path, ok := inner.StreamingPositionalChildPath(inner.AST())
			if ok && len(path) > 1 {
				plan.whenTrue = streamProjectionBranch{path: path, copyNodes: true}
				return plan
			}
		}
	}

	path, local := ss.principalRecordPath(e, x)
	if len(path) < 2 || local == nil {
		path, local = ss.recordSubpath(e, x)
	}

	if len(path) < 2 || local == nil {
		return nil
	}

	fragment, err := e.CompileFragment(local)
	if err != nil {
		return nil
	}

	plan.whenTrue = streamProjectionBranch{path: path, mapRight: fragment, keepAncestors: true, copyNodes: true}

	return plan
}

func (ss *Stylesheet) documentInspection(e *xpath.Expression) bool {
	call, ok := forkFunctionCall(e.AST())
	if !ok || len(call.Args) != 1 {
		return false
	}

	if _, ok := call.Args[0].(xpath.ContextItemExpr); !ok {
		return false
	}

	fn := ss.functions[funcKey{Name: e.StreamingFunctionName(call), Arity: 1}]
	if fn == nil || fn.Streamability != lexicon.StreamInspection || len(fn.Body) != 1 {
		return false
	}

	seq, ok := fn.Body[0].(*xslSequenceInst)
	if !ok || seq.Select == nil {
		return false
	}

	_, ok = seq.Select.AST().(xpath.InstanceOfExpr)

	return ok
}

// Inlining the copy bypasses normal argument conversion. Accept only
// parameter types that always admit the single input document.
func acceptsAnyDocument(t xdm.SequenceType) bool {
	switch test := t.ItemTest.(type) {
	case xdm.AnyItemTest:
		return true
	case xdm.TypeTest:
		return test.Kind == xdm.NodeKindNode
	case xdm.DocumentTest:
		return test.Inner == nil
	}

	return false
}

func (ss *Stylesheet) documentCopyPath(e *xpath.Expression, call xpath.FunctionCall) *xpath.Expression {
	fn := ss.functions[funcKey{Name: e.StreamingFunctionName(call), Arity: 1}]
	if fn == nil || fn.Cache || len(fn.Body) != 1 || fn.As != "" {
		return nil
	}

	if len(fn.paramTypes) != 1 || !acceptsAnyDocument(fn.paramTypes[0]) {
		return nil
	}

	arg := call.Args[0]
	if inner, ok := forkFunctionCall(arg); ok && len(inner.Args) == 1 {
		if name, builtin := e.StreamingFunction(inner); !builtin || name != lexicon.FnCopyOf {
			return nil
		}

		arg = inner.Args[0]
	}

	if _, ok := arg.(xpath.ContextItemExpr); !ok {
		return nil
	}

	copyInst, ok := fn.Body[0].(*copyOfInst)
	if !ok || !streamRecordResultCopy(copyInst) || !copyInst.CopyNamespaces || copyInst.Validation != "" {
		return nil
	}

	expr, ok := copyInst.Select.AST().(xpath.PathExpr)
	if !ok || expr.Path == nil {
		return nil
	}

	param, ok := expr.Filter.(xpath.VariableExpr)
	if !ok || copyInst.Select.StreamingVariableKey(param) != fn.Params[0].Name {
		return nil
	}

	inner, err := copyInst.Select.CompileFragment(*expr.Path)
	if err != nil {
		return nil
	}

	return inner
}

func (ss *Stylesheet) principalRecordPath(e *xpath.Expression, x xpath.Expr) ([]tree.RecordStep, xpath.Expr) {
	switch v := x.(type) {
	case xpath.PathExpr:
		if v.Path == nil || !boundedStreamModePath(*v.Path, streamModeUse{}) {
			return nil, nil
		}

		path, local := ss.principalRecordPath(e, v.Filter)
		v.Filter = local

		return path, v
	case xpath.FunctionCall:
		name, builtin := e.StreamingFunction(v)
		if !builtin || name != fnNameOutermost || len(v.Args) != 1 {
			return nil, nil
		}

		path, local := ss.principalRecordPath(e, v.Args[0])
		v.Args = []xpath.Expr{local}

		return path, v
	case xpath.PathStepExpr:
		if v.DescOrSelf {
			return nil, nil
		}

		prefix, ok := e.StreamingPositionalChildPath(v.Left)
		if ok && len(prefix) == 1 {
			return ss.recordFunctionArgument(e, v.Right, prefix)
		}

		path, local := ss.principalRecordPath(e, v.Left)
		if !outputRecordMapping(v.Right) {
			return nil, nil
		}

		v.Left = local

		return path, v
	default:
		return ss.principalRecordSteps(e, outputPath(x))
	}
}

func (ss *Stylesheet) principalRecordSteps(e *xpath.Expression, path xpath.LocationPath) ([]tree.RecordStep, xpath.Expr) {
	if len(path.Steps) < 2 {
		return nil, nil
	}

	prefix := xpath.LocationPath{Steps: slices.Clone(path.Steps[:2])}

	var tests []xpath.Expr
	if len(prefix.Steps[1].Predicates) > 1 {
		tests = prefix.Steps[1].Predicates[1:]
		prefix.Steps[1].Predicates = prefix.Steps[1].Predicates[:1]
	}

	if preds := prefix.Steps[1].Predicates; len(preds) == 1 {
		if and, ok := preds[0].(xpath.BinaryExpr); ok && and.Op == xpath.TokenAnd && ss.inspectionComparison(e, and.Right) {
			tests = append([]xpath.Expr{and.Right}, tests...)

			test, ok := and.Left.(xpath.BinaryExpr)
			if !ok || test.Op != xpath.TokenEquals {
				return nil, nil
			}

			call, ok := forkFunctionCall(test.Left)

			name, builtin := e.StreamingFunction(call)
			if !ok || !builtin || name != lexicon.FnPosition || len(call.Args) != 0 || streamPositiveInt(test.Right) == 0 {
				return nil, nil
			}

			prefix.Steps[1].Predicates = []xpath.Expr{test.Right}
		}
	}

	records, ok := e.StreamingPositionalChildPath(prefix)
	if !ok {
		return nil, nil
	}

	var local xpath.Expr = xpath.ContextItemExpr{}

	if len(tests) > 0 {
		if records[1].Position == 0 {
			return nil, nil
		}

		local = xpath.FilterExpr{Expr: local, Predicates: tests}
	}

	if len(path.Steps) > 2 {
		rest := xpath.LocationPath{Steps: path.Steps[2:]}
		if !boundedStreamModePath(rest, streamModeUse{}) {
			return nil, nil
		}

		local = xpath.PathExpr{Filter: local, Path: &rest}
	}

	return records, local
}

func (ss *Stylesheet) recordFunctionArgument(e *xpath.Expression, right xpath.Expr, prefix []tree.RecordStep) ([]tree.RecordStep, xpath.Expr) {
	call, ok := forkFunctionCall(right)
	if !ok || len(call.Args) != 1 {
		return nil, nil
	}

	key := funcKey{Name: e.StreamingFunctionName(call), Arity: 1}
	if !streamProjectionFunction(ss, key) {
		return nil, nil
	}

	path, ok := e.StreamingPositionalChildPath(call.Args[0])
	if ok && len(path) == 1 && path[0].Position == 1 {
		call.Args = []xpath.Expr{xpath.ContextItemExpr{}}
		return append(prefix, path...), call
	}

	return nil, nil
}

// A descendant walk under the document element can be partitioned by
// its element children. Evaluate each partition from its document shell
// so a descendant selection can include the record element itself.
func (ss *Stylesheet) recordSubpath(e *xpath.Expression, x xpath.Expr) ([]tree.RecordStep, xpath.Expr) {
	first := x
	for {
		switch v := first.(type) {
		case xpath.PathStepExpr:
			first = v.Left
		case xpath.PathExpr:
			first = v.Filter
		default:
			goto found
		}
	}

found:
	steps := outputPath(first).Steps

	if len(steps) == 0 || len(steps) > 1 && steps[1].Axis != xpath.AxisDescendantOrSelf {
		return nil, nil
	}

	path, ok := e.StreamingChildPath(xpath.LocationPath{Steps: steps[:1]})
	if !ok || len(path) != 1 || !ss.partitionedPath(e, x) {
		return nil, nil
	}

	parent := xpath.LocationPath{Steps: []xpath.Step{{Axis: xpath.AxisParent, NodeTest: xdm.TypeTest{Kind: xdm.NodeKindNode}}}}
	document := xpath.LocationPath{Steps: []xpath.Step{parent.Steps[0], parent.Steps[0]}}

	return append(path, tree.RecordStep{AnyNamespace: true, AnyLocal: true}), xpath.PathStepExpr{Left: document, Right: x}
}

func (ss *Stylesheet) partitionedPath(e *xpath.Expression, x xpath.Expr) bool {
	valid, walk := true, false

	xpath.WalkExpr(x, func(n xpath.Expr) bool {
		if !valid {
			return false
		}

		switch v := n.(type) {
		case xpath.LocationPath:
			if v.Absolute {
				valid = false
				return false
			}

			for _, step := range v.Steps {
				if len(step.Predicates) > 0 {
					valid = false
					return false
				}

				switch step.Axis {
				case xpath.AxisChild, xpath.AxisAttribute:
				case xpath.AxisDescendantOrSelf:
					walk = true
				case xpath.AxisAncestorOrSelf:
					_, valid = step.NodeTest.(xdm.NameTest)
				default:
					valid = false
				}
			}
		case xpath.FunctionCall:
			name, builtin := e.StreamingFunction(v)
			if builtin {
				valid = name == fnNameString
				return valid
			}

			valid = ss.partitionedFunction(e, v)
			walk = true
		case xpath.ContextItemExpr, xpath.PathStepExpr, xpath.PathExpr:
		default:
			valid = false
		}

		return valid
	})

	return valid && walk
}

func (ss *Stylesheet) partitionedFunction(e *xpath.Expression, call xpath.FunctionCall) bool {
	if len(call.Args) != 1 {
		return false
	}

	if _, ok := call.Args[0].(xpath.ContextItemExpr); !ok {
		return false
	}

	fn := ss.functions[funcKey{Name: e.StreamingFunctionName(call), Arity: 1}]
	if fn == nil || fn.Cache || len(fn.Body) != 1 {
		return false
	}

	seq, ok := fn.Body[0].(*xslSequenceInst)
	if !ok || seq.Select == nil {
		return false
	}

	path, ok := seq.Select.AST().(xpath.PathExpr)
	if !ok || path.Path == nil {
		return false
	}

	param, ok := path.Filter.(xpath.VariableExpr)
	if !ok || seq.Select.StreamingVariableKey(param) != fn.Params[0].Name {
		return false
	}

	for _, s := range path.Path.Steps {
		if len(s.Predicates) != 0 {
			return false
		}
	}

	switch fn.Streamability {
	case lexicon.StreamShallowDescent, lexicon.StreamDeepDescent:
		return boundedStreamModePath(*path.Path, streamModeUse{})
	case lexicon.StreamAscent:
		return streamAncestorPath(*path.Path, false)
	}

	return false
}

func (ss *Stylesheet) inspectionComparison(e *xpath.Expression, x xpath.Expr) bool {
	op, ok := x.(xpath.BinaryExpr)
	if !ok || op.Op != xpath.TokenEquals || !outputLocal(e, op.Right) {
		return false
	}

	arg, err := e.CompileFragment(op.Left)

	return err == nil && ss.documentInspection(arg)
}
