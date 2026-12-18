package xslt

import (
	"slices"

	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/transform/xdm"
	"github.com/skarm/xmlsec/internal/transform/xpath"
	"github.com/skarm/xmlsec/internal/tree"
)

func outputExtended(e *xpath.Expression) bool {
	if e == nil {
		return false
	}

	found := false

	xpath.WalkExpr(e.AST(), func(n xpath.Expr) bool {
		if found {
			return false
		}

		switch n.(type) {
		case xpath.SimpleMapExpr, xpath.QuantifiedExpr, xpath.BinaryExpr, xpath.TreatAsExpr, xpath.InstanceOfExpr:
			found = true
		case xpath.FunctionCall:
			call, _ := forkFunctionCall(n)
			name, builtin := e.StreamingFunction(call)
			found = builtin && (outputWrapperFunction(name) || streamHigherOrderName(name) || name == streamFnUnordered || name == streamFnTrace || name == streamFnNot || name == lexicon.TypeBoolean || name == lexicon.FnSnapshot || name == streamDeepEqual || name == streamFnSubsequence)
		}

		return !found
	})

	return found
}

func outputTypeOperand(e *xpath.Expression, operand xpath.Expr, typ xdm.SequenceType, b *streamProjectionBranch) (xpath.Expr, bool) {
	binding := xpath.VariableExpr{Name: streamProjectionInput}

	if typeMismatchAtRoot(e, operand, typ) {
		b.path = []tree.RecordStep{{AnyLocal: true, AnyNamespace: true}}
		b.shallowMetadata, b.copyNodes = true, true

		return binding, true
	}

	return outputSequenceOperand(e, operand, b)
}

// Preserve node kinds through type and effective boolean value checks.
func outputSequenceOperand(e *xpath.Expression, operand xpath.Expr, b *streamProjectionBranch) (xpath.Expr, bool) {
	binding := xpath.VariableExpr{Name: streamProjectionInput}

	if op, ok := operand.(xpath.UnionExpr); ok {
		if b.planSet(e, op, "", true) {
			return binding, true
		}
	}

	if mapping, ok := operand.(xpath.SimpleMapExpr); ok {
		if streamAncestorPath(mapping.Right, !outputMetadataOnly(e)) {
			path, filter, ok := planStreamComparisonPath(e, mapping.Left)
			if ok {
				local, err := e.CompileFragment(mapping.Right)
				if err != nil {
					return nil, false
				}

				b.path, b.filter, b.mapRight = path, filter, local
				b.keepAncestors, b.shallowMetadata = true, true

				return binding, true
			}
		}

		if call, ok := forkFunctionCall(mapping.Left); ok {
			name, builtin := e.StreamingFunction(call)
			if builtin && name == fnNameOutermost && outputRecordMapping(mapping.Right) {
				left, ok := outputProjection(e, mapping.Left, b)
				mapping.Left = left

				return mapping, ok
			}
		}
	}

	if b.outputFilteredType(e, operand) {
		return binding, true
	}

	return outputProjection(e, operand, b)
}

func (p *streamOutputPlan) outputIf(v *ifInst) bool {
	if outputIndependent(v.Test) {
		return p.body(v.Body)
	}

	if p.projection != nil || streamDocumentElementStep(v.Test) == nil {
		return false
	}

	p.rootLoop = true
	p.projection = &streamConstructorProjection{}

	return p.body(v.Body)
}

// A guaranteed root element disproves a sequence type that excludes
// elements. Let XPath report the mismatch after draining the XML.
func typeMismatchAtRoot(e *xpath.Expression, operand xpath.Expr, typ xdm.SequenceType) bool {
	test, ok := typ.ItemTest.(xdm.TypeTest)
	if !ok || test.Kind != xdm.NodeKindText && test.Kind != xdm.NodeKindComment {
		return false
	}

	return outputIncludesRoot(e, operand)
}

func outputIncludesRoot(e *xpath.Expression, operand xpath.Expr) bool {
	if call, ok := forkFunctionCall(operand); ok && len(call.Args) == 1 {
		name, builtin := e.StreamingFunction(call)
		return builtin && name == fnNameOutermost && allDescendantKind(call.Args[0], xdm.NodeKindNode)
	}

	op, ok := operand.(xpath.UnionExpr)
	if !ok {
		return false
	}

	elements, ok := e.StreamingCountPath(outputPath(op.Left))
	if !ok || len(elements) != 1 || !elements[0].Descendants || !elements[0].AnyLocal || !elements[0].AnyNamespace {
		return false
	}

	return allDescendantKind(op.Right, xdm.NodeKindText)
}

func allDescendantKind(operand xpath.Expr, kind xdm.NodeKind) bool {
	path := outputPath(operand)
	if len(path.Steps) != 2 {
		return false
	}

	first, last := path.Steps[0], path.Steps[1]
	a, firstKind := first.NodeTest.(xdm.TypeTest)
	b, lastKind := last.NodeTest.(xdm.TypeTest)

	return firstKind && lastKind && first.Axis == xpath.AxisDescendantOrSelf && a.Kind == xdm.NodeKindNode && last.Axis == xpath.AxisChild && b.Kind == kind && len(first.Predicates)+len(last.Predicates) == 0
}

const streamDeepEqual = "deep-equal"

func (p *streamProjectionBranch) outputFilteredType(e *xpath.Expression, operand xpath.Expr) bool {
	if path := outputPath(operand); len(path.Steps) > 0 {
		last := len(path.Steps) - 1

		preds := path.Steps[last].Predicates
		if len(preds) == 2 {
			path.Steps = slices.Clone(path.Steps)
			path.Steps[last].Predicates = nil

			steps, ok := e.StreamingPositionalChildPath(path)
			if !ok {
				return false
			}

			for i, pred := range preds {
				if op, ok := pred.(xpath.BinaryExpr); !ok || !outputComparison(op.Op) || !boundedStreamModeSyntax(e, pred, streamModeUse{position: i == 0}) {
					return false
				}
			}

			filter, err := e.CompileFragment(xpath.BinaryExpr{Op: xpath.TokenAnd, Left: preds[0], Right: preds[1]})
			if err != nil {
				return false
			}

			p.path, p.filter, p.siblingFocus, p.copyNodes = steps, filter, true, true

			return true
		}
	}

	return false
}

func outputComparison(op xpath.TokenType) bool {
	switch op {
	case xpath.TokenLt, xpath.TokenLe, xpath.TokenGt, xpath.TokenGe, xpath.TokenGreater, xpath.TokenLess:
		return true
	}

	return false
}

// Shallow ancestors suffice for type and name checks, but cannot escape as values.
func outputMetadataOnly(e *xpath.Expression) bool {
	switch v := e.AST().(type) {
	case xpath.InstanceOfExpr:
		return true
	case xpath.SimpleMapExpr:
		_, typed := v.Left.(xpath.TreatAsExpr)
		local, err := e.CompileFragment(v.Right)

		return typed && err == nil && streamAncestorNameMap(local)
	}

	return false
}

func outputRecordMapping(right xpath.Expr) bool {
	local := true

	xpath.WalkExpr(right, func(n xpath.Expr) bool {
		if !local {
			return false
		}

		switch path := n.(type) {
		case xpath.RootExpr:
			local = false
		case xpath.LocationPath:
			local = boundedStreamModePath(path, streamModeUse{})
		}

		return local
	})

	return local
}

// A node sequence containing the root has true EBV. For mixed sequences,
// keep the original order so XPath can distinguish a leading node from
// multiple items starting with an atomic value (FORG0006).
func outputBoolean(e *xpath.Expression, v xpath.FunctionCall, b *streamProjectionBranch) (xpath.Expr, bool) {
	operand := v.Args[0]
	if outputIncludesRoot(e, operand) {
		b.path = []tree.RecordStep{{AnyLocal: true, AnyNamespace: true}}
		b.aggregate = sourceAggregateExists
		operand = xpath.VariableExpr{Name: streamProjectionInput}
	} else {
		inner, ok := outputSequenceOperand(e, operand, b)
		if !ok {
			return nil, false
		}

		operand = inner
	}

	v.Args = []xpath.Expr{operand}

	return v, true
}

// For EBV only the presence of a run of elements matters. Replace that
// run by a single node when present. The other members are evaluated in
// order by XPath, including errors for a leading atomic in a longer list.
func planMixedBoolean(e *xpath.Expression, selection xpath.Expr) *streamConstructorProjection {
	seq, ok := selection.(xpath.SequenceExpr)
	if !ok || len(seq.Items) < 2 {
		return nil
	}

	plan := &streamConstructorProjection{expression: e}
	index := -1

	seq.Items = slices.Clone(seq.Items)
	for i, item := range seq.Items {
		if outputLocal(e, item) {
			continue
		}

		path, ok := e.StreamingPositionalChildPath(item)
		if !ok || len(path) == 0 || len(plan.whenTrue.path) > 0 {
			return nil
		}

		index = i
		plan.whenTrue.path, plan.whenTrue.aggregate = path, sourceAggregateExists
		seq.Items[i] = xpath.IfExpr{Cond: xpath.VariableExpr{Name: streamProjectionInput}, Then: xpath.ContextItemExpr{}, Else: xpath.SequenceExpr{}}
	}

	call, ok := forkFunctionCall(e.AST())
	if !ok || len(plan.whenTrue.path) == 0 {
		return nil
	}

	var continuation xpath.Expr

	if name, _ := e.StreamingFunction(call); name == sourceAggregateCount {
		plan.whenTrue.aggregate = sourceAggregateCount
		seq.Items[index] = xpath.SequenceExpr{}
		call.Args = []xpath.Expr{seq}
		continuation = xpath.BinaryExpr{Left: call, Op: xpath.TokenPlus, Right: xpath.VariableExpr{Name: streamProjectionInput}}
	} else {
		call.Args = []xpath.Expr{seq}
		continuation = call
	}

	cont, err := e.CompileFragment(continuation)
	if err != nil {
		return nil
	}

	plan.continuation = cont

	return plan
}
