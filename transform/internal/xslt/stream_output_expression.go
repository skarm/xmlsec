package xslt

import (
	"slices"

	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/transform/xdm"
	"github.com/skarm/xmlsec/internal/transform/xpath"
)

func outputArray(expr *xpath.Expression) bool {
	if expr == nil {
		return false
	}

	found := false

	xpath.WalkExpr(expr.AST(), func(n xpath.Expr) bool {
		if a, ok := n.(xpath.ArrayConstructorExpr); ok && a.SquareBracket {
			found = true
		}

		return !found
	})

	return found
}

// Ground the forward operand before evaluating lookups, predicates and
// mappings. Keeping the original array constructor preserves member boundaries.
func outputWrapper(e *xpath.Expression, syntax xpath.Expr, b *streamProjectionBranch) (xpath.Expr, bool) {
	switch v := syntax.(type) {
	case xpath.IfExpr:
		if !outputLocal(e, v.Then) || !outputLocal(e, v.Else) {
			return nil, false
		}

		if b.planAncestorProjection(e, v.Cond, sourceAggregateCount, nil) {
			v.Cond = xpath.VariableExpr{Name: streamProjectionInput}
			return v, true
		}

		cond, ok := outputProjection(e, v.Cond, b)
		v.Cond = cond

		return v, ok
	case xpath.ConcatExpr:
		args, ok := outputMembers(e, []xpath.Expr{v.Left, v.Right}, b)
		if !ok {
			return nil, false
		}

		v.Left, v.Right = args[0], args[1]

		return v, true
	case xpath.BinaryExpr:
		return outputGeneralComparison(e, v, b)
	case xpath.InstanceOfExpr:
		inner, ok := outputTypeOperand(e, v.Expr, v.Type, b)
		v.Expr = inner

		return v, ok
	case xpath.TreatAsExpr:
		inner, ok := outputTypeOperand(e, v.Expr, v.Type, b)
		v.Expr = inner

		return v, ok
	case xpath.QuantifiedExpr:
		if len(v.Bindings) != 1 || !outputRecordMapping(v.Satisfies) && !snapshotOperandDomain(e, v.Bindings[0].Domain) {
			return nil, false
		}

		v.Bindings = slices.Clone(v.Bindings)
		domain, ok := outputProjection(e, v.Bindings[0].Domain, b)
		v.Bindings[0].Domain = domain

		return v, ok
	case xpath.FLWORExpr:
		if len(v.Clauses) != 1 {
			return nil, false
		}

		clause, ok := v.Clauses[0].(xpath.ForClause)
		if !ok {
			return nil, false
		}

		if !boundedStreamModeSyntax(e, v.Return, streamModeUse{withVariables: true}) && !snapshotOperandDomain(e, clause.Expr) {
			return nil, false
		}

		clause.Expr, ok = outputProjection(e, clause.Expr, b)
		v.Clauses = []xpath.FLWORClause{clause}

		return v, ok
	}

	return outputContainer(e, syntax, b)
}

func outputContainer(e *xpath.Expression, syntax xpath.Expr, b *streamProjectionBranch) (xpath.Expr, bool) {
	switch v := syntax.(type) {
	case xpath.ArrayConstructorExpr:
		if !v.SquareBracket {
			return nil, false
		}

		items, ok := outputMembers(e, v.Items, b)
		v.Items = items

		return v, ok
	case xpath.LookupExpr:
		if !v.All && compileStreamProjectionGroundedArm(e, v.Key) == nil {
			return nil, false
		}

		inner, ok := outputProjection(e, v.Expr, b)
		v.Expr = inner

		return v, ok
	case xpath.FilterExpr:
		for _, pred := range v.Predicates {
			if !streamContinuationLocal(e, pred) {
				return nil, false
			}
		}

		inner, ok := outputProjection(e, v.Expr, b)
		v.Expr = inner

		return v, ok
	case xpath.PathExpr:
		if v.Path == nil || !snapshotOperand(e, v.Filter) && !boundedStreamModeSyntax(e, *v.Path, streamModeUse{}) {
			return nil, false
		}

		inner, ok := outputProjection(e, v.Filter, b)
		v.Filter = inner

		return v, ok
	case xpath.SimpleMapExpr:
		return outputMap(e, v.Left, v.Right, b, false)
	case xpath.PathStepExpr:
		if !v.DescOrSelf {
			return outputMap(e, v.Left, v.Right, b, true)
		}
	}

	return nil, false
}

func outputMap(e *xpath.Expression, left, right xpath.Expr, b *streamProjectionBranch, pathStep bool) (xpath.Expr, bool) {
	binding := xpath.VariableExpr{Name: streamProjectionInput}

	local, err := e.CompileFragment(right)
	if err != nil {
		return nil, false
	}

	if call, ok := outputSequenceCall(e, left); ok && streamAncestorNameMap(local) && b.planAncestorProjection(e, call.Args[0], "", local) {
		return outputAncestorCall(e, call, b)
	}

	if streamAncestorPath(right, false) {
		if fragment, err := e.CompileFragment(left); err == nil {
			if path, _ := streamOutermostDescendantPath(fragment); len(path) > 0 {
				b.path, b.outermost = path, true
				return xpath.SimpleMapExpr{Left: binding, Right: right}, !pathStep && b.snapshotSelection(e)
			}
		}
	}

	if b.outputAncestor(e, left, local) {
		return binding, true
	}

	call, isCall := forkFunctionCall(right)
	name, builtin := e.StreamingFunction(call)

	snapshot := isCall && builtin && name == lexicon.FnSnapshot && len(call.Args) == 0
	if isCall && builtin && name == lexicon.FnSnapshot && len(call.Args) == 1 {
		_, snapshot = call.Args[0].(xpath.ContextItemExpr)
	}

	if !snapshot && (streamProjectionMetadata(local, right) || streamAncestorInspection(local)) && b.planAncestorInspection(e, left, local) {
		return binding, true
	}

	if isCall && builtin && name == streamFnFilter && b.localFilter(e, call, left, local) {
		return binding, true
	}

	if !snapshot && streamWindowAncestor(local) && b.planWindow(e, left, streamProjectionCopyOf, "") {
		b.keepAncestors, b.mapRight = true, local
		return binding, true
	}

	if !snapshot && !boundedStreamModeSyntax(e, right, streamModeUse{withVariables: true, grouped: true, position: true}) {
		return nil, false
	}

	return outputRecordMap(e, left, right, b, pathStep, snapshot, local)
}

func outputRecordMap(e *xpath.Expression, left, right xpath.Expr, b *streamProjectionBranch, pathStep, snapshot bool, local *xpath.Expression) (xpath.Expr, bool) {
	binding := xpath.VariableExpr{Name: streamProjectionInput}

	path, ok := e.StreamingPositionalChildPath(left)
	if !ok {
		path, ok = e.StreamingCountPath(left)
	}

	if !ok && !snapshot {
		if records, filter, found := streamInspectionSelection(e, left); found && filter != nil {
			b.path, b.filter, b.copyNodes, b.siblingFocus = records, filter, true, !records[0].Descendants
			return xpath.SimpleMapExpr{Left: binding, Right: right}, !pathStep
		}
	}

	if ok && (!path[0].Descendants || len(path) == 1) {
		b.path, b.mapRight, b.keepAncestors = path, local, snapshot
		b.copyNodes = !snapshot

		return binding, true
	}

	if snapshot {
		return nil, false
	}

	if records, text, ok := e.StreamingTextProjection(left); ok {
		b.path, b.textSelection, b.mapRight = records, text, local
		return binding, true
	}

	inner, ok := outputProjection(e, left, b)
	if pathStep {
		return xpath.PathStepExpr{Left: inner, Right: right}, ok
	}

	return xpath.SimpleMapExpr{Left: inner, Right: right}, ok
}

func (p *streamProjectionBranch) outputAncestor(e *xpath.Expression, left xpath.Expr, local *xpath.Expression) bool {
	if streamAncestorNameMap(local) {
		return p.planAncestorProjection(e, left, "", local)
	}

	call, ok := forkFunctionCall(local.AST())
	if !ok {
		return false
	}

	name, builtin := e.StreamingFunction(call)
	if !builtin {
		return false
	}

	if name == fnNameData && len(call.Args) == 1 {
		attr := outputPath(call.Args[0])

		path := outputPath(left)
		if len(path.Steps) == 0 || !streamStartTagAttribute(attr) {
			return false
		}

		path.Steps = append(slices.Clone(path.Steps), attr.Steps...)

		return p.planAncestorProjection(e, path, "", nil)
	}

	if len(call.Args) != 0 || name != fnNameData && name != fnNameString && name != lexicon.FnCopyOf {
		return false
	}

	if _, _, leaf, ok := e.StreamingAncestorProjection(left); !ok || !leaf {
		return false
	}

	return p.planAncestorProjection(e, left, "", local)
}

func outputRootAVT(a *avt) bool {
	if a == nil {
		return true
	}

	for _, part := range a.parts {
		if part.expr != nil && !streamAncestorNameMap(part.expr) && !rootStreamExpressionWithUsage(part.expr, xpath.StreamElement, xpath.StreamAbsorption, false) {
			return false
		}
	}

	return true
}

func (p *streamOutputPlan) rootSelection(e *xpath.Expression) bool {
	if e == nil || p.child != nil || !streamRecordChildPath(e.AST()) {
		return false
	}

	path := outputPath(e.AST())
	if len(path.Steps) == 0 {
		return false
	}

	if path.Steps[len(path.Steps)-1].Axis == xpath.AxisAttribute {
		path.Steps = path.Steps[:len(path.Steps)-1]
	}

	steps, ok := e.StreamingPositionalChildPath(path)
	if !ok || len(steps) == 0 || steps[0].Position != 0 {
		return false
	}

	p.child, p.projection.expression = e, e

	return true
}

func outputRecordAVT(a *avt, use streamModeUse) bool {
	if boundedStreamModeAVT(a, use) {
		return true
	}

	for _, part := range a.parts {
		if part.expr != nil && !streamProjectionMetadata(part.expr, part.expr.AST()) && !(use.ancestorMetadata && streamAncestorInspection(part.expr)) {
			return false
		}
	}

	return true
}

func outputTextHead(call xpath.FunctionCall) bool {
	if len(call.Args) != 1 {
		return false
	}

	path := outputPath(call.Args[0])
	if !path.Absolute || len(path.Steps) != 2 || path.Steps[0].Axis != xpath.AxisDescendantOrSelf || path.Steps[1].Axis != xpath.AxisChild || len(path.Steps[1].Predicates) != 0 {
		return false
	}

	text, ok := path.Steps[1].NodeTest.(xdm.TypeTest)
	if !ok || text.Kind != xdm.NodeKindText {
		return false
	}

	test, ok := path.Steps[0].NodeTest.(xdm.TypeTest)

	return ok && test.Kind == xdm.NodeKindNode && len(path.Steps[0].Predicates) == 0
}

func outputWrapperFunction(name string) bool {
	switch name {
	case "innermost", streamFnHead, lexicon.TypeNumber, sourceAggregateEmpty, sourceAggregateExists, sourceAggregateMaximum, sourceAggregateMinimum, sourceAggregateDistinct, "index-of", streamFnZeroOrOne, streamFnExactlyOne, "codepoints-to-string", fnNameStringJoin, streamFnReverse, streamFnFilter, "fold-right", streamFnXMLToJSON, streamFnUnordered, streamFnTrace, streamFnTail, streamSubstring, fnNameString, fnNameData, streamMergeConcat, lexicon.FnCopyOf, "translate", streamLowerCase, streamFnRemove, streamDeepEqual, fnNameRound, sourceAggregateAverage, lexicon.FnFormatNumber, streamFnSubsequence, sourceAggregateCount, sourceAggregateSum:
		return true
	}

	return false
}

func outputSequenceCall(e *xpath.Expression, syntax xpath.Expr) (xpath.FunctionCall, bool) {
	call, ok := forkFunctionCall(syntax)
	if !ok || len(call.Args) < 1 || len(call.Args) > 3 {
		return call, false
	}

	name, builtin := e.StreamingFunction(call)
	if !builtin || name != streamFnSubsequence && name != streamFnTrace && name != streamFnUnordered && name != streamFnTail && name != streamFnRemove && name != streamFnHead && name != fnNameOutermost {
		return call, false
	}

	for _, arg := range call.Args[1:] {
		if !outputLocal(e, arg) {
			return call, false
		}
	}

	call.Args = slices.Clone(call.Args)

	return call, true
}

func outputGeneralComparison(e *xpath.Expression, v xpath.BinaryExpr, b *streamProjectionBranch) (xpath.Expr, bool) {
	if !generalStreamComparison(v.Op) && v.Op != xpath.TokenPlus {
		return nil, false
	}

	args, ok := outputMembers(e, []xpath.Expr{v.Left, v.Right}, b)
	if !ok {
		return nil, false
	}

	v.Left, v.Right = args[0], args[1]

	return v, true
}

const streamFnUnordered = "unordered"

const streamFnTrace = "trace"

const streamSubstring = "substring"

func outputAncestorCall(e *xpath.Expression, call xpath.FunctionCall, b *streamProjectionBranch) (xpath.Expr, bool) {
	binding := xpath.VariableExpr{Name: streamProjectionInput}

	name, _ := e.StreamingFunction(call)
	if name == fnNameOutermost {
		path := outputPath(call.Args[0])
		if len(path.Steps) == 0 {
			return nil, false
		}

		last := path.Steps[len(path.Steps)-1]
		if last.Axis != xpath.AxisAncestor || len(last.Predicates) != 0 {
			return nil, false
		}

		if test, ok := last.NodeTest.(xdm.NameTest); !ok || test.Local != "*" || test.Prefix != "" || test.URIQualified {
			return nil, false
		}

		call.Name = "Q{" + xpath.NSFn + "}" + streamFnHead
	}

	b.ancestors.traceNames = name == streamFnTrace
	call.Args[0] = binding

	return call, true
}

const (
	streamFnCurrentDate = "current-date"
	streamFnDocumentURI = "document-uri"
	streamFnReverse     = "reverse"
	streamFnExactlyOne  = "exactly-one"
	streamFnXMLToJSON   = "xml-to-json"
	streamFnZeroOrOne   = "zero-or-one"
)

func (p *streamProjectionBranch) localFilter(e *xpath.Expression, call xpath.FunctionCall, left xpath.Expr, local *xpath.Expression) bool {
	if len(call.Args) == 2 {
		if _, named := call.Args[1].(xpath.NamedFunctionRef); named && boundedStreamModeSyntax(e, call.Args[0], streamModeUse{}) {
			path, ok := e.StreamingPositionalChildPath(left)
			if ok {
				p.path, p.mapRight = path, local
				return true
			}
		}
	}

	return false
}

const streamFnFilter = "filter"

func recordAttributeMath(e *xpath.Expression) bool {
	call, ok := forkFunctionCall(e.AST())
	if !ok || len(call.Args) != 2 || !outputLocal(e, call.Args[1]) {
		return false
	}

	if name, builtin := e.StreamingFunction(call); !builtin || name != lexicon.FnFormatNumber {
		return false
	}

	op, ok := call.Args[0].(xpath.BinaryExpr)
	if !ok || op.Op != xpath.TokenPlus {
		return false
	}

	if _, ok := op.Left.(xpath.ContextItemExpr); !ok {
		return false
	}

	valid := true

	xpath.WalkExpr(op.Right, func(x xpath.Expr) bool {
		switch v := x.(type) {
		case xpath.LocationPath:
			valid = streamAncestorPath(v, true)
		case xpath.FunctionCall:
			name, builtin := e.StreamingFunction(v)
			valid = builtin && (name == fnNameString || name == fnNameStringLength)
		case xpath.RootExpr, xpath.ContextItemExpr:
			valid = false
		}

		return valid
	})

	return valid
}

func streamWindowAncestor(e *xpath.Expression) bool {
	call, ok := forkFunctionCall(e.AST())
	if !ok || len(call.Args) != 1 {
		return false
	}

	name, builtin := e.StreamingFunction(call)

	return builtin && name == lexicon.FnName && streamAncestorPath(call.Args[0], false)
}
