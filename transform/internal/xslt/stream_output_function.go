package xslt

import (
	"slices"

	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/transform/xpath"
)

func streamProjectionFunction(sheet *Stylesheet, key funcKey) bool {
	fn := sheet.functions[key]
	if fn == nil || fn.Cache {
		return false
	}

	switch fn.Streamability {
	case lexicon.StreamDeepDescent, lexicon.StreamAbsorbing, lexicon.StreamInspection, lexicon.StreamShallowDescent, lexicon.StreamFilter, lexicon.StreamAscent, lexicon.StreamUnclassified:
		return true
	}

	return false
}

// Evaluate a mapped call against each record with its ancestor chain.
// For a call on the whole selection, preserve sequence cardinality and
// function error handling by invoking it once in the original constructor.
func (p *streamOutputPlan) absorbingProjection(e *xpath.Expression, b *streamProjectionBranch) (xpath.Expr, bool) {
	operand := e.AST()

	mapping, mapped := operand.(xpath.SimpleMapExpr)
	if mapped {
		if inner, ok := mapping.Left.(xpath.SimpleMapExpr); ok && streamEnvelopeAttributeSyntax(mapping.Right) {
			mapping = xpath.SimpleMapExpr{Left: inner.Left, Right: xpath.SimpleMapExpr{Left: inner.Right, Right: mapping.Right}}
			operand = inner.Right
		} else {
			operand = mapping.Right
		}
	}

	if path, ok := operand.(xpath.PathExpr); ok && mapped && path.Path != nil && boundedStreamModePath(*path.Path, streamModeUse{}) {
		operand = path.Filter
	}

	call, ok := forkFunctionCall(operand)
	if !ok || len(call.Args) == 0 {
		return nil, false
	}

	key := funcKey{Name: e.StreamingFunctionName(call), Arity: len(call.Args)}
	if key.Name.URI == "" || key.Name.URI == xpath.NSFn {
		return nil, false
	}

	if !mapped && len(call.Args) == 1 {
		if _, dot := call.Args[0].(xpath.ContextItemExpr); dot {
			p.repeatedDocument, p.documentSnapshot, p.targeted = true, true, true
			p.absorbing = &key
			call.Args = []xpath.Expr{xpath.VariableExpr{Name: streamProjectionInput}}

			return call, true
		}
	}

	return p.projectFunctionCall(e, b, key, call, mapping, mapped)
}

func (p *streamOutputPlan) projectFunctionCall(e *xpath.Expression, b *streamProjectionBranch, key funcKey, call xpath.FunctionCall, mapping xpath.SimpleMapExpr, mapped bool) (xpath.Expr, bool) {
	index := 0
	if !mapped && outputLocal(e, call.Args[0]) && len(call.Args) > 1 {
		index = 1
	}

	for i, arg := range call.Args {
		if i == index {
			continue
		}

		if !outputLocal(e, arg) {
			return nil, false
		}
	}

	selection := call.Args[index]
	if mapped {
		if !boundedStreamModeSyntax(e, selection, streamModeUse{}) && !outputCopyArgument(e, selection) {
			return nil, false
		}

		selection = mapping.Left
	}

	copyCall, copied := forkFunctionCall(selection)
	if name, builtin := e.StreamingFunction(copyCall); copied && builtin && name == lexicon.FnCopyOf && len(copyCall.Args) == 1 {
		selection = copyCall.Args[0]
	} else {
		copied = false
	}

	path, ok := e.StreamingPositionalChildPath(selection)
	if !ok && !mapped {
		return p.outerFunction(e, b, key, call, index, selection)
	}

	if !ok && mapped {
		path, ok = e.StreamingSingleDescendantPath(selection)
	}

	if !ok || len(path) == 0 {
		return nil, false
	}

	b.path, b.keepAncestors = path, !copied
	binding := xpath.VariableExpr{Name: streamProjectionInput}
	p.absorbing, p.targeted = &key, true

	if mapped && !copied {
		local, err := e.CompileFragment(mapping.Right)
		b.mapRight = local

		return binding, err == nil
	}

	if copied {
		b.copyNodes, b.explicitCopy = true, true
	} else if !b.snapshotSelection(e) {
		return nil, false
	}

	if mapped {
		mapping.Left = binding
		return mapping, true
	}

	call.Args = slices.Clone(call.Args)
	call.Args[index] = binding

	return call, true
}

func outputCopyArgument(e *xpath.Expression, syntax xpath.Expr) bool {
	call, ok := forkFunctionCall(syntax)
	if !ok || len(call.Args) != 1 {
		return false
	}

	name, builtin := e.StreamingFunction(call)

	return builtin && name == lexicon.FnCopyOf && boundedStreamModeSyntax(e, call.Args[0], streamModeUse{})
}

func (p *streamOutputPlan) applyRecords(v *applyTemplatesInst) bool {
	e := v.Select
	plan := &streamConstructorProjection{expression: e}

	b := &plan.whenTrue
	if path, ok := e.StreamingPositionalChildPath(e.AST()); ok && len(path) > 1 {
		b.path = path
	} else if !b.planLeafProjection(e, e.AST(), false) {
		return false
	}

	if !b.snapshotSelection(e) {
		return false
	}

	p.projection, p.targeted, p.recordMode = plan, true, v.Mode

	return true
}

func absorbingRecordBody(sheet *Stylesheet, body []instruction) bool {
	if len(body) != 1 {
		return false
	}

	seq, ok := body[0].(*xslSequenceInst)
	if !ok || seq.Select == nil {
		return false
	}

	call, ok := forkFunctionCall(seq.Select.AST())
	if !ok || len(call.Args) != 1 {
		return false
	}

	_, dot := call.Args[0].(xpath.ContextItemExpr)

	fn := sheet.functions[funcKey{Name: seq.Select.StreamingFunctionName(call), Arity: 1}]

	return dot && fn != nil && !fn.Cache && fn.Streamability == lexicon.StreamAbsorbing
}

const (
	streamFnFoldLeft    = "fold-left"
	streamFnForEach     = "for-each"
	streamFnForEachPair = "for-each-pair"
)

func streamHigherOrderName(name string) bool {
	return name == streamFnFoldLeft || name == streamFnForEach || name == streamFnForEachPair
}

// Project only the consuming population. Leave type conversion, sequence
// pairing, and seed handling to the original XPath call.
func outputHigherOrder(e *xpath.Expression, name string, call xpath.FunctionCall, b *streamProjectionBranch) (xpath.Expr, bool) {
	arity := 2
	if name == streamFnForEach {
		arity = 1
	}

	if len(call.Args) != arity+1 {
		return nil, false
	}

	switch f := call.Args[arity].(type) {
	case xpath.NamedFunctionRef:
		if f.Arity != arity {
			return nil, false
		}
	case xpath.InlineFunctionExpr:
		if len(f.Params) != arity {
			return nil, false
		}
	default:
		return nil, false
	}

	index := 0

	if arity == 2 && !outputLocal(e, call.Args[1]) {
		if name != streamFnForEachPair || !outputLocal(e, call.Args[0]) {
			return nil, false
		}

		index = 1
	}

	input, ok := outputProjection(e, call.Args[index], b)
	if !ok {
		return nil, false
	}

	call.Args = slices.Clone(call.Args)
	call.Args[index] = input

	return call, true
}

func (p *streamOutputPlan) outerFunction(e *xpath.Expression, b *streamProjectionBranch, key funcKey, call xpath.FunctionCall, index int, selection xpath.Expr) (xpath.Expr, bool) {
	if inner, ok := forkFunctionCall(selection); ok && len(inner.Args) == 1 {
		if name, builtin := e.StreamingFunction(inner); builtin && name == fnNameOutermost {
			projected, ok := outputProjection(e, selection, b)
			if !ok {
				return nil, false
			}

			call.Args = slices.Clone(call.Args)
			call.Args[index] = projected
			p.absorbing, p.targeted = &key, true

			return call, true
		}
	}

	return nil, false
}

func (p *streamOutputPlan) positionFunction(e *xpath.Expression) bool {
	path := outputPath(e.AST())
	if len(path.Steps) < 2 {
		return false
	}

	path.Steps = slices.Clone(path.Steps)

	last := &path.Steps[len(path.Steps)-1]
	if len(last.Predicates) != 1 {
		return false
	}

	test, ok := last.Predicates[0].(xpath.BinaryExpr)
	if !ok || test.Op != xpath.TokenNe {
		return false
	}

	pos, ok := forkFunctionCall(test.Left)

	name, builtin := e.StreamingFunction(pos)
	if !ok || !builtin || name != lexicon.FnPosition || len(pos.Args) > 0 {
		return false
	}

	fn, ok := forkFunctionCall(test.Right)
	if !ok || len(fn.Args) != 0 {
		return false
	}

	key := funcKey{Name: e.StreamingFunctionName(fn)}
	if key.Name.URI == xpath.NSFn {
		return false
	}

	last.Predicates = nil

	steps, ok := e.StreamingChildPath(path)
	if !ok {
		return false
	}

	filter, err := e.CompileFragment(test)
	if err != nil {
		return false
	}

	p.absorbing, p.targeted = &key, true
	p.projection = &streamConstructorProjection{expression: e, whenTrue: streamProjectionBranch{path: steps, filter: filter, siblingFocus: true, copyNodes: true}}

	return true
}

// A shallow-descent function may return the input document directly or
// repeat it over a local sequence. Both forms share one document snapshot.
func documentRepetition(fn *xslFunction) bool {
	if fn == nil || fn.Streamability != lexicon.StreamShallowDescent || len(fn.Body) != 1 || len(fn.Params) != 1 {
		return false
	}

	seq, ok := fn.Body[0].(*xslSequenceInst)
	if !ok || seq.Select == nil {
		return false
	}

	result := seq.Select.AST()
	if m, mapped := result.(xpath.SimpleMapExpr); mapped {
		if !outputLocal(seq.Select, m.Left) {
			return false
		}

		result = m.Right
	}

	v, ok := result.(xpath.VariableExpr)

	return ok && seq.Select.StreamingVariableKey(v) == fn.Params[0].Name
}
