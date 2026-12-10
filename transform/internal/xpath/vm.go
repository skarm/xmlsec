// Derived from lestrrat-go/helium at 7362c0a70122a757780f4d0b545a9b370dead6ab.
// Copyright (c) 2015 lestrrat. MIT License; see licenses/MIT-helium.txt at the repository root.

package xpath

import (
	"context"
	"fmt"

	"github.com/skarm/xmlsec/transform/internal/xdm"
)

type vmOpcode uint8

const (
	vmOpLiteral vmOpcode = iota
	vmOpVariable
	vmOpRoot
	vmOpContextItem
	vmOpLocationPath
	vmOpBinary
	vmOpUnary
	vmOpConcat
	vmOpSimpleMap
	vmOpRange
	vmOpUnion
	vmOpIntersectExcept
	vmOpFilter
	vmOpPath
	vmOpPathStep
	vmOpLookup
	vmOpUnaryLookup
	vmOpFLWOR
	vmOpQuantified
	vmOpIf
	vmOpTryCatch
	vmOpInstanceOf
	vmOpCast
	vmOpCastable
	vmOpTreatAs
	vmOpFunctionCall
	vmOpDynamicFunctionCall
	vmOpNamedFunctionRef
	vmOpInlineFunction
	vmOpPlaceholder
	vmOpMapConstructor
	vmOpArrayConstructor
	vmOpSequence
)

func (op vmOpcode) String() string {
	names := [...]string{vmOpLiteral: "literal", vmOpVariable: "variable", vmOpRoot: "root", vmOpContextItem: "context-item", vmOpLocationPath: "location-path", vmOpBinary: "binary", vmOpUnary: "unary", vmOpConcat: nameConcat, vmOpSimpleMap: "simple-map", vmOpRange: "range", vmOpUnion: nameUnion, vmOpIntersectExcept: "intersect-except", vmOpFilter: nameFilter, vmOpPath: namePath, vmOpPathStep: "path-step", vmOpLookup: "lookup", vmOpUnaryLookup: "unary-lookup", vmOpFLWOR: "flwor", vmOpQuantified: "quantified", vmOpIf: "if", vmOpTryCatch: "try-catch", vmOpInstanceOf: "instance-of", vmOpCast: nameCast, vmOpCastable: nameCastable, vmOpTreatAs: "treat-as", vmOpFunctionCall: "function-call", vmOpDynamicFunctionCall: "dynamic-call", vmOpNamedFunctionRef: "named-function-ref", vmOpInlineFunction: "inline-function", vmOpPlaceholder: "placeholder", vmOpMapConstructor: "map-constructor", vmOpArrayConstructor: "array-constructor", vmOpSequence: "sequence"}
	if int(op) < len(names) && names[op] != "" {
		return names[op]
	}

	return fmt.Sprintf("vm-opcode(%d)", op)
}

type compiledExprRef struct {
	index int
}

func (compiledExprRef) exprNode() {}

type vmLocationStep struct {
	ExplicitAxis bool
	Axis         AxisType
	NodeTest     xdm.NodeTest
	Predicates   []Expr
}

type vmPositionPredicateExpr struct {
	Position int
}

func (vmPositionPredicateExpr) exprNode() {}

type vmAttributeExistsPredicateExpr struct {
	NodeTest xdm.NodeTest
}

func (vmAttributeExistsPredicateExpr) exprNode() {}

type vmAttributeEqualsStringPredicateExpr struct {
	NodeTest xdm.NodeTest
	Value    string
	Fallback Expr
}

func (vmAttributeEqualsStringPredicateExpr) exprNode() {}

type vmLocationPathExpr struct {
	Absolute bool
	Steps    []vmLocationStep
}

func (vmLocationPathExpr) exprNode() {}

type vmPathExpr struct {
	Filter Expr
	Path   *vmLocationPathExpr
}

func (vmPathExpr) exprNode() {}

type vmInstruction struct {
	payload any
	op      vmOpcode
	// ebv is set on a node-list producer (nodeListInstruction) whose parent only
	// takes the effective boolean value of its result. The instruction
	// then evaluates to xs:boolean (vm.evalEBV).
	ebv bool
}

// streamInfo holds precomputed static-analysis properties so that
// streamability queries are O(1) field reads instead of O(n) AST walks.
type streamInfo struct {
	usedFunctions   map[string]struct{} // unprefixed function names called
	axisUsed        uint16              // bitmask of AxisType values present
	hasDownwardStep bool                // child/descendant/descendant-or-self axis or //
	hasDescOrSelf   bool                // PathStepExpr with // shorthand
	isContextItem   bool                // expression is just "."
}

type vmProgram struct {
	root         int
	instructions []vmInstruction
	stream       streamInfo
}

// execute evaluates the program. When its root is a node-list producer and
// the nodes carry no type annotations, so that nodeItemFor(n) is
// NodeItem{Node: n} and the node list alone describes the result, it returns
// the node list and true; otherwise it returns the result sequence.
func (p *vmProgram) execute(ctx context.Context, ec *evalContext) (xdm.Sequence, []xdm.Node, bool, error) {
	machine := vm{program: p}

	root := compiledExprRef{index: p.root}
	if ec.typeAnnotations == nil {
		nodes, ok, err := machine.evalNodeListRef(ctx, ec, root)
		if ok {
			return nil, nodes, true, err
		}
	}

	seq, err := machine.evalExpr(ctx, ec, root)

	return seq, nil, false, err
}

// executeEBV evaluates the program for the effective boolean value of its
// result. A root location path or E1/path stops at its first node
// (instructionExists), and any other node-list producer root answers from
// its node list. Neither builds node items, so both apply whether or not the
// evaluator has type annotations: a node sequence is true exactly when it is
// not empty. Any other root is evaluated as execute evaluates it.
func (p *vmProgram) executeEBV(ctx context.Context, ec *evalContext) (bool, error) {
	machine := vm{program: p}
	root := compiledExprRef{index: p.root}

	found, ok, err := machine.evalExistsRef(ctx, ec, root)
	if ok {
		return found, err
	}

	nodes, ok, err := machine.evalNodeListRef(ctx, ec, root)
	if ok {
		return len(nodes) > 0, err
	}

	seq, err := machine.evalExpr(ctx, ec, root)
	if err != nil {
		return false, err
	}

	return EBV(seq)
}

func compileVMProgram(ast Expr) (*vmProgram, prefixValidationPlan, error) {
	return compileVMProgramWithOptions(ast, false)
}

func compileOwnedVMProgram(ast Expr) (*vmProgram, prefixValidationPlan, error) {
	return compileVMProgramWithOptions(ast, true)
}

func compileVMProgramWithOptions(ast Expr, reuseInput bool) (*vmProgram, prefixValidationPlan, error) {
	// Initial storage grows with compiled instructions; this does not cap a program.
	const initialVMInstructionCapacity = 8

	si := computeStreamInfo(ast)

	builder := vmBuilder{
		instructions: make([]vmInstruction, 0, initialVMInstructionCapacity),
		prefixPlan:   newPrefixPlanBuilder(),
		reuseInput:   reuseInput,
	}

	root, err := builder.compileExpr(ast)
	if err != nil {
		return nil, prefixValidationPlan{}, err
	}

	return &vmProgram{
		root:         root.index,
		instructions: builder.instructions,
		stream:       si,
	}, builder.prefixPlan.plan(), nil
}

type vmBuilder struct {
	instructions []vmInstruction
	prefixPlan   prefixPlanBuilder
	reuseInput   bool
}

func (b *vmBuilder) compileExpr(expr Expr) (compiledExprRef, error) {
	lowered, err := b.lowerExpr(expr)
	if err != nil {
		return compiledExprRef{}, err
	}

	appendExprLocalPrefixChecks(&b.prefixPlan, lowered)

	return b.appendInstruction(lowered), nil
}

func (b *vmBuilder) appendInstruction(lowered Expr) compiledExprRef {
	ref := compiledExprRef{index: len(b.instructions)}
	b.instructions = append(b.instructions, vmInstruction{
		op:      opcodeForExpr(lowered),
		payload: lowered,
	})

	return ref
}

func (b *vmBuilder) lowerChildExpr(expr Expr) (Expr, error) {
	lowered, err := b.lowerExpr(expr)
	if err != nil {
		return nil, err
	}

	appendExprLocalPrefixChecks(&b.prefixPlan, lowered)

	if isImmediateVMExpr(lowered) {
		return lowered, nil
	}

	return b.appendInstruction(lowered), nil
}

func (b *vmBuilder) lowerExpr(expr Expr) (Expr, error) {
	switch e := expr.(type) {
	case LiteralExpr, VariableExpr, RootExpr, ContextItemExpr, NamedFunctionRef, PlaceholderExpr:
		return e, nil
	case *LiteralExpr:
		return checkedExprValue(e, "LiteralExpr")
	case *VariableExpr:
		return checkedExprValue(e, "VariableExpr")
	case *RootExpr:
		return checkedExprValue(e, "RootExpr")
	case *ContextItemExpr:
		return checkedExprValue(e, "ContextItemExpr")
	case *NamedFunctionRef, *PlaceholderExpr, FunctionCall, *FunctionCall, DynamicFunctionCall, *DynamicFunctionCall, InlineFunctionExpr, *InlineFunctionExpr, MapConstructorExpr, *MapConstructorExpr, ArrayConstructorExpr, *ArrayConstructorExpr, SequenceExpr, *SequenceExpr:
		return b.lowerFunctionConstruct(expr)
	case BinaryExpr, *BinaryExpr, UnaryExpr, *UnaryExpr, ConcatExpr, *ConcatExpr, SimpleMapExpr, *SimpleMapExpr, RangeExpr, *RangeExpr, UnionExpr, *UnionExpr, IntersectExceptExpr, *IntersectExceptExpr:
		return b.lowerOperatorConstruct(expr)
	case LocationPath, *LocationPath, vmLocationPathExpr, *vmLocationPathExpr, FilterExpr, *FilterExpr, PathExpr, *PathExpr, vmPathExpr, *vmPathExpr, PathStepExpr, *PathStepExpr, LookupExpr, *LookupExpr, UnaryLookupExpr, *UnaryLookupExpr:
		return b.lowerPathConstruct(expr)
	case FLWORExpr, *FLWORExpr, QuantifiedExpr, *QuantifiedExpr, IfExpr, *IfExpr, TryCatchExpr, *TryCatchExpr:
		return b.lowerControlConstruct(expr)
	case InstanceOfExpr, *InstanceOfExpr, CastExpr, *CastExpr, CastableExpr, *CastableExpr, TreatAsExpr, *TreatAsExpr:
		return b.lowerTypeConstruct(expr)
	default:
		return nil, fmt.Errorf("%w: %T", ErrUnsupportedExpr, expr)
	}
}

func (b *vmBuilder) lowerLocationPath(expr LocationPath) (Expr, error) {
	return b.lowerLocationPathSteps(expr.Absolute, expr.Steps)
}

func (b *vmBuilder) lowerOwnedLocationPath(expr *LocationPath) (Expr, error) {
	return b.lowerLocationPathSteps(expr.Absolute, expr.Steps)
}

func (b *vmBuilder) lowerVMLocationPath(expr vmLocationPathExpr) (Expr, error) {
	var steps []vmLocationStep
	if b.reuseInput {
		steps = expr.Steps
	} else {
		steps = make([]vmLocationStep, len(expr.Steps))
		copy(steps, expr.Steps)
	}

	for i := range steps {
		preds, err := b.lowerPredicateSlice(steps[i].Predicates)
		if err != nil {
			return nil, err
		}

		steps[i].Predicates = preds
	}

	return vmLocationPathExpr{Absolute: expr.Absolute, Steps: steps}, nil
}

func (b *vmBuilder) lowerLocationPathSteps(absolute bool, steps []Step) (Expr, error) {
	loweredSteps := make([]vmLocationStep, len(steps))
	for i, step := range steps {
		preds, err := b.lowerPredicateSlice(step.Predicates)
		if err != nil {
			return nil, err
		}

		loweredSteps[i] = vmLocationStep{
			Axis:         step.Axis,
			ExplicitAxis: step.ExplicitAxis,
			NodeTest:     step.NodeTest,
			Predicates:   preds,
		}
	}

	return vmLocationPathExpr{Absolute: absolute, Steps: loweredSteps}, nil
}

func (b *vmBuilder) lowerBinaryExpr(expr BinaryExpr) (Expr, error) {
	left, err := b.lowerBinaryOperand(expr.Op, expr.Left)
	if err != nil {
		return nil, err
	}

	right, err := b.lowerBinaryOperand(expr.Op, expr.Right)
	if err != nil {
		return nil, err
	}

	if expr.Op == TokenAnd || expr.Op == TokenOr {
		b.markEBV(left)
		b.markEBV(right)
	}

	return BinaryExpr{Op: expr.Op, Left: left, Right: right}, nil
}

func (b *vmBuilder) lowerBinaryOperand(op TokenType, expr Expr) (Expr, error) {
	if !isGeneralComparisonToken(op) {
		return b.lowerChildExpr(expr)
	}

	switch e := expr.(type) {
	case RangeExpr:
		return b.lowerRangeExpr(e)
	case *RangeExpr:
		return lowerPointerExpr(e, "RangeExpr", b.lowerRangeExpr)
	default:
		return b.lowerChildExpr(expr)
	}
}

func (b *vmBuilder) lowerUnaryExpr(expr UnaryExpr) (Expr, error) {
	operand, err := b.lowerChildExpr(expr.Operand)
	if err != nil {
		return nil, err
	}

	return UnaryExpr{Operand: operand, Negate: expr.Negate}, nil
}

func (b *vmBuilder) lowerConcatExpr(expr ConcatExpr) (Expr, error) {
	left, err := b.lowerChildExpr(expr.Left)
	if err != nil {
		return nil, err
	}

	right, err := b.lowerChildExpr(expr.Right)
	if err != nil {
		return nil, err
	}

	return ConcatExpr{Left: left, Right: right}, nil
}

func (b *vmBuilder) lowerSimpleMapExpr(expr SimpleMapExpr) (Expr, error) {
	left, err := b.lowerChildExpr(expr.Left)
	if err != nil {
		return nil, err
	}

	right, err := b.lowerChildExpr(expr.Right)
	if err != nil {
		return nil, err
	}

	return SimpleMapExpr{Left: left, Right: right}, nil
}

func (b *vmBuilder) lowerRangeExpr(expr RangeExpr) (Expr, error) {
	start, err := b.lowerChildExpr(expr.Start)
	if err != nil {
		return nil, err
	}

	end, err := b.lowerChildExpr(expr.End)
	if err != nil {
		return nil, err
	}

	return RangeExpr{Start: start, End: end}, nil
}

func (b *vmBuilder) lowerUnionExpr(expr UnionExpr) (Expr, error) {
	left, err := b.lowerChildExpr(expr.Left)
	if err != nil {
		return nil, err
	}

	right, err := b.lowerChildExpr(expr.Right)
	if err != nil {
		return nil, err
	}

	return UnionExpr{Left: left, Right: right}, nil
}

func (b *vmBuilder) lowerIntersectExceptExpr(expr IntersectExceptExpr) (Expr, error) {
	left, err := b.lowerChildExpr(expr.Left)
	if err != nil {
		return nil, err
	}

	right, err := b.lowerChildExpr(expr.Right)
	if err != nil {
		return nil, err
	}

	return IntersectExceptExpr{Op: expr.Op, Left: left, Right: right}, nil
}

func (b *vmBuilder) lowerFilterExpr(expr FilterExpr) (Expr, error) {
	base, err := b.lowerChildExpr(expr.Expr)
	if err != nil {
		return nil, err
	}

	preds, err := b.lowerChildExprSlice(expr.Predicates)
	if err != nil {
		return nil, err
	}

	for _, pred := range preds {
		b.markEBV(pred)
	}

	return FilterExpr{Expr: base, Predicates: preds}, nil
}

func (b *vmBuilder) lowerPathExpr(expr PathExpr) (Expr, error) {
	filter, err := b.lowerChildExpr(expr.Filter)
	if err != nil {
		return nil, err
	}

	var path *vmLocationPathExpr

	if expr.Path != nil {
		lowered, err := b.lowerLocationPath(*expr.Path)
		if err != nil {
			return nil, err
		}

		lp, ok := AsExpr[vmLocationPathExpr](lowered)
		if !ok {
			return nil, fmt.Errorf("%w: expected vmLocationPathExpr", ErrUnsupportedExpr)
		}

		path = &lp
	}

	return vmPathExpr{Filter: filter, Path: path}, nil
}

func (b *vmBuilder) lowerVMPathExpr(expr vmPathExpr) (Expr, error) {
	filter, err := b.lowerChildExpr(expr.Filter)
	if err != nil {
		return nil, err
	}

	var path *vmLocationPathExpr

	if expr.Path != nil {
		lowered, err := b.lowerVMLocationPath(*expr.Path)
		if err != nil {
			return nil, err
		}

		lp, ok := AsExpr[vmLocationPathExpr](lowered)
		if !ok {
			return nil, fmt.Errorf("%w: expected vmLocationPathExpr", ErrUnsupportedExpr)
		}

		path = &lp
	}

	return vmPathExpr{Filter: filter, Path: path}, nil
}

func (b *vmBuilder) lowerPathStepExpr(expr PathStepExpr) (Expr, error) {
	left, err := b.lowerChildExpr(expr.Left)
	if err != nil {
		return nil, err
	}

	right, err := b.lowerChildExpr(expr.Right)
	if err != nil {
		return nil, err
	}

	return PathStepExpr{Left: left, Right: right, DescOrSelf: expr.DescOrSelf}, nil
}

func (b *vmBuilder) lowerLookupExpr(expr LookupExpr) (Expr, error) {
	base, err := b.lowerChildExpr(expr.Expr)
	if err != nil {
		return nil, err
	}

	var key Expr

	if expr.Key != nil {
		keyRef, err := b.lowerChildExpr(expr.Key)
		if err != nil {
			return nil, err
		}

		key = keyRef
	}

	return LookupExpr{Expr: base, Key: key, All: expr.All}, nil
}

func (b *vmBuilder) lowerUnaryLookupExpr(expr UnaryLookupExpr) (Expr, error) {
	var key Expr

	if expr.Key != nil {
		keyRef, err := b.lowerChildExpr(expr.Key)
		if err != nil {
			return nil, err
		}

		key = keyRef
	}

	return UnaryLookupExpr{Key: key, All: expr.All}, nil
}

func (b *vmBuilder) lowerFLWORExpr(expr FLWORExpr) (Expr, error) {
	clauses := make([]FLWORClause, len(expr.Clauses))
	for i, clause := range expr.Clauses {
		switch c := clause.(type) {
		case ForClause:
			ref, err := b.lowerChildExpr(c.Expr)
			if err != nil {
				return nil, err
			}

			clauses[i] = ForClause{Var: c.Var, PosVar: c.PosVar, Expr: ref}
		case LetClause:
			ref, err := b.lowerChildExpr(c.Expr)
			if err != nil {
				return nil, err
			}

			clauses[i] = LetClause{Var: c.Var, Expr: ref}
		default:
			return nil, fmt.Errorf("%w: unsupported FLWOR clause %T", ErrUnsupportedExpr, clause)
		}
	}

	ret, err := b.lowerChildExpr(expr.Return)
	if err != nil {
		return nil, err
	}

	return FLWORExpr{Clauses: clauses, Return: ret}, nil
}

func (b *vmBuilder) lowerQuantifiedExpr(expr QuantifiedExpr) (Expr, error) {
	bindings := make([]QuantifiedBinding, len(expr.Bindings))
	for i, binding := range expr.Bindings {
		ref, err := b.lowerChildExpr(binding.Domain)
		if err != nil {
			return nil, err
		}

		bindings[i] = QuantifiedBinding{Var: binding.Var, Domain: ref}
	}

	satisfies, err := b.lowerChildExpr(expr.Satisfies)
	if err != nil {
		return nil, err
	}

	b.markEBV(satisfies)

	return QuantifiedExpr{Some: expr.Some, Bindings: bindings, Satisfies: satisfies}, nil
}

func (b *vmBuilder) lowerIfExpr(expr IfExpr) (Expr, error) {
	cond, err := b.lowerChildExpr(expr.Cond)
	if err != nil {
		return nil, err
	}

	b.markEBV(cond)

	thenExpr, err := b.lowerChildExpr(expr.Then)
	if err != nil {
		return nil, err
	}

	elseExpr, err := b.lowerChildExpr(expr.Else)
	if err != nil {
		return nil, err
	}

	return IfExpr{Cond: cond, Then: thenExpr, Else: elseExpr}, nil
}

func (b *vmBuilder) lowerTryCatchExpr(expr TryCatchExpr) (Expr, error) {
	tryExpr, err := b.lowerChildExpr(expr.Try)
	if err != nil {
		return nil, err
	}

	catches := make([]CatchClause, len(expr.Catches))
	for i, catch := range expr.Catches {
		ref, err := b.lowerChildExpr(catch.Expr)
		if err != nil {
			return nil, err
		}

		catches[i] = CatchClause{Codes: append([]string(nil), catch.Codes...), Expr: ref}
	}

	return TryCatchExpr{Try: tryExpr, Catches: catches}, nil
}

func (b *vmBuilder) lowerInstanceOfExpr(expr InstanceOfExpr) (Expr, error) {
	ref, err := b.lowerChildExpr(expr.Expr)
	if err != nil {
		return nil, err
	}

	return InstanceOfExpr{Expr: ref, Type: expr.Type}, nil
}

func (b *vmBuilder) lowerCastExpr(expr CastExpr) (Expr, error) {
	ref, err := b.lowerChildExpr(expr.Expr)
	if err != nil {
		return nil, err
	}

	return CastExpr{Expr: ref, Type: expr.Type, AllowEmpty: expr.AllowEmpty}, nil
}

func (b *vmBuilder) lowerCastableExpr(expr CastableExpr) (Expr, error) {
	ref, err := b.lowerChildExpr(expr.Expr)
	if err != nil {
		return nil, err
	}

	return CastableExpr{Expr: ref, Type: expr.Type, AllowEmpty: expr.AllowEmpty}, nil
}

func (b *vmBuilder) lowerTreatAsExpr(expr TreatAsExpr) (Expr, error) {
	ref, err := b.lowerChildExpr(expr.Expr)
	if err != nil {
		return nil, err
	}

	return TreatAsExpr{Expr: ref, Type: expr.Type}, nil
}

func (b *vmBuilder) lowerFunctionCall(expr FunctionCall) (Expr, error) {
	args, err := b.lowerChildExprSlice(expr.Args)
	if err != nil {
		return nil, err
	}

	return FunctionCall{Prefix: expr.Prefix, Name: expr.Name, Args: args}, nil
}

func (b *vmBuilder) lowerDynamicFunctionCall(expr DynamicFunctionCall) (Expr, error) {
	fn, err := b.lowerChildExpr(expr.Func)
	if err != nil {
		return nil, err
	}

	args, err := b.lowerChildExprSlice(expr.Args)
	if err != nil {
		return nil, err
	}

	return DynamicFunctionCall{Func: fn, Args: args}, nil
}

func (b *vmBuilder) lowerInlineFunctionExpr(expr InlineFunctionExpr) (Expr, error) {
	body, err := b.lowerChildExpr(expr.Body)
	if err != nil {
		return nil, err
	}

	params := append([]FunctionParam(nil), expr.Params...)

	return InlineFunctionExpr{Params: params, ReturnType: expr.ReturnType, Body: body, EmptyBody: expr.EmptyBody, nonlocalBody: expr.Body}, nil
}

func (b *vmBuilder) lowerMapConstructorExpr(expr MapConstructorExpr) (Expr, error) {
	pairs := make([]MapConstructorPair, len(expr.Pairs))
	for i, pair := range expr.Pairs {
		key, err := b.lowerChildExpr(pair.Key)
		if err != nil {
			return nil, err
		}

		value, err := b.lowerChildExpr(pair.Value)
		if err != nil {
			return nil, err
		}

		pairs[i] = MapConstructorPair{Key: key, Value: value}
	}

	return MapConstructorExpr{Pairs: pairs}, nil
}

func (b *vmBuilder) lowerArrayConstructorExpr(expr ArrayConstructorExpr) (Expr, error) {
	items, err := b.lowerChildExprSlice(expr.Items)
	if err != nil {
		return nil, err
	}

	return ArrayConstructorExpr{Items: items, SquareBracket: expr.SquareBracket}, nil
}

func (b *vmBuilder) lowerSequenceExpr(expr SequenceExpr) (Expr, error) {
	items, err := b.lowerChildExprSlice(expr.Items)
	if err != nil {
		return nil, err
	}

	return SequenceExpr{Items: items}, nil
}

func (b *vmBuilder) lowerChildExprSlice(items []Expr) ([]Expr, error) {
	if len(items) == 0 {
		return nil, nil
	}

	var result []Expr
	if b.reuseInput {
		result = items
	} else {
		result = make([]Expr, len(items))
	}

	for i, item := range items {
		switch item.(type) {
		case PlaceholderExpr, *PlaceholderExpr:
			result[i] = PlaceholderExpr{}
			continue
		}

		ref, err := b.lowerChildExpr(item)
		if err != nil {
			return nil, err
		}

		result[i] = ref
	}

	return result, nil
}

func (b *vmBuilder) lowerPredicateSlice(items []Expr) ([]Expr, error) {
	if len(items) == 0 {
		return nil, nil
	}

	var result []Expr
	if b.reuseInput {
		result = items
	} else {
		result = make([]Expr, len(items))
	}

	for i, item := range items {
		lowered, err := b.lowerPredicate(item)
		if err != nil {
			return nil, err
		}

		result[i] = lowered
	}

	return result, nil
}

func (b *vmBuilder) lowerPredicate(expr Expr) (Expr, error) {
	if position, ok := vmPredicatePosition(expr); ok {
		return vmPositionPredicateExpr{Position: position}, nil
	}

	if test, ok := vmPredicateAttributeExists(expr); ok {
		return vmAttributeExistsPredicateExpr{NodeTest: test}, nil
	}

	if test, value, ok := vmPredicateAttributeEqualsString(expr); ok {
		fallback, err := b.lowerChildExpr(expr)
		if err != nil {
			return nil, err
		}

		return vmAttributeEqualsStringPredicateExpr{
			NodeTest: test,
			Value:    value,
			Fallback: fallback,
		}, nil
	}

	lowered, err := b.lowerChildExpr(expr)
	if err != nil {
		return nil, err
	}

	b.markEBV(lowered)

	return lowered, nil
}

func (b *vmBuilder) lowerFunctionConstruct(expr Expr) (Expr, error) {
	switch e := expr.(type) {
	case *NamedFunctionRef:
		return checkedExprValue(e, "NamedFunctionRef")
	case *PlaceholderExpr:
		return checkedExprValue(e, "PlaceholderExpr")
	case FunctionCall:
		return b.lowerFunctionCall(e)
	case *FunctionCall:
		return lowerPointerExpr(e, "FunctionCall", b.lowerFunctionCall)
	case DynamicFunctionCall:
		return b.lowerDynamicFunctionCall(e)
	case *DynamicFunctionCall:
		return lowerPointerExpr(e, "DynamicFunctionCall", b.lowerDynamicFunctionCall)
	case InlineFunctionExpr:
		return b.lowerInlineFunctionExpr(e)
	case *InlineFunctionExpr:
		return lowerPointerExpr(e, "InlineFunctionExpr", b.lowerInlineFunctionExpr)
	case MapConstructorExpr:
		return b.lowerMapConstructorExpr(e)
	case *MapConstructorExpr:
		return lowerPointerExpr(e, "MapConstructorExpr", b.lowerMapConstructorExpr)
	case ArrayConstructorExpr:
		return b.lowerArrayConstructorExpr(e)
	case *ArrayConstructorExpr:
		return lowerPointerExpr(e, "ArrayConstructorExpr", b.lowerArrayConstructorExpr)
	case SequenceExpr:
		return b.lowerSequenceExpr(e)
	case *SequenceExpr:
		return lowerPointerExpr(e, "SequenceExpr", b.lowerSequenceExpr)
	default:
		return nil, fmt.Errorf("%w: %T", ErrUnsupportedExpr, expr)
	}
}

func (b *vmBuilder) lowerOperatorConstruct(expr Expr) (Expr, error) {
	switch e := expr.(type) {
	case BinaryExpr:
		return b.lowerBinaryExpr(e)
	case *BinaryExpr:
		return lowerPointerExpr(e, "BinaryExpr", b.lowerBinaryExpr)
	case UnaryExpr:
		return b.lowerUnaryExpr(e)
	case *UnaryExpr:
		return lowerPointerExpr(e, "UnaryExpr", b.lowerUnaryExpr)
	case ConcatExpr:
		return b.lowerConcatExpr(e)
	case *ConcatExpr:
		return lowerPointerExpr(e, "ConcatExpr", b.lowerConcatExpr)
	case SimpleMapExpr:
		return b.lowerSimpleMapExpr(e)
	case *SimpleMapExpr:
		return lowerPointerExpr(e, "SimpleMapExpr", b.lowerSimpleMapExpr)
	case RangeExpr:
		return b.lowerRangeExpr(e)
	case *RangeExpr:
		return lowerPointerExpr(e, "RangeExpr", b.lowerRangeExpr)
	case UnionExpr:
		return b.lowerUnionExpr(e)
	case *UnionExpr:
		return lowerPointerExpr(e, "UnionExpr", b.lowerUnionExpr)
	case IntersectExceptExpr:
		return b.lowerIntersectExceptExpr(e)
	case *IntersectExceptExpr:
		return lowerPointerExpr(e, "IntersectExceptExpr", b.lowerIntersectExceptExpr)
	default:
		return nil, fmt.Errorf("%w: %T", ErrUnsupportedExpr, expr)
	}
}

func (b *vmBuilder) lowerPathConstruct(expr Expr) (Expr, error) {
	switch e := expr.(type) {
	case LocationPath:
		return b.lowerLocationPath(e)
	case *LocationPath:
		if e == nil {
			return nil, fmt.Errorf("%w: nil *LocationPath", ErrUnsupportedExpr)
		}

		if b.reuseInput {
			return b.lowerOwnedLocationPath(e)
		}

		return b.lowerLocationPath(*e)
	case vmLocationPathExpr:
		return b.lowerVMLocationPath(e)
	case *vmLocationPathExpr:
		return lowerPointerExpr(e, "vmLocationPathExpr", b.lowerVMLocationPath)
	case FilterExpr:
		return b.lowerFilterExpr(e)
	case *FilterExpr:
		return lowerPointerExpr(e, "FilterExpr", b.lowerFilterExpr)
	case PathExpr:
		return b.lowerPathExpr(e)
	case *PathExpr:
		return lowerPointerExpr(e, "PathExpr", b.lowerPathExpr)
	case vmPathExpr:
		return b.lowerVMPathExpr(e)
	case *vmPathExpr:
		return lowerPointerExpr(e, "vmPathExpr", b.lowerVMPathExpr)
	case PathStepExpr:
		return b.lowerPathStepExpr(e)
	case *PathStepExpr:
		return lowerPointerExpr(e, "PathStepExpr", b.lowerPathStepExpr)
	case LookupExpr:
		return b.lowerLookupExpr(e)
	case *LookupExpr:
		return lowerPointerExpr(e, "LookupExpr", b.lowerLookupExpr)
	case UnaryLookupExpr:
		return b.lowerUnaryLookupExpr(e)
	case *UnaryLookupExpr:
		return lowerPointerExpr(e, "UnaryLookupExpr", b.lowerUnaryLookupExpr)
	default:
		return nil, fmt.Errorf("%w: %T", ErrUnsupportedExpr, expr)
	}
}

func (b *vmBuilder) lowerControlConstruct(expr Expr) (Expr, error) {
	switch e := expr.(type) {
	case FLWORExpr:
		return b.lowerFLWORExpr(e)
	case *FLWORExpr:
		return lowerPointerExpr(e, "FLWORExpr", b.lowerFLWORExpr)
	case QuantifiedExpr:
		return b.lowerQuantifiedExpr(e)
	case *QuantifiedExpr:
		return lowerPointerExpr(e, "QuantifiedExpr", b.lowerQuantifiedExpr)
	case IfExpr:
		return b.lowerIfExpr(e)
	case *IfExpr:
		return lowerPointerExpr(e, "IfExpr", b.lowerIfExpr)
	case TryCatchExpr:
		return b.lowerTryCatchExpr(e)
	case *TryCatchExpr:
		return lowerPointerExpr(e, "TryCatchExpr", b.lowerTryCatchExpr)
	default:
		return nil, fmt.Errorf("%w: %T", ErrUnsupportedExpr, expr)
	}
}

func (b *vmBuilder) lowerTypeConstruct(expr Expr) (Expr, error) {
	switch e := expr.(type) {
	case InstanceOfExpr:
		return b.lowerInstanceOfExpr(e)
	case *InstanceOfExpr:
		return lowerPointerExpr(e, "InstanceOfExpr", b.lowerInstanceOfExpr)
	case CastExpr:
		return b.lowerCastExpr(e)
	case *CastExpr:
		return lowerPointerExpr(e, "CastExpr", b.lowerCastExpr)
	case CastableExpr:
		return b.lowerCastableExpr(e)
	case *CastableExpr:
		return lowerPointerExpr(e, "CastableExpr", b.lowerCastableExpr)
	case TreatAsExpr:
		return b.lowerTreatAsExpr(e)
	case *TreatAsExpr:
		return lowerPointerExpr(e, "TreatAsExpr", b.lowerTreatAsExpr)
	default:
		return nil, fmt.Errorf("%w: %T", ErrUnsupportedExpr, expr)
	}
}

func opcodeForExpr(expr Expr) vmOpcode {
	switch expr.(type) {
	case LiteralExpr:
		return vmOpLiteral
	case VariableExpr:
		return vmOpVariable
	case RootExpr:
		return vmOpRoot
	case ContextItemExpr:
		return vmOpContextItem
	case vmLocationPathExpr:
		return vmOpLocationPath
	case FilterExpr:
		return vmOpFilter
	case vmPathExpr:
		return vmOpPath
	case PathStepExpr:
		return vmOpPathStep
	case LookupExpr:
		return vmOpLookup
	case UnaryLookupExpr:
		return vmOpUnaryLookup
	case FLWORExpr:
		return vmOpFLWOR
	case QuantifiedExpr:
		return vmOpQuantified
	case IfExpr:
		return vmOpIf
	case TryCatchExpr:
		return vmOpTryCatch
	case InstanceOfExpr:
		return vmOpInstanceOf
	case CastExpr:
		return vmOpCast
	case CastableExpr:
		return vmOpCastable
	case TreatAsExpr:
		return vmOpTreatAs
	case FunctionCall, DynamicFunctionCall, NamedFunctionRef, InlineFunctionExpr, PlaceholderExpr, MapConstructorExpr, ArrayConstructorExpr, SequenceExpr:
		return opcodeForFunctionExpr(expr)
	case BinaryExpr, UnaryExpr, ConcatExpr, SimpleMapExpr, RangeExpr, UnionExpr, IntersectExceptExpr:
		return opcodeForOperatorExpr(expr)
	default:
		panic(fmt.Sprintf("xpath: unknown VM opcode for %T", expr))
	}
}

func opcodeForFunctionExpr(expr Expr) vmOpcode {
	switch expr.(type) {
	case FunctionCall:
		return vmOpFunctionCall
	case DynamicFunctionCall:
		return vmOpDynamicFunctionCall
	case NamedFunctionRef:
		return vmOpNamedFunctionRef
	case InlineFunctionExpr:
		return vmOpInlineFunction
	case PlaceholderExpr:
		return vmOpPlaceholder
	case MapConstructorExpr:
		return vmOpMapConstructor
	case ArrayConstructorExpr:
		return vmOpArrayConstructor
	case SequenceExpr:
		return vmOpSequence
	default:
		panic(fmt.Sprintf("xpath: unknown VM opcode for %T", expr))
	}
}

func opcodeForOperatorExpr(expr Expr) vmOpcode {
	switch expr.(type) {
	case BinaryExpr:
		return vmOpBinary
	case UnaryExpr:
		return vmOpUnary
	case ConcatExpr:
		return vmOpConcat
	case SimpleMapExpr:
		return vmOpSimpleMap
	case RangeExpr:
		return vmOpRange
	case UnionExpr:
		return vmOpUnion
	case IntersectExceptExpr:
		return vmOpIntersectExcept
	default:
		panic(fmt.Sprintf("xpath: unknown VM opcode for %T", expr))
	}
}

func isImmediateVMExpr(expr Expr) bool {
	switch expr.(type) {
	case LiteralExpr, VariableExpr, RootExpr, ContextItemExpr, NamedFunctionRef, PlaceholderExpr:
		return true
	default:
		return false
	}
}

func isGeneralComparisonToken(op TokenType) bool {
	switch op {
	case TokenEquals, TokenNotEquals, TokenLess, TokenLessEq, TokenGreater, TokenGreaterEq:
		return true
	default:
		return false
	}
}

func lowerPointerExpr[T Expr](expr *T, kind string, lower func(T) (Expr, error)) (Expr, error) {
	if expr == nil {
		return nil, fmt.Errorf("%w: nil *%s", ErrUnsupportedExpr, kind)
	}

	return lower(*expr)
}

func checkedExprValue[T Expr](expr *T, kind string) (Expr, error) {
	if expr == nil {
		return nil, fmt.Errorf("%w: nil *%s", ErrUnsupportedExpr, kind)
	}

	return *expr, nil
}

type vm struct {
	program *vmProgram
}

// HasStaticTailCall reports whether a terminal position is a static call.
func (e *Expression) HasStaticTailCall() bool {
	if e == nil || e.program == nil {
		return false
	}

	machine := vm{program: e.program}

	return machine.hasStaticTailCall(compiledExprRef{index: e.program.root})
}

func (v *vm) hasStaticTailCall(expr Expr) bool {
	if conditional, ok := instructionExpr[IfExpr](v, expr); ok {
		return v.hasStaticTailCall(conditional.Then) || v.hasStaticTailCall(conditional.Else)
	}

	if let, ok := v.tailLetExpr(expr); ok {
		return v.hasStaticTailCall(let.Return)
	}

	_, ok := instructionExpr[FunctionCall](v, expr)

	return ok
}

// A chain of let bindings produces exactly one tuple. A for clause would
// concatenate results and therefore cannot hand off a single return value.
func (v *vm) tailLetExpr(expr Expr) (FLWORExpr, bool) {
	flwor, ok := instructionExpr[FLWORExpr](v, expr)
	if !ok {
		return FLWORExpr{}, false
	}

	for _, clause := range flwor.Clauses {
		if _, ok := clause.(LetClause); !ok {
			return FLWORExpr{}, false
		}
	}

	return flwor, true
}

func (v *vm) evalExpr(ctx context.Context, ec *evalContext, expr Expr) (xdm.Sequence, error) {
	return evalWith(v.evalExprBody, ctx, ec, expr)
}

// Only direct function calls and the selected results of conditionals and
// let expressions can hand control back to the host. Other operands and let
// bindings always use normal evaluation.
func (v *vm) evalTailExpr(ctx context.Context, ec *evalContext, expr Expr, tail TailCallHandler, cost TailResultCost) (xdm.Sequence, error) {
	return evalWith(func(ctx context.Context, ec *evalContext, expr Expr) (xdm.Sequence, error) {
		if conditional, ok := instructionExpr[IfExpr](v, expr); ok {
			branch, err := selectIfBranch(v.evalExpr, ctx, ec, conditional)
			if err != nil {
				return nil, err
			}

			cost.Carriers++

			return v.evalTailExpr(ctx, ec, branch, tail, cost)
		}

		if let, ok := v.tailLetExpr(expr); ok {
			cost.Carriers++
			cost.LetScans++
			cost.LetLimit = ec.maxNodes

			evaluateReturn := func(ctx context.Context, ec *evalContext, result Expr) (xdm.Sequence, error) {
				return v.evalTailExpr(ctx, ec, result, tail, cost)
			}

			return evalFLWORReturn(v.evalExpr, evaluateReturn, ctx, ec, let)
		}

		if call, ok := instructionExpr[FunctionCall](v, expr); ok && tail != nil {
			return v.evalFunctionCall(ctx, ec, call, func(fn Function, args []xdm.Sequence) bool {
				return tail(fn, args, cost)
			})
		}

		return v.evalExprBody(ctx, ec, expr)
	}, ctx, ec, expr)
}

func (v *vm) evalExprBody(ctx context.Context, ec *evalContext, expr Expr) (xdm.Sequence, error) {
	if ref, ok := expr.(compiledExprRef); ok {
		return v.evalInstruction(ctx, ec, ref)
	}

	return dispatchExpr(v.evalExpr, ctx, ec, expr)
}

// instructionExpr inspects a lowered value without evaluating it. The VM keeps
// leaf expressions inline and stores other expressions in indexed instructions.
func instructionExpr[T Expr](v *vm, expr Expr) (T, bool) {
	var zero T

	ref, ok := expr.(compiledExprRef)
	if !ok {
		return AsExpr[T](expr)
	}

	instruction := v.program.instructions[ref.index]
	if instruction.ebv {
		return zero, false
	}

	return AsExpr[T](instruction.payload)
}

func (v *vm) evalInstruction(ctx context.Context, ec *evalContext, ref compiledExprRef) (xdm.Sequence, error) {
	if ref.index < 0 || ref.index >= len(v.program.instructions) {
		return nil, fmt.Errorf("%w: invalid VM instruction %d", ErrUnsupportedExpr, ref.index)
	}

	inst := v.program.instructions[ref.index]
	if inst.ebv {
		return v.evalEBV(ctx, ec, inst)
	}

	switch inst.op {
	case vmOpLiteral:
		return vmEvalPayload(inst, func(e LiteralExpr) (xdm.Sequence, error) { return evalLiteral(e) })
	case vmOpVariable:
		return vmEvalPayload(inst, func(e VariableExpr) (xdm.Sequence, error) { return evalVariable(ctx, ec, e) })
	case vmOpRoot:
		return evalRootExpr(ctx, ec)
	case vmOpContextItem:
		return evalContextItemExpr(ctx, ec)
	case vmOpLocationPath:
		return vmEvalPayload(inst, func(e vmLocationPathExpr) (xdm.Sequence, error) { return evalVMLocationPath(v.evalExpr, ctx, ec, e) })
	case vmOpFilter:
		return vmEvalPayload(inst, func(e FilterExpr) (xdm.Sequence, error) { return v.evalFilterExpr(ctx, ec, e) })
	case vmOpPath:
		return vmEvalPayload(inst, func(e vmPathExpr) (xdm.Sequence, error) { return v.evalPathExpr(ctx, ec, e) })
	case vmOpPathStep:
		return vmEvalPayload(inst, func(e PathStepExpr) (xdm.Sequence, error) { return v.evalPathStepExpr(ctx, ec, e) })
	case vmOpLookup:
		return vmEvalPayload(inst, func(e LookupExpr) (xdm.Sequence, error) { return evalLookupExpr(v.evalExpr, ctx, ec, e) })
	case vmOpUnaryLookup:
		return vmEvalPayload(inst, func(e UnaryLookupExpr) (xdm.Sequence, error) { return evalUnaryLookupExpr(v.evalExpr, ctx, ec, e) })
	case vmOpFLWOR:
		return vmEvalPayload(inst, func(e FLWORExpr) (xdm.Sequence, error) { return v.evalFLWOR(ctx, ec, e) })
	case vmOpQuantified:
		return vmEvalPayload(inst, func(e QuantifiedExpr) (xdm.Sequence, error) { return v.evalQuantified(ctx, ec, e) })
	case vmOpIf:
		return vmEvalPayload(inst, func(e IfExpr) (xdm.Sequence, error) { return evalIfExpr(v.evalExpr, ctx, ec, e) })
	case vmOpTryCatch:
		return vmEvalPayload(inst, func(e TryCatchExpr) (xdm.Sequence, error) { return evalTryCatchExpr(v.evalExpr, ctx, ec, e) })
	case vmOpInstanceOf:
		return vmEvalPayload(inst, func(e InstanceOfExpr) (xdm.Sequence, error) { return evalInstanceOfExpr(v.evalExpr, ctx, ec, e) })
	case vmOpCast:
		return vmEvalPayload(inst, func(e CastExpr) (xdm.Sequence, error) { return evalCastExpr(v.evalExpr, ctx, ec, e) })
	case vmOpCastable:
		return vmEvalPayload(inst, func(e CastableExpr) (xdm.Sequence, error) { return evalCastableExpr(v.evalExpr, ctx, ec, e) })
	case vmOpTreatAs:
		return vmEvalPayload(inst, func(e TreatAsExpr) (xdm.Sequence, error) { return evalTreatAsExpr(v.evalExpr, ctx, ec, e) })
	case vmOpFunctionCall, vmOpDynamicFunctionCall, vmOpNamedFunctionRef, vmOpInlineFunction, vmOpMapConstructor, vmOpArrayConstructor, vmOpSequence, vmOpPlaceholder:
		return v.evalFunctionInstruction(ctx, ec, inst)
	case vmOpBinary, vmOpUnary, vmOpConcat, vmOpSimpleMap, vmOpRange, vmOpUnion, vmOpIntersectExcept:
		return v.evalOperatorInstruction(ctx, ec, inst)
	default:
		return nil, fmt.Errorf("%w: invalid VM opcode %d", ErrUnsupportedExpr, inst.op)
	}
}

func (v *vm) evalFunctionInstruction(ctx context.Context, ec *evalContext, inst vmInstruction) (xdm.Sequence, error) {
	switch inst.op {
	case vmOpFunctionCall:
		return vmEvalPayload(inst, func(e FunctionCall) (xdm.Sequence, error) { return v.evalFunctionCall(ctx, ec, e, nil) })
	case vmOpDynamicFunctionCall:
		return vmEvalPayload(inst, func(e DynamicFunctionCall) (xdm.Sequence, error) {
			return evalDynamicFunctionCall(v.evalExpr, ctx, ec, e)
		})
	case vmOpNamedFunctionRef:
		return vmEvalPayload(inst, func(e NamedFunctionRef) (xdm.Sequence, error) { return evalNamedFunctionRef(ctx, ec, e) })
	case vmOpInlineFunction:
		return vmEvalPayload(inst, func(e InlineFunctionExpr) (xdm.Sequence, error) {
			return evalInlineFunctionExpr(v.evalExpr, ctx, ec, e)
		})
	case vmOpMapConstructor:
		return vmEvalPayload(inst, func(e MapConstructorExpr) (xdm.Sequence, error) {
			return evalMapConstructorExpr(v.evalExpr, ctx, ec, e)
		})
	case vmOpArrayConstructor:
		return vmEvalPayload(inst, func(e ArrayConstructorExpr) (xdm.Sequence, error) {
			return evalArrayConstructorExpr(v.evalExpr, ctx, ec, e)
		})
	case vmOpSequence:
		return vmEvalPayload(inst, func(e SequenceExpr) (xdm.Sequence, error) { return evalSequenceExpr(v.evalExpr, ctx, ec, e) })
	case vmOpPlaceholder:
		return nil, fmt.Errorf("%w: placeholder outside partial application", ErrUnsupportedExpr)
	default:
		return nil, fmt.Errorf("%w: invalid VM opcode %d", ErrUnsupportedExpr, inst.op)
	}
}

func (v *vm) evalOperatorInstruction(ctx context.Context, ec *evalContext, inst vmInstruction) (xdm.Sequence, error) {
	switch inst.op {
	case vmOpBinary:
		return vmEvalPayload(inst, func(e BinaryExpr) (xdm.Sequence, error) {
			if result, ok, err := v.evalFLWOREmptyComparison(ctx, ec, e); ok {
				return result, err
			}

			return evalBinaryExpr(v.evalExpr, ctx, ec, e)
		})
	case vmOpUnary:
		return vmEvalPayload(inst, func(e UnaryExpr) (xdm.Sequence, error) { return evalUnaryExpr(v.evalExpr, ctx, ec, e) })
	case vmOpConcat:
		return vmEvalPayload(inst, func(e ConcatExpr) (xdm.Sequence, error) { return evalConcatExpr(v.evalExpr, ctx, ec, e) })
	case vmOpSimpleMap:
		return vmEvalPayload(inst, func(e SimpleMapExpr) (xdm.Sequence, error) { return v.evalSimpleMapExpr(ctx, ec, e) })
	case vmOpRange:
		return vmEvalPayload(inst, func(e RangeExpr) (xdm.Sequence, error) { return evalRangeExpr(v.evalExpr, ctx, ec, e) })
	case vmOpUnion:
		return vmEvalPayload(inst, func(e UnionExpr) (xdm.Sequence, error) { return v.evalUnionExpr(ctx, ec, e) })
	case vmOpIntersectExcept:
		return vmEvalPayload(inst, func(e IntersectExceptExpr) (xdm.Sequence, error) {
			return v.evalIntersectExceptExpr(ctx, ec, e)
		})
	default:
		return nil, fmt.Errorf("%w: invalid VM opcode %d", ErrUnsupportedExpr, inst.op)
	}
}

// vmEvalPayload extracts a typed Expr payload from a VM instruction and
// evaluates it with fn. Returns an error if the payload type does not match.
func vmEvalPayload[T Expr](inst vmInstruction, fn func(T) (xdm.Sequence, error)) (xdm.Sequence, error) {
	e, ok := AsExpr[T](inst.payload)
	if !ok {
		return nil, fmt.Errorf("%w: bad payload for %s", ErrUnsupportedExpr, inst.op)
	}

	return fn(e)
}
