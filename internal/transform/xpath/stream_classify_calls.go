package xpath

import (
	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/transform/xdm"
)

const (
	streamKeyFunction = "key"
)

func streamFocusDependent(name string, arity int) bool {
	switch name {
	case lexicon.FnPosition, lexicon.FnLast, lexicon.FnCurrent:
		return true
	case streamKeyFunction:
		return arity == 2
	case lexicon.FnAccumulatorBefore, lexicon.FnAccumulatorAfter, fnNameLang, fnNameID, fnNameIDRef, fnNameElementWithID:
		return arity == 1
	case lexicon.FnName, nameLocalName, nameNodeName, nameNamespaceURI, fnNameBaseURI, fnNameDocumentURI, lexicon.FnGenerateID, nameHasChildren,
		fnNameRoot, fnNameString, nameStringLength, fnNameNormalizeSpace, fnNameNumber, fnNameData, lexicon.FnCopyOf, lexicon.FnSnapshot:
		return arity == 0
	default:
		return false
	}
}

func (s streamClassifier) function(call FunctionCall, ctx StreamContext) StreamClass {
	name := s.qualifiedName(call.Prefix, call.Name, NSFn)
	args := make([]StreamClass, 0, len(call.Args))

	for _, arg := range call.Args {
		args = append(args, s.classify(arg, ctx))
	}

	if name.URI == NSFn {
		if c, ok := streamContextFunction(name.Name, args, ctx); ok {
			return c
		}

		if c, ok := s.streamHigherOrder(name.Name, call.Args, args, ctx); ok {
			return c
		}

		if c, ok := streamSpecialFunction(name.Name, args, ctx); ok {
			return c
		}
	}

	if ctx.Function != nil {
		if decl, ok := ctx.Function(name, len(args)); ok {
			return streamStylesheetCall(decl, args)
		}
	}

	if name.URI == lexicon.NamespaceXSD {
		return streamOperation(StreamTypeKinds(xdm.AtomicOrUnionType{Name: name.Name}), StreamAbsorption, args...)
	}

	if sig := lookupFunctionSignature(s.version, name.URI, name.Name, len(args)); sig != nil {
		return streamSignature(args, sig.ParamTypes, sig.RepeatParamType, sig.ReturnType)
	}

	result := streamOperation(StreamAll, StreamNavigation, args...)
	result.Unknown = result.Unknown || result.Sweep != StreamFreeRanging

	return result
}

// XSLT 3.0 §19.8.9.8–11. The callback parameter receiving each item
// determines its usage. fold-right always navigates the input in reverse.
func (s streamClassifier) streamHigherOrder(name string, exprs []Expr, args []StreamClass, ctx StreamContext) (StreamClass, bool) {
	switch name {
	case nameFoldLeft, nameFoldRight, nameForEachPair:
		if len(args) != 3 {
			return StreamClass{}, false
		}
	case nameForEach:
		if len(args) != 2 {
			return StreamClass{}, false
		}
	default:
		return StreamClass{}, false
	}

	last := len(args) - 1
	params := make([]xdm.SequenceType, len(args))
	params[last].ItemTest = xdm.FunctionTest{}

	if name != nameFoldRight {
		callback := s.streamCallbackParams(exprs[last], ctx)
		if len(callback) == last {
			if name == nameFoldLeft {
				params[0] = callback[1]
			} else {
				copy(params, callback)
			}
		}
	}

	return streamSignature(args, params, false, nil), true
}

func (s streamClassifier) streamCallbackParams(expr Expr, ctx StreamContext) []xdm.SequenceType {
	switch f := derefExpr(expr).(type) {
	case InlineFunctionExpr:
		params := make([]xdm.SequenceType, len(f.Params))
		for i, param := range f.Params {
			if param.TypeHint != nil {
				params[i] = *param.TypeHint
			}
		}

		return params
	case NamedFunctionRef:
		name := s.qualifiedName(f.Prefix, f.Name, NSFn)
		if ctx.Function != nil {
			if decl, ok := ctx.Function(name, f.Arity); ok {
				return decl.Params
			}
		}

		if sig := lookupFunctionSignature(s.version, name.URI, name.Name, f.Arity); sig != nil {
			return sig.ParamTypes
		}
	}

	return nil
}

func streamSpecialFunction(name string, args []StreamClass, ctx StreamContext) (StreamClass, bool) {
	switch name {
	case fnNameCount, fnNameExists, fnNameEmpty, fnNameBoolean, fnNameNot:
		kinds := StreamAtomic
		if name == fnNameCount {
			kinds = StreamNumeric
		}

		return streamOperation(kinds, StreamInspection, args...), true
	case lexicon.FnName, nameLocalName, nameNodeName, nameNamespaceURI, fnNameBaseURI, fnNameDocumentURI, lexicon.FnGenerateID, fnNameNilled, nameHasChildren,
		fnNameInScopePrefixes, fnNameNamespaceURIForPrefix, fnNameResolveQName:
		if len(args) == 0 {
			args = []StreamClass{ctx.Focus}
		}

		return streamOperation(StreamAtomic, StreamInspection, args...), true
	case lexicon.FnCopyOf, lexicon.FnSnapshot:
		c := streamImplicitArg(args, ctx)

		return streamOperation(c.Kinds, StreamAbsorption, c), true
	case fnNameString, fnNameNormalizeSpace:
		return streamOperation(StreamAtomic, StreamAbsorption, streamImplicitArg(args, ctx)), true
	case nameStringLength, fnNameNumber:
		return streamOperation(StreamNumeric, StreamAbsorption, streamImplicitArg(args, ctx)), true
	case fnNameData:
		return streamOperation(StreamAtomic|StreamNumeric, StreamAbsorption, streamImplicitArg(args, ctx)), true

	case fnNameLang:
		if len(args) == 1 {
			args = append(args, ctx.Focus)
		}

		if len(args) == 2 {
			result := CombineStreamOperands(StreamOperand{args[0], StreamAbsorption}, StreamOperand{args[1], StreamInspection})

			return streamResult(result, StreamAtomic), true
		}

		return StreamClass{}, false
	case fnNameHead, nameTail, fnNameOutermost, fnNameZeroOrOne, fnNameExactlyOne, fnNameOneOrMore, fnNameUnordered, fnNameSubsequence, nameRemove, fnNameInsertBefore, fnNameTrace:
		return streamTransmittingFunction(name, args), true
	case namePath:
		return streamOperation(StreamAtomic, StreamNavigation, streamImplicitArg(args, ctx)), true
	case nameReverse, fnNameInnermost, nameSort:
		return streamOperation(StreamAll, StreamNavigation, args...), true
	case fnNameDeepEqual:
		return streamOperation(StreamAtomic, StreamAbsorption, args...), true
	case streamKeyFunction, fnNameID, fnNameIDRef, fnNameElementWithID:
		if len(args) == 1 || name == streamKeyFunction && len(args) == 2 {
			args = append(args, ctx.Focus)
		}

		ops := make([]StreamOperand, 0, len(args))
		for i, arg := range args {
			usage := StreamAbsorption
			if i == len(args)-1 {
				usage = StreamNavigation
			}

			ops = append(ops, StreamOperand{arg, usage})
		}

		return streamResult(CombineStreamOperands(ops...), StreamNodes), true
	case fnNameXMLToJSON:
		ops := make([]StreamOperand, 0, len(args))
		for i, arg := range args {
			usage := StreamAbsorption
			if i > 0 {
				usage = StreamInspection
			}

			ops = append(ops, StreamOperand{arg, usage})
		}

		return streamResult(CombineStreamOperands(ops...), StreamAtomic), true
	}

	return StreamClass{}, false
}

func streamImplicitArg(args []StreamClass, ctx StreamContext) StreamClass {
	if len(args) != 0 {
		return args[0]
	}

	return ctx.Focus
}

func streamTransmittingFunction(name string, args []StreamClass) StreamClass {
	ops := make([]StreamOperand, 0, len(args))

	for i, arg := range args {
		usage := StreamAbsorption

		if i == 0 || name == fnNameInsertBefore && i == 2 {
			usage = StreamTransmission
		}

		ops = append(ops, StreamOperand{arg, usage})
	}

	c := CombineStreamOperands(ops...)
	if c.Posture == StreamCrawling && (name == fnNameOutermost || name == fnNameHead || name == fnNameZeroOrOne || name == fnNameExactlyOne) {
		c.Posture = StreamStriding
	}

	return c
}

func streamSignature(args []StreamClass, params []xdm.SequenceType, repeat bool, result *xdm.SequenceType) StreamClass {
	ops := make([]StreamOperand, 0, len(args))

	for i, arg := range args {
		j := i

		if repeat && j >= len(params) {
			j = len(params) - 1
		}

		usage := StreamNavigation

		if j >= 0 && j < len(params) {
			usage = StreamTypeUsage(&params[j])
		}

		ops = append(ops, StreamOperand{arg, usage})
	}

	c := CombineStreamOperands(ops...)

	if result != nil {
		return streamResult(c, StreamTypeKinds(result.ItemTest))
	}

	return streamResult(c, StreamAll)
}

func streamStylesheetCall(fn StreamFunctionDecl, args []StreamClass) StreamClass {
	if len(args) == 0 || fn.Category == "" || fn.Category == lexicon.StreamUnclassified {
		return streamSignature(args, fn.Params, false, fn.Return)
	}

	first := args[0]
	usage := StreamTransmission

	switch fn.Category {
	case lexicon.StreamAbsorbing:
		if first.Posture == StreamCrawling {
			return StreamInvalid()
		}

		usage = StreamAbsorption
	case lexicon.StreamInspection, lexicon.StreamAscent:
		usage = StreamInspection
	}

	ops := []StreamOperand{{first, usage}}

	for i, arg := range args[1:] {
		usage := StreamNavigation
		if i+1 < len(fn.Params) {
			usage = StreamTypeUsage(&fn.Params[i+1])
		}

		ops = append(ops, StreamOperand{arg, usage})
	}

	c := CombineStreamOperands(ops...)
	if fn.Category == lexicon.StreamAscent {
		if c.Sweep != StreamMotionless {
			return StreamInvalid()
		}

		// Inspection classifies the use of the argument. An ancestor
		// returned from a streamed argument still belongs to that stream.
		if first.Posture != StreamGrounded {
			c.Posture = StreamClimbing
		}
		// Inspection discards the argument kinds, not the result kinds.
		// The default stylesheet function result type is item()*.
		c.Kinds = StreamAll
	}

	if c.Sweep != StreamFreeRanging && first.Posture != StreamGrounded &&
		(fn.Category == lexicon.StreamShallowDescent || fn.Category == lexicon.StreamDeepDescent) {
		if first.Posture != StreamStriding {
			return StreamInvalid()
		}

		c.Sweep = StreamConsuming
		if fn.Category == lexicon.StreamDeepDescent {
			c.Posture = StreamCrawling
		}
	}

	if fn.Return != nil {
		c = streamResult(c, StreamTypeKinds(fn.Return.ItemTest))
	}

	return c
}

func (s streamClassifier) dynamicFunction(call DynamicFunctionCall, ctx StreamContext) StreamClass {
	args := make([]StreamClass, 0, len(call.Args))
	for _, arg := range call.Args {
		args = append(args, s.classify(arg, ctx))
	}

	callee := s.classify(call.Func, ctx)

	var c StreamClass

	switch f := derefExpr(call.Func).(type) {
	case NamedFunctionRef:
		name := s.qualifiedName(f.Prefix, f.Name, NSFn)
		if sig := lookupFunctionSignature(s.version, name.URI, name.Name, f.Arity); sig != nil {
			c = streamSignature(args, sig.ParamTypes, sig.RepeatParamType, sig.ReturnType)
		} else {
			c = streamOperation(StreamAll, StreamNavigation, args...)
		}
	case InlineFunctionExpr:
		params := s.streamCallbackParams(f, ctx)
		c = streamSignature(args, params, false, f.ReturnType)
	default:
		usage := StreamNavigation
		if callee.Map {
			usage = StreamAbsorption
		}

		c = streamOperation(StreamAll, usage, args...)
	}

	return CombineStreamOperands(StreamOperand{callee, StreamInspection}, StreamOperand{c, StreamTransmission})
}

func (s streamClassifier) flwor(expr FLWORExpr, ctx StreamContext) StreamClass {
	var ops []StreamOperand

	for _, clause := range expr.Clauses {
		var (
			binding Expr
			name    string
		)

		switch v := clause.(type) {
		case ForClause:
			binding, name = v.Expr, v.Var
		case LetClause:
			binding, name = v.Expr, v.Var
		}

		value := s.classify(binding, ctx)
		ops = append(ops, StreamOperand{value, StreamNavigation})
		ctx = s.bindXPathVariable(ctx, name, value.Kinds)
	}

	result := s.classify(expr.Return, ctx)

	for _, clause := range expr.Clauses {
		if _, repeated := clause.(ForClause); repeated && (result.Sweep != StreamMotionless || result.Posture != StreamGrounded) {
			return StreamInvalid()
		}
	}

	return CombineStreamOperands(append(ops, StreamOperand{result, StreamTransmission})...)
}

func (s streamClassifier) quantified(expr QuantifiedExpr, ctx StreamContext) StreamClass {
	var ops []StreamOperand

	for _, binding := range expr.Bindings {
		value := s.classify(binding.Domain, ctx)
		if len(expr.Bindings) == 1 && streamForward(value.Posture) {
			// A motionless test can inspect each streamed item before reading
			// the next one, as in the equivalent exists() over a filter.
			bound := s.bindXPathVariableClass(ctx, binding.Var, value.StreamFocus())
			test := s.classify(expr.Satisfies, bound)

			if test.Sweep == StreamMotionless && test.Posture == StreamGrounded {
				return streamOperation(StreamAtomic, StreamInspection, value, test)
			}

			return StreamInvalid()
		}

		ops = append(ops, StreamOperand{value, StreamNavigation})
		ctx = s.bindXPathVariable(ctx, binding.Var, value.Kinds)
	}

	test := s.classify(expr.Satisfies, ctx)

	if test.Sweep != StreamMotionless {
		return StreamInvalid()
	}

	return streamResult(CombineStreamOperands(append(ops, StreamOperand{test, StreamInspection})...), StreamAtomic)
}

func (s streamClassifier) bindXPathVariable(ctx StreamContext, lexical string, kinds StreamKinds) StreamContext {
	return s.bindXPathVariableClass(ctx, lexical, StreamClass{Kinds: kinds})
}

func (s streamClassifier) bindXPathVariableClass(ctx StreamContext, lexical string, value StreamClass) StreamContext {
	name := s.variableName(lexical)
	prior := ctx.Variable
	ctx.Variable = func(query QualifiedName) (StreamClass, bool) {
		if name == query {
			return value, true
		}

		if prior != nil {
			return prior(query)
		}

		return StreamClass{}, false
	}

	return ctx
}

func streamContextFunction(name string, args []StreamClass, ctx StreamContext) (StreamClass, bool) {
	switch name {
	case lexicon.FnCurrent:
		return ctx.Current, true
	case lexicon.FnCurrentGroup:
		return ctx.Group, true
	case lexicon.FnCurrentMergeGroup:
		return streamPathJoin(streamOperation(StreamAll, StreamAbsorption, args...), ctx.MergeGroup), true
	case lexicon.FnCurrentGroupingKey, lexicon.FnCurrentMergeKey:
		return StreamClass{Kinds: StreamNumeric | StreamAtomic}, true
	case lexicon.FnPosition, lexicon.FnLast:
		if ctx.Focus.Posture != StreamGrounded && (name == lexicon.FnLast && ctx.Focus.Posture != StreamClimbing || ctx.Pattern) {
			return StreamInvalid(), true
		}

		return StreamClass{Kinds: StreamNumeric}, true
	case fnNameFunctionLookup:
		if ctx.Pattern && ctx.Focus.Posture != StreamGrounded {
			return StreamInvalid(), true
		}

		return streamOperation(StreamFunction, StreamAbsorption, args...), true
	case fnNameRoot:
		return streamRoot(streamImplicitArg(args, ctx)), true
	case lexicon.FnAccumulatorAfter, lexicon.FnAccumulatorBefore:
		c := streamOperation(StreamAll, StreamAbsorption, args...)

		if name == lexicon.FnAccumulatorAfter && ctx.Focus.Posture == StreamClimbing {
			return StreamInvalid(), true
		}

		if name == lexicon.FnAccumulatorAfter && ctx.Focus.Posture != StreamGrounded && !ctx.AccumulatorAfter {
			c = streamPathJoin(c, StreamClass{Kinds: StreamAll, Sweep: StreamConsuming})
		}

		return c, true
	}

	return StreamClass{}, false
}
