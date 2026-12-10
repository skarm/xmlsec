package xpath

import (
	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/transform/internal/xdm"
)

const (
	streamRootFunction     = "root"
	streamKeyFunction      = "key"
	streamAccumulatorAfter = "accumulator-after"
	streamCopyOf           = "copy-of"
)

func streamFocusDependent(name string, arity int) bool {
	switch name {
	case lexicon.FnPosition, lexicon.FnLast, "current":
		return true
	case streamKeyFunction:
		return arity == 2
	case "accumulator-before", streamAccumulatorAfter, "lang", "id", "idref", "element-with-id":
		return arity == 1
	case "name", "local-name", "node-name", "namespace-uri", "base-uri", "document-uri", "generate-id", "has-children",
		streamRootFunction, "string", "string-length", "normalize-space", "number", "data", streamCopyOf, "snapshot":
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

func streamSpecialFunction(name string, args []StreamClass, ctx StreamContext) (StreamClass, bool) {
	switch name {
	case fnNameCount, "exists", "empty", "boolean", "not":
		kinds := StreamAtomic
		if name == fnNameCount {
			kinds = StreamNumeric
		}

		return streamOperation(kinds, StreamInspection, args...), true
	case "name", "local-name", "node-name", "namespace-uri", "base-uri", "document-uri", "generate-id", "nilled", "has-children",
		"in-scope-prefixes", "namespace-uri-for-prefix", "resolve-QName":
		if len(args) == 0 {
			args = []StreamClass{ctx.Focus}
		}

		return streamOperation(StreamAtomic, StreamInspection, args...), true
	case streamCopyOf, "snapshot":
		c := streamImplicitArg(args, ctx)

		return streamOperation(c.Kinds, StreamAbsorption, c), true
	case "string", "normalize-space":
		return streamOperation(StreamAtomic, StreamAbsorption, streamImplicitArg(args, ctx)), true
	case "string-length", "number":
		return streamOperation(StreamNumeric, StreamAbsorption, streamImplicitArg(args, ctx)), true
	case "data":
		return streamOperation(StreamAtomic|StreamNumeric, StreamAbsorption, streamImplicitArg(args, ctx)), true

	case "head", "tail", "outermost", "zero-or-one", "exactly-one", "one-or-more", "unordered", "subsequence", "remove", "insert-before", "trace":
		return streamTransmittingFunction(name, args), true
	case "path":
		return streamOperation(StreamAtomic, StreamNavigation, streamImplicitArg(args, ctx)), true
	case "reverse", "innermost", "sort":
		return streamOperation(StreamAll, StreamNavigation, args...), true
	case "deep-equal":
		return streamOperation(StreamAtomic, StreamAbsorption, args...), true
	case streamKeyFunction, "id", "idref", "element-with-id":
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
	case "xml-to-json":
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

		if i == 0 || name == "insert-before" && i == 2 {
			usage = StreamTransmission
		}

		ops = append(ops, StreamOperand{arg, usage})
	}

	c := CombineStreamOperands(ops...)
	if c.Posture == StreamCrawling && (name == "outermost" || name == "head" || name == "zero-or-one" || name == "exactly-one") {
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
	if len(args) == 0 || fn.Category == "" || fn.Category == "unclassified" {
		return streamSignature(args, fn.Params, false, fn.Return)
	}

	first := args[0]
	usage := StreamTransmission

	switch fn.Category {
	case "absorbing":
		if first.Posture == StreamCrawling {
			return StreamInvalid()
		}

		usage = StreamAbsorption
	case "inspection", "ascent":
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
	if fn.Category == "ascent" {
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
		(fn.Category == "shallow-descent" || fn.Category == "deep-descent") {
		if first.Posture != StreamStriding {
			return StreamInvalid()
		}

		c.Sweep = StreamConsuming
		if fn.Category == "deep-descent" {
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
		params := make([]xdm.SequenceType, len(f.Params))
		for i, param := range f.Params {
			if param.TypeHint != nil {
				params[i] = *param.TypeHint
			}
		}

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
	name := s.qualifiedName("", lexical, "")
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
	case "current":
		return ctx.Current, true
	case "current-group":
		return ctx.Group, true
	case "current-merge-group":
		return streamPathJoin(streamOperation(StreamAll, StreamAbsorption, args...), ctx.MergeGroup), true
	case "current-grouping-key", "current-merge-key":
		return StreamClass{Kinds: StreamNumeric | StreamAtomic}, true
	case lexicon.FnPosition, lexicon.FnLast:
		if ctx.Focus.Posture != StreamGrounded && (name == lexicon.FnLast && ctx.Focus.Posture != StreamClimbing || ctx.Pattern) {
			return StreamInvalid(), true
		}

		return StreamClass{Kinds: StreamNumeric}, true
	case "function-lookup":
		if ctx.Pattern && ctx.Focus.Posture != StreamGrounded {
			return StreamInvalid(), true
		}

		return streamOperation(StreamFunction, StreamAbsorption, args...), true
	case streamRootFunction:
		return streamRoot(streamImplicitArg(args, ctx)), true
	case streamAccumulatorAfter, "accumulator-before":
		c := streamOperation(StreamAll, StreamAbsorption, args...)

		if name == streamAccumulatorAfter && ctx.Focus.Posture == StreamClimbing {
			return StreamInvalid(), true
		}

		if name == streamAccumulatorAfter && ctx.Focus.Posture != StreamGrounded && !ctx.AccumulatorAfter {
			c = streamPathJoin(c, StreamClass{Kinds: StreamAll, Sweep: StreamConsuming})
		}

		return c, true
	}

	return StreamClass{}, false
}
