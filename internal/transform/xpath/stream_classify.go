package xpath

import (
	"math/big"
	"strings"

	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/transform/xdm"
)

// StreamPosture classifies the streamed nodes a construct can return.
type StreamPosture uint8

const (
	StreamGrounded StreamPosture = iota
	StreamStriding
	StreamCrawling
	StreamClimbing
	StreamRoaming
)

// StreamSweep describes movement through the streamed input.
type StreamSweep uint8

const (
	StreamMotionless StreamSweep = iota
	StreamConsuming
	StreamFreeRanging
)

// StreamKinds is the U-type information relevant to streamability.
type StreamKinds uint16

const (
	StreamDocument StreamKinds = 1 << iota
	StreamElement
	StreamAttribute
	StreamNamespace
	StreamLeaf
	StreamNumeric
	StreamAtomic
	StreamFunction
	StreamNodes      = StreamDocument | StreamElement | StreamAttribute | StreamNamespace | StreamLeaf
	StreamAll        = StreamNodes | StreamNumeric | StreamAtomic | StreamFunction
	streamContainers = StreamDocument | StreamElement
)

// StreamClass records the posture, sweep and possible item kinds of a construct.
// Unknown marks a rule the analysis cannot yet prove, independently of a
// positively identified roaming or free-ranging construct.
type StreamClass struct {
	Posture StreamPosture
	Sweep   StreamSweep
	Kinds   StreamKinds
	Unknown bool
	// Map identifies an expression known to return a map.
	Map bool
}

// StreamFocus gives the context item derived from a construct's result.
func (c StreamClass) StreamFocus() StreamClass {
	c.Sweep = StreamMotionless
	if c.Posture == StreamRoaming {
		c.Sweep = StreamFreeRanging
	}

	return c
}

// StreamInvalid supplies the result of a rule that requires unrestricted access.
func StreamInvalid() StreamClass {
	return StreamClass{Posture: StreamRoaming, Sweep: StreamFreeRanging, Kinds: StreamAll}
}

// StreamUsage describes how an operand's streamed value is used.
type StreamUsage uint8

const (
	StreamInspection StreamUsage = iota
	StreamAbsorption
	StreamTransmission
	StreamNavigation
)

// StreamTypeUsage derives operand usage from the required sequence type.
func StreamTypeUsage(typ *xdm.SequenceType) StreamUsage {
	if typ != nil {
		switch typ.ItemTest.(type) {
		case xdm.AtomicOrUnionType:
			return StreamAbsorption
		case xdm.FunctionTest, xdm.MapTest, xdm.ArrayTest:
			return StreamInspection
		}
	}

	return StreamNavigation
}

// StreamOperand binds the classification of an operand to its role.
type StreamOperand struct {
	Value StreamClass
	Usage StreamUsage
}

func (o StreamOperand) adjusted() StreamClass {
	c := o.Value
	if c.Posture == StreamRoaming || c.Sweep == StreamFreeRanging {
		return StreamInvalid()
	}

	if c.Posture == StreamGrounded {
		return c
	}

	switch o.Usage {
	case StreamAbsorption:
		if c.Kinds&streamContainers != 0 {
			if c.Posture == StreamClimbing {
				return StreamInvalid()
			}

			c.Sweep = StreamConsuming
		}
	case StreamNavigation:
		return StreamInvalid()
	}

	return c
}

// CombineStreamOperands implements the general operand rules in XSLT 3.0
// §19.8.1. Alternative branches are combined using StreamChoice beforehand.
func CombineStreamOperands(operands ...StreamOperand) StreamClass {
	var (
		result         StreamClass
		transmitted    StreamClass
		moving         int
		transmits      bool
		sameMotionless = true
	)

	for _, operand := range operands {
		c := operand.adjusted()
		if c.Sweep == StreamFreeRanging {
			return c
		}

		result.Unknown = result.Unknown || c.Unknown
		if operand.Usage == StreamTransmission {
			result.Kinds |= c.Kinds
		}

		if c.Sweep != StreamConsuming && (operand.Usage != StreamTransmission || c.Posture == StreamGrounded) {
			continue
		}

		moving++
		if moving == 1 {
			transmitted = c
			transmits = operand.Usage == StreamTransmission
		} else {
			sameMotionless = sameMotionless && transmits && operand.Usage == StreamTransmission && c.Posture == transmitted.Posture
		}

		sameMotionless = sameMotionless && c.Sweep == StreamMotionless
	}

	if moving > 1 && !sameMotionless {
		return StreamInvalid()
	}

	if moving > 0 {
		result.Sweep = transmitted.Sweep
		if transmits {
			result.Posture = transmitted.Posture
		}
	}

	return result
}

// StreamChoice combines mutually exclusive branches.
func StreamChoice(branches ...StreamClass) StreamClass {
	var result StreamClass
	for _, branch := range branches {
		result.Unknown = result.Unknown || branch.Unknown
		result.Kinds |= branch.Kinds
		result.Sweep = max(result.Sweep, branch.Sweep)

		switch {
		case result.Posture == StreamGrounded || branch.Posture == StreamRoaming:
			result.Posture = branch.Posture
		case branch.Posture == StreamGrounded || branch.Posture == result.Posture:
		case streamForward(result.Posture) && streamForward(branch.Posture):
			result.Posture = StreamCrawling
		default:
			return StreamInvalid()
		}
	}

	return result
}

func streamForward(p StreamPosture) bool {
	return p == StreamStriding || p == StreamCrawling
}

// StreamFunctionDecl describes dependencies useful when classifying a stylesheet function call.
type StreamFunctionDecl struct {
	Category string
	Params   []xdm.SequenceType
	Return   *xdm.SequenceType
}

// StreamContext supplies the motion and type of the current focus and host bindings.
type StreamContext struct {
	Focus            StreamClass
	Current          StreamClass
	Pattern          bool
	AccumulatorAfter bool
	Variable         func(QualifiedName) (StreamClass, bool)
	Function         func(QualifiedName, int) (StreamFunctionDecl, bool)
	Group            StreamClass
	MergeGroup       StreamClass
}

// ClassifyStream applies the XSLT streamability rules to a bound XPath expression.
func (e *Expression) ClassifyStream(ctx StreamContext) StreamClass {
	if e == nil {
		return StreamClass{}
	}

	return streamClassifier{namespaces: e.staticNamespaces, version: e.version}.classify(e.AST(), ctx)
}

// ClassifyStreamSyntax classifies a pattern predicate before lowering.
func ClassifyStreamSyntax(expr Expr, namespaces map[string]string, ctx StreamContext) StreamClass {
	return streamClassifier{namespaces: namespaces, version: xpathVersion31}.classify(expr, ctx)
}

type streamClassifier struct {
	namespaces map[string]string
	version    int
}

func (s streamClassifier) classify(expr Expr, ctx StreamContext) StreamClass {
	classify := func(e Expr) StreamClass { return s.classify(e, ctx) }
	switch e := derefExpr(expr).(type) {
	case LiteralExpr:
		switch e.Value.(type) {
		case *big.Int, *big.Rat, float64:
			return StreamClass{Kinds: StreamNumeric}
		default:
			return StreamClass{Kinds: StreamAtomic}
		}
	case VariableExpr:
		name := s.variableName(e.Name)
		if ctx.Variable != nil {
			if c, ok := ctx.Variable(name); ok {
				return c
			}
		}

		return StreamClass{Kinds: StreamAll}
	case ContextItemExpr, RootExpr, LocationPath, PathExpr, PathStepExpr, SimpleMapExpr, FilterExpr:
		return s.classifyPath(e, ctx)
	case BinaryExpr:
		return streamBinary(e.Op, classify(e.Left), classify(e.Right))
	case RangeExpr:
		return streamOperation(StreamNumeric, StreamAbsorption, classify(e.Start), classify(e.End))
	case ConcatExpr:
		return streamOperation(StreamAtomic, StreamAbsorption, classify(e.Left), classify(e.Right))
	case UnaryExpr:
		return streamOperation(StreamNumeric, StreamAbsorption, classify(e.Operand))
	case UnionExpr:
		return streamSetOperation(classify(e.Left), classify(e.Right))
	case IntersectExceptExpr:
		left, right := classify(e.Left), classify(e.Right)
		result := streamSetOperation(left, right)

		if _, self := derefExpr(e.Right).(ContextItemExpr); e.Op == TokenExcept && self && left.Posture == StreamStriding && right.Sweep == StreamMotionless {
			// Removing the context item cannot turn peers into overlapping subtrees.
			result.Posture = left.Posture
		}

		return result
	case SequenceExpr:
		operands := make([]StreamOperand, 0, len(e.Items))
		for _, item := range e.Items {
			operands = append(operands, StreamOperand{classify(item), StreamTransmission})
		}

		return CombineStreamOperands(operands...)
	case IfExpr:
		return CombineStreamOperands(StreamOperand{classify(e.Cond), StreamInspection},
			StreamOperand{StreamChoice(classify(e.Then), classify(e.Else)), StreamTransmission})
	case InstanceOfExpr:
		usage := StreamInspection
		if doc, ok := e.Type.ItemTest.(xdm.DocumentTest); ok && doc.Inner != nil {
			usage = StreamAbsorption
		}

		return streamOperation(StreamAtomic, usage, classify(e.Expr))
	case TreatAsExpr:
		item := classify(e.Expr)
		if doc, ok := e.Type.ItemTest.(xdm.DocumentTest); ok && doc.Inner != nil && item.Posture != StreamGrounded {
			return StreamInvalid()
		}

		item.Kinds &= StreamTypeKinds(e.Type.ItemTest)

		return item
	case CastExpr:
		return streamOperation(StreamTypeKinds(xdm.AtomicOrUnionType(e.Type)), StreamAbsorption, classify(e.Expr))
	case CastableExpr:
		return streamOperation(StreamAtomic, StreamAbsorption, classify(e.Expr))
	case FunctionCall:
		return s.function(e, ctx)
	default:
		return s.classifyComposite(expr, ctx)
	}
}

func (s streamClassifier) classifyComposite(expr Expr, ctx StreamContext) StreamClass {
	classify := func(e Expr) StreamClass { return s.classify(e, ctx) }
	switch e := derefExpr(expr).(type) {
	case nil:
		return StreamClass{Unknown: true, Kinds: StreamAll}
	case MapConstructorExpr:
		result := StreamClass{Kinds: StreamFunction}

		for _, pair := range e.Pairs {
			entry := CombineStreamOperands(StreamOperand{classify(pair.Key), StreamAbsorption}, StreamOperand{classify(pair.Value), StreamNavigation})
			result = streamPathJoin(entry, result)
		}

		return result

	case ArrayConstructorExpr:
		operands := make([]StreamOperand, 0, len(e.Items))
		for _, item := range e.Items {
			operands = append(operands, StreamOperand{classify(item), StreamNavigation})
		}

		return streamResult(CombineStreamOperands(operands...), StreamFunction)
	case LookupExpr:
		return streamLookup(classify(e.Expr), e.Key, classify)
	case UnaryLookupExpr:
		return streamLookup(ctx.Focus, e.Key, classify)
	case DynamicFunctionCall:
		return s.dynamicFunction(e, ctx)
	case NamedFunctionRef:
		name := s.qualifiedName(e.Prefix, e.Name, NSFn)
		if name.URI == NSFn && streamFocusDependent(name.Name, e.Arity) && ctx.Focus.Posture != StreamGrounded {
			return StreamInvalid()
		}

		return StreamClass{Kinds: StreamFunction}
	case InlineFunctionExpr:
		return s.inlineFunction(e, ctx)
	case PlaceholderExpr:
		return StreamClass{Kinds: StreamFunction}
	case FLWORExpr:
		return s.flwor(e, ctx)
	case QuantifiedExpr:
		return s.quantified(e, ctx)
	default:
		return StreamClass{Unknown: true, Kinds: StreamAll}
	}
}

func (s streamClassifier) variableName(lexical string) QualifiedName {
	key := VariableKey(lexical, s.namespaces)
	if expanded, ok := strings.CutPrefix(key, "{"); ok {
		uri, local, _ := strings.Cut(expanded, "}")
		return QualifiedName{URI: uri, Name: local}
	}

	return QualifiedName{Name: key}
}

// §19.8.8.16 forbids capturing a streaming parameter. Resolve only
// free variables so a shadowing declaration stays local.
func (s streamClassifier) inlineFunction(e InlineFunctionExpr, ctx StreamContext) StreamClass {
	if ctx.Variable != nil {
		refs := staticRefCollector{bound: map[string]int{}, namespaces: s.namespaces}
		refs.walkInlineFunction(e)

		for _, lexical := range refs.freeVars {
			if v, ok := ctx.Variable(s.variableName(lexical)); ok && v.Posture != StreamGrounded && v.Kinds&StreamNodes != 0 {
				return StreamInvalid()
			}
		}
	}

	return StreamClass{Kinds: StreamFunction}
}

func streamResult(c StreamClass, kinds StreamKinds) StreamClass {
	if c.Sweep != StreamFreeRanging {
		c.Kinds = kinds
	}

	return c
}

func streamOperation(kinds StreamKinds, usage StreamUsage, values ...StreamClass) StreamClass {
	operands := make([]StreamOperand, 0, len(values))
	for _, value := range values {
		operands = append(operands, StreamOperand{value, usage})
	}

	return streamResult(CombineStreamOperands(operands...), kinds)
}

func streamLookup(value StreamClass, key Expr, classify func(Expr) StreamClass) StreamClass {
	if key == nil {
		return streamOperation(StreamAll, StreamInspection, value)
	}

	return streamResult(CombineStreamOperands(StreamOperand{value, StreamInspection}, StreamOperand{classify(key), StreamAbsorption}), StreamAll)
}

func streamBinary(op TokenType, left, right StreamClass) StreamClass {
	switch op {
	case TokenAnd, TokenOr, TokenIs, TokenNodePre, TokenNodeFol:
		return streamOperation(StreamAtomic, StreamInspection, left, right)
	case TokenPlus, TokenMinus, TokenStar, TokenDiv, TokenIdiv, TokenMod:
		kinds := StreamNumeric | StreamAtomic
		if op == TokenIdiv || op == TokenMod || left.Kinds == StreamNumeric && right.Kinds == StreamNumeric {
			kinds = StreamNumeric
		}

		return streamOperation(kinds, StreamAbsorption, left, right)
	default:
		return streamOperation(StreamAtomic, StreamAbsorption, left, right)
	}
}

func streamSetOperation(left, right StreamClass) StreamClass {
	if left.Sweep == StreamFreeRanging || right.Sweep == StreamFreeRanging {
		return StreamInvalid()
	}

	if left.Posture == StreamGrounded && left.Sweep == StreamMotionless {
		return mergeStreamKinds(right, left)
	}

	if right.Posture == StreamGrounded && right.Sweep == StreamMotionless {
		return mergeStreamKinds(left, right)
	}

	if left.Posture == StreamClimbing && right.Posture == StreamClimbing {
		return streamPathJoin(left, right)
	}

	if streamForward(left.Posture) && streamForward(right.Posture) {
		result := streamPathJoin(left, right)
		result.Posture = StreamCrawling

		return result
	}

	if left.Unknown || right.Unknown {
		return StreamClass{Kinds: left.Kinds | right.Kinds, Unknown: true}
	}

	return StreamInvalid()
}

func mergeStreamKinds(result, other StreamClass) StreamClass {
	result.Kinds |= other.Kinds
	result.Unknown = result.Unknown || other.Unknown

	return result
}

func streamRoot(focus StreamClass) StreamClass {
	if focus.Posture == StreamRoaming {
		return StreamInvalid()
	}

	if focus.Posture == StreamGrounded {
		return StreamClass{Kinds: StreamDocument, Unknown: focus.Unknown}
	}

	if focus.Kinds != StreamDocument {
		focus.Posture = StreamClimbing
	}

	focus.Kinds = StreamDocument

	return focus
}

func (s streamClassifier) qualifiedName(prefix, name, defaultURI string) QualifiedName {
	if lexical, ok := strings.CutPrefix(name, "Q{"); ok {
		uri, local, _ := strings.Cut(lexical, "}")
		return QualifiedName{URI: uri, Name: local}
	}

	if prefix == "" {
		return QualifiedName{URI: defaultURI, Name: name}
	}

	uri, found := s.namespaces[prefix]
	if !found {
		uri, _ = PredeclaredNamespace(prefix)
	}

	return QualifiedName{URI: uri, Name: name}
}

// StreamTypeKinds returns the kinds allowed by the item test.
func StreamTypeKinds(test xdm.NodeTest) StreamKinds {
	switch v := test.(type) {
	case xdm.ElementTest, xdm.SchemaElementTest, xdm.NameTest:
		return StreamElement
	case xdm.DocumentTest:
		return StreamDocument
	case xdm.AttributeTest, xdm.SchemaAttributeTest:
		return StreamAttribute
	case xdm.NamespaceNodeTest:
		return StreamNamespace
	case xdm.PITest:
		return StreamLeaf
	case xdm.TypeTest:
		if v.Kind != xdm.NodeKindNode {
			return StreamLeaf
		}

		return StreamNodes
	case xdm.AtomicOrUnionType:
		local := v.Name
		if name, uri, qualified := xdm.SchemaAnnotationParts(v.Name); qualified {
			if uri != "" && uri != lexicon.NamespaceXSD {
				return StreamNumeric | StreamAtomic
			}

			local = name
		} else if prefix, name, found := strings.Cut(v.Name, ":"); found && (prefix == "xs" || prefix == "xsd") {
			local = name
		}

		switch local {
		case lexicon.TypeInteger, lexicon.TypeDecimal, lexicon.TypeDouble, lexicon.TypeFloat, lexicon.TypeNumeric,
			lexicon.TypeLong, lexicon.TypeInt, lexicon.TypeShort, lexicon.TypeByte, lexicon.TypeNonPositiveInteger,
			lexicon.TypeNegativeInteger, lexicon.TypeNonNegativeInteger, lexicon.TypePositiveInteger,
			lexicon.TypeUnsignedLong, lexicon.TypeUnsignedInt, lexicon.TypeUnsignedShort, lexicon.TypeUnsignedByte:
			return StreamNumeric
		case lexicon.TypeString, lexicon.TypeBoolean, lexicon.TypeQName, lexicon.TypeUntypedAtomic,
			lexicon.TypeAnyURI, lexicon.TypeDate, lexicon.TypeDateTime, lexicon.TypeTime, lexicon.TypeDuration:
			return StreamAtomic
		default:
			return StreamNumeric | StreamAtomic
		}
	case xdm.FunctionTest, xdm.MapTest, xdm.ArrayTest:
		return StreamFunction
	default:
		return StreamAll
	}
}
