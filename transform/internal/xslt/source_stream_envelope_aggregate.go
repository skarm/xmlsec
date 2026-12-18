package xslt

import (
	"context"
	"errors"
	"math/big"
	"slices"
	"strings"

	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/transform/xdm"
	"github.com/skarm/xmlsec/internal/transform/xpath"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/transform/internal/schematypes"
	"github.com/skarm/xmlsec/xsd"
)

const (
	streamRoundHalfToEven   = "round-half-to-even"
	streamFnStartsWith      = "starts-with"
	sourceAggregateDistinct = "distinct-values"
)

type streamEnvelopeAggregate struct {
	operation string
	record    tree.Name
	attribute tree.Name
	fallback  *xpath.Expression
	precision *xpath.Expression
}

func planStreamEnvelopeAggregate(expr *xpath.Expression) *streamEnvelopeAggregate {
	if expr == nil {
		return nil
	}

	call, ok := forkFunctionCall(expr.AST())
	if !ok {
		return nil
	}

	name, builtin := expr.StreamingFunction(call)
	if !builtin {
		return nil
	}

	if name == streamRoundHalfToEven {
		return planRoundedEnvelopeAggregate(expr, call)
	}

	return planTypedEnvelopeAggregate(expr, call, name)
}

func planRoundedEnvelopeAggregate(expr *xpath.Expression, wrapper xpath.FunctionCall) *streamEnvelopeAggregate {
	if len(wrapper.Args) != 2 {
		return nil
	}

	call, ok := forkFunctionCall(wrapper.Args[0])
	if !ok {
		return nil
	}

	name, builtin := expr.StreamingFunction(call)
	if !builtin || name != sourceAggregateAverage && name != sourceAggregateSum {
		return nil
	}

	plan := planTypedEnvelopeAggregate(expr, call, name)
	if plan == nil {
		return nil
	}

	plan.precision = compileEnvelopeNumericLiteral(expr, wrapper.Args[1])
	if plan.precision == nil {
		return nil
	}

	return plan
}

func planTypedEnvelopeAggregate(expr *xpath.Expression, call xpath.FunctionCall, name string) *streamEnvelopeAggregate {
	if len(call.Args) != 1 && (name != sourceAggregateSum || len(call.Args) != 2) {
		return nil
	}

	var plan streamEnvelopeAggregate

	selection := call.Args[0]

	switch name {
	case sourceAggregateCount:
		data, ok := forkFunctionCall(selection)
		if !ok || len(data.Args) != 1 {
			return nil
		}

		name, builtin := expr.StreamingFunction(data)
		if !builtin || name != fnNameData {
			return nil
		}

		selection = data.Args[0]
	case sourceAggregateAverage, sourceAggregateSum:
		if len(call.Args) == 2 {
			plan.fallback = compileEnvelopeNumericLiteral(expr, call.Args[1])
			if plan.fallback == nil {
				return nil
			}
		}
	default:
		return nil
	}

	if !streamRecordChildPath(selection) {
		return nil
	}

	path, attr, ok := expr.StreamingAttributeParentPath(selection)
	if !ok || len(path) != 1 || !fixedEnvelopeName(path[0]) || !fixedEnvelopeName(attr) {
		return nil
	}

	plan.operation, plan.record, plan.attribute = name, path[0].Name, attr.Name

	return &plan
}

func fixedEnvelopeName(step tree.RecordStep) bool {
	return !step.AnyLocal && !step.AnyNamespace && !step.Descendants && step.Position == 0
}

func compileEnvelopeNumericLiteral(expr *xpath.Expression, syntax xpath.Expr) *xpath.Expression {
	value := syntax
	if unary, ok := syntax.(xpath.UnaryExpr); ok {
		value = unary.Operand
	}

	literal, ok := value.(xpath.LiteralExpr)
	if !ok {
		return nil
	}

	switch literal.Value.(type) {
	case int64, *big.Int, *big.Rat, float64:
		compiled, err := expr.CompileFragment(syntax)
		if err == nil {
			return compiled
		}
	}

	return nil
}

func (s *documentStreamDispatch) evaluateEnvelopeAggregate(ctx context.Context, plan *streamEnvelopeAggregate) (*xpath.Result, error) {
	if err := consumeDocumentEvents(&s.envelopeConsumed); err != nil {
		return nil, err
	}

	sequence, err := s.readEnvelopeAggregate(ctx, plan)
	if err != nil {
		return nil, err
	}

	return xpath.SequenceResult(sequence), nil
}

func (s *documentStreamDispatch) readEnvelopeAggregate(ctx context.Context, plan *streamEnvelopeAggregate) (xdm.Sequence, error) {
	var (
		fold         xpath.ExactNumericFold
		count        int
		aggregateErr error
	)

	for {
		event, ok, err := s.nextEvent()
		if err != nil {
			return nil, err
		}

		if !ok || event.closed {
			break
		}

		if aggregateErr == nil {
			aggregateErr = plan.addRecord(ctx, event, &fold, &count)
			if failure := envelopeAggregateControlFailure(ctx, aggregateErr); failure != nil {
				return nil, failure
			}
		}
	}

	var sequence xdm.Sequence
	if aggregateErr == nil {
		sequence, aggregateErr = s.finishEnvelopeAggregate(ctx, plan, &fold, count)
	}

	if aggregateErr != nil {
		if failure := envelopeAggregateControlFailure(ctx, aggregateErr); failure != nil {
			return nil, failure
		}

		// The source document must finish validation before the stylesheet
		// observes an error from its aggregate expression.
		if sourceErr := s.finish(); sourceErr != nil {
			return nil, sourceErr
		}
	}

	return sequence, aggregateErr
}

func envelopeAggregateControlFailure(ctx context.Context, err error) error {
	if errors.Is(err, ErrSourceStreamingUnavailable) {
		return nil
	}

	return preserveControlFailure(ctx, err)
}

func (p *streamEnvelopeAggregate) addRecord(ctx context.Context, event documentStreamEvent, fold *xpath.ExactNumericFold, count *int) error {
	if event.envelope != nil {
		return ErrSourceStreamingUnavailable
	}

	if event.record == nil || event.record.Root().Name() != p.record {
		return nil
	}

	if event.assessment == nil {
		return ErrSourceStreamingUnavailable
	}

	root := event.assessment.AugmentedDocument().Root()

	annotation, known := event.assessment.Attribute(root, p.attribute)
	if !known {
		if _, present := root.Attribute(p.attribute); present {
			return ErrSourceStreamingUnavailable
		}

		return nil
	}

	return p.addAnnotation(ctx, annotation, fold, count)
}

func (p *streamEnvelopeAggregate) addAnnotation(ctx context.Context, annotation xsd.Annotation, fold *xpath.ExactNumericFold, count *int) error {
	if !annotation.HasTypedValue {
		return ErrSourceStreamingUnavailable
	}

	if err := xpath.Charge(ctx, len(annotation.Values)); err != nil {
		return err
	}

	*count += len(annotation.Values)

	if p.operation == sourceAggregateCount {
		return nil
	}

	for _, value := range annotation.Values {
		item, err := schematypes.Atomic(ctx, value)
		if err != nil {
			return err
		}

		supported, err := fold.Add(ctx, item)
		if err != nil {
			return err
		}

		if !supported {
			return ErrSourceStreamingUnavailable
		}
	}

	return nil
}

func (s *documentStreamDispatch) finishEnvelopeAggregate(ctx context.Context, plan *streamEnvelopeAggregate, fold *xpath.ExactNumericFold, count int) (xdm.Sequence, error) {
	if plan.operation == sourceAggregateCount {
		return xdm.SingleInteger(int64(count)), nil
	}

	if count == 0 && plan.fallback != nil {
		value, err := s.ec.evalXPath(ctx, plan.fallback, s.envelope)
		if err != nil {
			return nil, err
		}

		return s.roundEnvelopeAggregate(ctx, plan, value.Sequence())
	}

	sequence := fold.Sum()
	if plan.operation == sourceAggregateAverage {
		value, err := fold.Average(ctx)
		if err != nil {
			return nil, err
		}

		sequence = value
	}

	return s.roundEnvelopeAggregate(ctx, plan, sequence)
}

func (s *documentStreamDispatch) roundEnvelopeAggregate(ctx context.Context, plan *streamEnvelopeAggregate, sequence xdm.Sequence) (xdm.Sequence, error) {
	if plan.precision == nil {
		return sequence, nil
	}

	precision, err := s.ec.evalXPath(ctx, plan.precision, s.envelope)
	if err != nil {
		return nil, err
	}

	return xpath.HostBuiltin(s.ec.stylesheet.xpathVersion(), streamRoundHalfToEven).Call(ctx, []xdm.Sequence{sequence, precision.Sequence()})
}

// Projections consume an envelope before its result attribute is emitted.
// Accumulator traversal and a non-rollback try require their own reader path.
func (ec *execContext) canProjectUntypedEnvelope() bool {
	if ec.nonRollbackTry {
		return false
	}

	if stream := ec.documentStream; stream != nil && stream.accum != nil && len(stream.accum.names) != 0 {
		return false
	}

	mode := ec.lookupModeDef(ec.currentMode)

	return mode == nil || mode.UseAccumulators == nil || *mode.UseAccumulators == ""
}

type untypedEnvelopeProjection struct {
	operation    string
	path         *xpath.Expression
	continuation *xpath.Expression
}

func planUntypedEnvelopeProjection(expr *xpath.Expression) *untypedEnvelopeProjection {
	if expr == nil {
		return nil
	}

	call, ok := forkFunctionCall(expr.AST())
	if !ok || len(call.Args) == 0 {
		return nil
	}

	name, builtin := expr.StreamingFunction(call)
	if !builtin {
		return nil
	}

	plan := &untypedEnvelopeProjection{operation: name}

	switch name {
	case "replace":
		if len(call.Args) != 3 && len(call.Args) != 4 {
			return nil
		}

		first, ok := forkFunctionCall(call.Args[0])

		fn, builtin := expr.StreamingFunction(first)
		if !ok || !builtin || fn != fnNameString || len(first.Args) != 1 {
			return nil
		}

		if _, dot := first.Args[0].(xpath.ContextItemExpr); !dot {
			return nil
		}

		for _, arg := range call.Args[1:] {
			if _, ok := arg.(xpath.LiteralExpr); !ok {
				return nil
			}
		}

		call.Args = slices.Clone(call.Args)
		call.Args[0] = xpath.VariableExpr{Name: streamProjectionInput}

		cont, err := expr.CompileFragment(call)
		if err != nil {
			return nil
		}

		return &untypedEnvelopeProjection{operation: fnNameString, continuation: cont}
	case sourceAggregateCount, sourceAggregateSum, sourceAggregateAverage:
		if len(call.Args) != 1 {
			return nil
		}
	case streamFnStartsWith:
		plan.continuation = compileEnvelopeStringTest(expr, call)
		if plan.continuation == nil {
			return nil
		}
	default:
		return nil
	}

	plan.path = compileEnvelopeElementPath(expr, call.Args[0])
	if plan.path == nil {
		return nil
	}

	return plan
}

// An independent downward path returns the same nodes when evaluated on each
// direct child subtree with its copy of the envelope. XPath positions would
// depend on sibling subtrees and are excluded by this check.
func compileEnvelopeElementPath(expr *xpath.Expression, syntax xpath.Expr) *xpath.Expression {
	var absolute bool

	switch value := syntax.(type) {
	case xpath.LocationPath:
		absolute = value.Absolute
	case *xpath.LocationPath:
		absolute = value.Absolute
	case xpath.PathExpr:
		absolute = value.Path == nil || value.Path.Absolute
	default:
		return nil
	}

	if absolute {
		return nil
	}

	steps, ok := expr.StreamingCountPath(syntax)
	if !ok || slices.ContainsFunc(steps, func(step tree.RecordStep) bool { return step.Position != 0 }) {
		return nil
	}

	path, err := expr.CompileFragment(syntax)
	if err != nil {
		return nil
	}

	return path
}

func compileEnvelopeStringTest(expr *xpath.Expression, call xpath.FunctionCall) *xpath.Expression {
	if len(call.Args) != 2 {
		return nil
	}

	prefix, literal := call.Args[1].(xpath.LiteralExpr)
	if !literal {
		return nil
	}

	if _, ok := prefix.Value.(string); !ok {
		return nil
	}

	call.Args = []xpath.Expr{xpath.VariableExpr{Name: streamProjectionInput}, call.Args[1]}

	continuation, err := expr.CompileFragment(call)
	if err != nil {
		return nil
	}

	return continuation
}

func (s *documentStreamDispatch) evaluateUntypedEnvelopeProjection(ctx context.Context, plan *untypedEnvelopeProjection) (*xpath.Result, error) {
	if plan.operation == fnNameString {
		var text strings.Builder

		if err := s.outputRecords(func(node xdm.Node) error {
			if node.Type() != xdm.ElementNode && node.Type() != xdm.TextNode {
				return nil
			}

			value := xdm.StringValue(node)
			if err := xpath.ChargeString(ctx, len(value)); err != nil {
				return err
			}

			text.WriteString(value)

			return nil
		}); err != nil {
			return nil, err
		}

		s.ec.pushVarScope()
		defer s.ec.popVarScope()

		s.ec.setVar(streamProjectionInput, xdm.SingleString(text.String()))

		return s.ec.evalXPath(ctx, plan.continuation, s.envelope)
	}

	if err := consumeDocumentEvents(&s.envelopeConsumed); err != nil {
		return nil, err
	}

	fold := newStreamAggregate(plan.operation)

	if err := s.visitEnvelopeMatches(ctx, plan.path, func(node xdm.Node) error {
		fold.count++

		return fold.addAggregate(ctx, node)
	}); err != nil {
		return nil, err
	}

	if plan.continuation == nil {
		return xpath.SequenceResult(fold.aggregateResult()), nil
	}

	s.ec.pushVarScope()
	defer s.ec.popVarScope()

	var value xdm.Sequence
	if fold.count != 0 {
		value = xdm.SingleAtomic(xdm.AtomicValue{TypeName: xdm.TypeUntypedAtomic, Value: fold.text})
	}

	s.ec.setVar(streamProjectionInput, value)

	return s.ec.evalXPath(ctx, plan.continuation, s.envelope)
}

func (s *documentStreamDispatch) visitEnvelopeMatches(ctx context.Context, path *xpath.Expression, visit func(xdm.Node) error) error {
	return s.visitEnvelopeSelections(ctx, path, func(sequence xdm.Sequence) error {
		for item := range xdm.SequenceItems(sequence) {
			node, ok := item.(xdm.NodeItem)
			if !ok {
				return ErrSourceStreamingUnavailable
			}

			if err := visit(node.Node); err != nil {
				return err
			}
		}

		return nil
	})
}

func (s *documentStreamDispatch) visitEnvelopeSelections(ctx context.Context, path *xpath.Expression, visit func(xdm.Sequence) error) error {
	var projectionErr error

	for {
		event, ok, err := s.nextEvent()
		if err != nil {
			return err
		}

		if !ok || event.closed {
			break
		}

		if projectionErr == nil {
			projectionErr = s.visitEnvelopeRecord(ctx, event, path, visit)
			if failure := s.envelopeProjectionControlFailure(ctx, projectionErr); failure != nil {
				return failure
			}
		}
	}

	if projectionErr != nil {
		if sourceErr := s.finish(); sourceErr != nil {
			return sourceErr
		}
	}

	return projectionErr
}

func (s *documentStreamDispatch) envelopeProjectionControlFailure(ctx context.Context, err error) error {
	if s.validation != nil {
		return envelopeAggregateControlFailure(ctx, err)
	}

	return preserveControlFailure(ctx, err)
}

func (s *documentStreamDispatch) visitEnvelopeRecord(ctx context.Context, event documentStreamEvent, path *xpath.Expression, visit func(xdm.Sequence) error) error {
	if event.envelope != nil {
		return ErrSourceStreamingUnavailable
	}

	if event.record == nil {
		if s.validation != nil {
			return nil
		}

		return s.skipRecord(event, true)
	}

	item, err := s.wrapEvent(event, true)
	if err != nil {
		return err
	}

	if s.validation != nil {
		defer s.ec.releaseValidatedStreamNode(item.OwnerDocument())
	}

	order := s.ec.docOrderCache

	s.ec.docOrderCache = xpath.NewDocOrderCache()
	defer func() { s.ec.docOrderCache = order }()

	return s.visitRecord(item, func() error {
		result, err := s.ec.evalXPath(ctx, path, item.Parent())
		if err != nil {
			return err
		}

		return visit(result.Sequence())
	})
}

func (ec *execContext) canConstructUntypedEnvelope() bool {
	return ec.canProjectUntypedEnvelope() && untypedStreamConstructor("", ec.defaultValidation)
}

// A loop in an explicit sequence constructor can keep its own shallow
// copies while the source releases each subtree after its last match.
func planUntypedEnvelopeCopyLoop(inst *forEachInst) *xpath.Expression {
	if inst.Select == nil || len(inst.Sort) != 0 || len(inst.Body) == 0 || inst.usesXSLT10() {
		return nil
	}

	for _, inst := range inst.Body {
		if !streamEnvelopeShallowCopyInstruction(inst) {
			return nil
		}
	}

	return compileEnvelopeElementPath(inst.Select, inst.Select.AST())
}

func streamEnvelopeShallowCopyInstruction(inst instruction) bool {
	switch value := inst.(type) {
	case *copyInst:
		if len(value.Body) != 0 || !streamEnvelopeCopyOptions(value) {
			return false
		}

		if value.Select == nil {
			return true
		}

		switch value.Select.AST().(type) {
		case xpath.ContextItemExpr, *xpath.ContextItemExpr:
			return true
		}
	case *copyOfInst:
		return !value.CopyAccumulators && value.TypeName == "" && value.Validation == "" && value.CopyNamespacesAVT == nil &&
			streamEnvelopeAttributes(value.Select)
	}

	return false
}

func planUntypedEnvelopeConstructLoop(inst *forEachInst) *xpath.Expression {
	if inst.Select == nil || len(inst.Sort) != 0 || len(inst.Body) != 1 || inst.usesXSLT10() {
		return nil
	}

	element, ok := inst.Body[0].(*literalResultElement)
	if !ok || !streamUntypedTemporaryInstruction(element, nil) ||
		!boundedStreamModeElement(element, streamModeUse{position: true, withVariables: true}) {
		return nil
	}

	if path := compileEnvelopeElementPath(inst.Select, inst.Select.AST()); path != nil {
		return path
	}

	outermost, ok := forkFunctionCall(inst.Select.AST())
	if !ok || len(outermost.Args) != 1 {
		return nil
	}

	name, builtin := inst.Select.StreamingFunction(outermost)
	if !builtin || name != fnNameOutermost || compileEnvelopeElementPath(inst.Select, outermost.Args[0]) == nil {
		return nil
	}

	// Matches from separate immediate child subtrees never contain one
	// another, so outermost can be evaluated within each subtree.
	return inst.Select
}

func (s *documentStreamDispatch) executeEnvelopeLoop(ctx context.Context, inst *forEachInst, path *xpath.Expression) error {
	if err := consumeDocumentEvents(&s.envelopeConsumed); err != nil {
		return err
	}

	defer s.ec.restoreExecutionFocus(s.ec.captureExecutionFocus())
	defer s.ec.withoutTemplateRule()()

	position := 0

	return s.visitEnvelopeMatches(ctx, path, func(node xdm.Node) error {
		position++
		s.ec.setIterateContext(xdm.NodeItem{Node: node}, position)

		return s.ec.executeScopedSequenceConstructor(ctx, inst.Body)
	})
}

type typedEnvelopeExtremum struct {
	maximum      bool
	path         *xpath.Expression
	atomize      *xpath.Expression
	trailing     *xpath.Expression
	continuation *xpath.Expression
}

func planTypedEnvelopeExtremum(expr *xpath.Expression) *typedEnvelopeExtremum {
	if expr == nil {
		return nil
	}

	call, ok := forkFunctionCall(expr.AST())
	if !ok {
		return nil
	}

	name, builtin := expr.StreamingFunction(call)
	if !builtin {
		return nil
	}

	var plan typedEnvelopeExtremum

	if name == lexicon.FnFormatNumber {
		inner, continuation, ok := compileEnvelopeExtremumFormat(expr, call)
		if !ok {
			return nil
		}

		plan.continuation, call = continuation, inner
		name, builtin = expr.StreamingFunction(call)
	}

	if !builtin || name != sourceAggregateMaximum && name != sourceAggregateMinimum || len(call.Args) != 1 {
		return nil
	}

	path := call.Args[0]
	if pair, ok := path.(xpath.SequenceExpr); ok {
		if len(pair.Items) != 2 {
			return nil
		}

		path = pair.Items[0]

		plan.trailing = compileEnvelopeNumericLiteral(expr, pair.Items[1])
		if plan.trailing == nil {
			return nil
		}
	}

	plan.maximum = name == sourceAggregateMaximum

	plan.path = compileEnvelopeElementPath(expr, path)
	if plan.path == nil {
		return nil
	}

	plan.atomize = compileEnvelopeAtomizer(expr)
	if plan.atomize == nil {
		return nil
	}

	return &plan
}

func compileEnvelopeAtomizer(expr *xpath.Expression) *xpath.Expression {
	atomize, err := expr.CompileFragment(xpath.FunctionCall{Name: fnNameData, Args: []xpath.Expr{xpath.ContextItemExpr{}}})
	if err != nil {
		return nil
	}

	return atomize
}

func compileEnvelopeExtremumFormat(expr *xpath.Expression, wrapper xpath.FunctionCall) (xpath.FunctionCall, *xpath.Expression, bool) {
	if len(wrapper.Args) != 2 {
		return xpath.FunctionCall{}, nil, false
	}

	inner, ok := forkFunctionCall(wrapper.Args[0])
	if !ok {
		return xpath.FunctionCall{}, nil, false
	}

	picture, ok := wrapper.Args[1].(xpath.LiteralExpr)
	if !ok {
		return xpath.FunctionCall{}, nil, false
	}

	if _, ok := picture.Value.(string); !ok {
		return xpath.FunctionCall{}, nil, false
	}

	wrapper.Args = []xpath.Expr{xpath.VariableExpr{Name: streamProjectionInput}, picture}

	continuation, err := expr.CompileFragment(wrapper)

	return inner, continuation, err == nil
}

func (s *documentStreamDispatch) evaluateTypedEnvelopeExtremum(ctx context.Context, plan *typedEnvelopeExtremum) (*xpath.Result, error) {
	if err := consumeDocumentEvents(&s.envelopeConsumed); err != nil {
		return nil, err
	}

	fold := xpath.NewExactNumericExtremum(plan.maximum)
	if err := s.visitEnvelopeMatches(ctx, plan.path, func(node xdm.Node) error {
		return s.foldEnvelopeAtoms(ctx, plan.atomize, node, fold.Add)
	}); err != nil {
		return nil, err
	}

	if plan.trailing != nil {
		if err := s.foldEnvelopeAtoms(ctx, plan.trailing, s.envelope, fold.Add); err != nil {
			return nil, err
		}
	}

	if plan.continuation == nil {
		return xpath.SequenceResult(fold.Result()), nil
	}

	s.ec.pushVarScope()
	defer s.ec.popVarScope()

	s.ec.setVar(streamProjectionInput, fold.Result())

	return s.ec.evalXPath(ctx, plan.continuation, s.envelope)
}

func (s *documentStreamDispatch) foldEnvelopeAtoms(ctx context.Context, expr *xpath.Expression, node xdm.Node, add func(context.Context, xdm.AtomicValue) (bool, error)) error {
	result, err := s.ec.evalXPath(ctx, expr, node)
	if err != nil {
		return err
	}

	for item := range xdm.SequenceItems(result.Sequence()) {
		atom, ok := item.(xdm.AtomicValue)
		if !ok {
			return ErrSourceStreamingUnavailable
		}

		added, err := add(ctx, atom)
		if err != nil {
			return err
		}

		if !added {
			return ErrSourceStreamingUnavailable
		}
	}

	return nil
}

type typedEnvelopeDistinct struct {
	root        *xpath.Expression
	descendants *xpath.Expression
	atomize     *xpath.Expression
}

func planTypedEnvelopeDistinct(expr *xpath.Expression) *typedEnvelopeDistinct {
	if expr == nil {
		return nil
	}

	call, ok := forkFunctionCall(expr.AST())
	if !ok || len(call.Args) != 1 {
		return nil
	}

	name, builtin := expr.StreamingFunction(call)
	if !builtin || name != sourceAggregateDistinct {
		return nil
	}

	attribute, ok := envelopeDescendantAttribute(call.Args[0])
	if !ok {
		return nil
	}

	root, err := expr.CompileFragment(xpath.LocationPath{Steps: []xpath.Step{attribute}})
	if err != nil {
		return nil
	}

	descendants, err := expr.CompileFragment(xpath.LocationPath{Steps: []xpath.Step{
		{Axis: xpath.AxisDescendant, NodeTest: xdm.TypeTest{Kind: xdm.NodeKindNode}}, attribute,
	}})
	if err != nil {
		return nil
	}

	atomize := compileEnvelopeAtomizer(expr)
	if atomize == nil {
		return nil
	}

	return &typedEnvelopeDistinct{root: root, descendants: descendants, atomize: atomize}
}

func envelopeDescendantAttribute(syntax xpath.Expr) (xpath.Step, bool) {
	var path xpath.LocationPath

	switch value := syntax.(type) {
	case xpath.LocationPath:
		path = value
	case xpath.PathExpr:
		if _, dot := value.Filter.(xpath.ContextItemExpr); !dot || value.Path == nil {
			return xpath.Step{}, false
		}

		path = *value.Path
	default:
		return xpath.Step{}, false
	}

	if path.Absolute || len(path.Steps) != 2 {
		return xpath.Step{}, false
	}

	descendants, attribute := path.Steps[0], path.Steps[1]
	nodeTest, typed := descendants.NodeTest.(xdm.TypeTest)
	_, named := attribute.NodeTest.(xdm.NameTest)

	return attribute, descendants.Axis == xpath.AxisDescendantOrSelf && typed && nodeTest.Kind == xdm.NodeKindNode &&
		attribute.Axis == xpath.AxisAttribute && named && len(descendants.Predicates) == 0 && len(attribute.Predicates) == 0
}

func (s *documentStreamDispatch) evaluateTypedEnvelopeDistinct(ctx context.Context, plan *typedEnvelopeDistinct) (*xpath.Result, error) {
	if err := consumeDocumentEvents(&s.envelopeConsumed); err != nil {
		return nil, err
	}

	var fold xpath.ExactNumericDistinct

	visit := func(node xdm.Node) error {
		return s.foldEnvelopeAtoms(ctx, plan.atomize, node, fold.Add)
	}

	// Descendant-or-self visits the open root once, then the disjoint child
	// subtrees. Keeping the two paths separate preserves the first value.
	if err := s.visitEnvelopeRootAttributes(ctx, plan.root, visit); err != nil {
		if failure := envelopeAggregateControlFailure(ctx, err); failure != nil {
			return nil, failure
		}

		if sourceErr := s.finish(); sourceErr != nil {
			return nil, sourceErr
		}

		return nil, err
	}

	if err := s.visitEnvelopeMatches(ctx, plan.descendants, visit); err != nil {
		return nil, err
	}

	return xpath.SequenceResult(fold.Result()), nil
}

func (s *documentStreamDispatch) visitEnvelopeRootAttributes(ctx context.Context, path *xpath.Expression, visit func(xdm.Node) error) error {
	result, err := s.ec.evalXPath(ctx, path, s.envelope)
	if err != nil {
		return err
	}

	for item := range xdm.SequenceItems(result.Sequence()) {
		node, ok := item.(xdm.NodeItem)
		if !ok {
			return ErrSourceStreamingUnavailable
		}

		if err := visit(node.Node); err != nil {
			return err
		}
	}

	return nil
}
