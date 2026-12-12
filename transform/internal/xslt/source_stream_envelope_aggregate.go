package xslt

import (
	"context"
	"errors"
	"math/big"

	"github.com/skarm/xmlsec/internal/transform/xdm"
	"github.com/skarm/xmlsec/internal/transform/xpath"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/transform/internal/schematypes"
	"github.com/skarm/xmlsec/xsd"
)

const streamRoundHalfToEven = "round-half-to-even"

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
