package xslt

import (
	"context"

	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/transform/xdm"
	"github.com/skarm/xmlsec/internal/transform/xpath"
	"github.com/skarm/xmlsec/internal/tree"
)

// Validate the entire input before publishing even a short-circuited match.
// Only the comparison result or numeric fold survives a record boundary.
type principalAttributePlan struct {
	expression *xpath.Expression
	aggregate  *streamEnvelopeAggregate
	comparison *xpath.Expression
	record     tree.RecordStep
}

func (ss *Stylesheet) validatedPrincipalPlan(mode string) *documentSelection {
	if mode == "" || mode == modeDefault {
		mode = ss.defaultMode
	}

	if mode == modeUnnamed {
		mode = ""
	}

	rule := ss.principalDocumentRule(mode)
	if len(ss.accumulators) == 0 && len(ss.modeTemplates[modeAll]) == 0 && ss.schema != nil {
		def := ss.modeDefs[mode]
		if def == nil && mode == "" {
			def = ss.modeDefs[modeDefault]
		}

		if def != nil && def.Streamable && def.OnNoMatch == onNoMatchShallowCopy {
			return &documentSelection{whole: true, typed: &principalAttributePlan{}}
		}
	}

	if rule == nil || len(rule.Params) != 0 || len(ss.accumulators) > 0 {
		return nil
	}

	plan := planStreamOutput(rule.Body)
	if plan == nil || plan.projection.expression == nil || plan.choice != nil {
		return nil
	}

	e := plan.projection.expression

	return validatedAttributeSelection(e)
}

// Comparisons run before the principal template establishes local bindings.
func literalComparisonOperand(e *xpath.Expression, expr xpath.Expr) bool {
	switch v := expr.(type) {
	case xpath.LiteralExpr:
		return true
	case xpath.FunctionCall:
		return len(v.Args) == 1 && e.StreamingFunctionName(v).URI == lexicon.NamespaceXSD && literalComparisonOperand(e, v.Args[0])
	case xpath.UnaryExpr:
		return literalComparisonOperand(e, v.Operand)
	case xpath.SequenceExpr:
		for _, item := range v.Items {
			if !literalComparisonOperand(e, item) {
				return false
			}
		}

		return true
	}

	return false
}

func validatedAttributeSelection(e *xpath.Expression) *documentSelection {
	p := &principalAttributePlan{expression: e}
	switch v := e.AST().(type) {
	case xpath.BinaryExpr:
		if !generalStreamComparison(v.Op) || !literalComparisonOperand(e, v.Right) {
			return nil
		}

		path, attr, ok := e.StreamingAttributeParentPath(v.Left)
		if !ok || len(path) != 2 || !fixedEnvelopeName(path[1]) || !fixedEnvelopeName(attr) {
			return nil
		}

		if !path[0].AnyLocal || !path[0].AnyNamespace || path[0].Descendants || path[0].Position != 0 {
			return nil
		}

		p.record = path[1]
		steps := outputPath(v.Left).Steps
		v.Left = xpath.LocationPath{Steps: steps[len(steps)-1:]}

		expr, err := e.CompileFragment(v)
		if err != nil {
			return nil
		}

		p.comparison = expr
	case xpath.FunctionCall:
		if len(v.Args) != 1 {
			return nil
		}

		name, builtin := e.StreamingFunction(v)
		if !builtin || name != sourceAggregateAverage {
			return nil
		}

		path, attr, ok := e.StreamingAttributeParentPath(v.Args[0])
		if !ok || len(path) != 2 || !path[0].AnyLocal || !path[0].AnyNamespace || path[0].Descendants || path[0].Position != 0 || !fixedEnvelopeName(path[1]) || !fixedEnvelopeName(attr) {
			return nil
		}

		p.aggregate = &streamEnvelopeAggregate{operation: name, record: path[1].Name, attribute: attr.Name}
	default:
		return nil
	}

	return &documentSelection{whole: true, typed: p}
}

func (ec *execContext) executeValidatedPrincipal(ctx context.Context, plan *documentSelection, node xdm.Node, mode string, params map[string]xdm.Sequence) error {
	options, input, err := ec.documentSelectionInput(ctx, plan)
	if err != nil {
		return err
	}

	validation := newStreamedDocumentValidation(ctx, ec.effectiveStylesheet())

	validation.instance.schema = ec.effectiveStylesheet().schema
	if validation.instance.schema == nil {
		return ErrSourceStreamingUnavailable
	}

	var value streamForkValue

	p := plan.typed
	if p.expression == nil {
		if !ec.canDispatchStreamedDocument(&applyTemplatesInst{Mode: mode}, true, false) {
			return ErrSourceStreamingUnavailable
		}

		plan.completed, err = ec.withDocumentStream(ctx, options, input, plan.bytes, ec.sourceDoc, plan.label, ec.streamDispatchMode(mode), nil, validation, false, func() error {
			return ec.applyTemplates(ctx, node, mode, params)
		})

		return err
	}

	plan.completed, err = ec.withDocumentStream(ctx, options, input, plan.bytes, ec.sourceDoc, plan.label, ec.streamDispatchMode(mode), nil, validation, false, func() error {
		s := ec.documentStream

		return s.visitRoot(tree.RecordStep{AnyLocal: true, AnyNamespace: true}, func(*xdm.Element) error {
			if p.aggregate != nil {
				result, err := s.evaluateEnvelopeAggregate(ctx, p.aggregate)
				if err == nil {
					value.sequence = result.Sequence()
				}

				return err
			}

			found := false
			err := s.outputRecords(func(n xdm.Node) error {
				defer ec.releaseValidatedStreamNode(n)

				el, ok := n.(*xdm.Element)
				if found || !ok || el.LocalName() != p.record.Local || el.URI() != p.record.Space {
					return nil
				}

				matched, err := ec.evalXPathEBV(ctx, p.comparison, n)
				found = matched

				return err
			})
			value.sequence = xdm.SingleBoolean(found)

			return err
		})
	})
	if err != nil {
		return err
	}
	defer ec.pushStreamConstructorProjection(&streamConstructorProjection{expression: p.expression}, value)()

	return ec.applyTemplates(ctx, node, mode, params)
}
