package xslt

import (
	"context"
	"errors"
	"io"

	"github.com/skarm/xmlsec/internal/transform/xdm"
	"github.com/skarm/xmlsec/internal/transform/xpath"
	"github.com/skarm/xmlsec/internal/tree"
)

func (p *documentSelectionPlan) planIteration(inst *iterateInst) bool {
	return p.planIterationWithMapApply(inst, nil)
}

func (p *documentSelectionPlan) planIterationWithMapApply(inst *iterateInst, deferred map[*applyTemplatesInst]struct{}) bool {
	if p.hasSelection() || inst.usesXSLT10() {
		return false
	}

	if path, _ := streamOutermostDescendantPath(inst.Select); len(path) > 0 {
		p.path = path
	} else if !p.planRecordPath(inst.Select) {
		return false
	}

	for _, param := range inst.Params {
		if len(param.Body) != 0 || !streamIterationInitializer(param.Select) {
			return false
		}
	}

	use := streamModeUse{withVariables: true, iterationMapApply: deferred}
	if !streamIterationBody(inst.OnCompletion, use) {
		return false
	}

	use.position = true
	if !streamIterationBody(inst.Body, use) {
		return false
	}

	p.iterate = inst

	return true
}

func streamIterationInitializer(expr *xpath.Expression) bool {
	if expr == nil || motionlessSourceExpression(expr) {
		return true
	}

	sequence, ok := expr.AST().(xpath.SequenceExpr)

	return ok && len(sequence.Items) == 0
}

func streamIterationBody(body []instruction, use streamModeUse) bool {
	for _, inst := range body {
		if !streamIterationInstruction(inst, use) {
			return false
		}
	}

	return true
}

func streamIterationInstruction(inst instruction, use streamModeUse) bool {
	switch value := inst.(type) {
	case *nextIterationInst:
		for _, param := range value.Params {
			if len(param.Body) != 0 || !boundedStreamModeXPath(param.Select, use) {
				return false
			}
		}

		return true
	case *breakInst:
		return (value.Select == nil || use.grouped && boundedStreamModeXPath(value.Select, use) &&
			(use.constructing || streamGroupSequenceAtomic(value.Select))) && boundedStreamModeBody(value.Body, use)
	case *ifInst:
		return boundedStreamModeXPath(value.Test, use) && streamIterationBody(value.Body, use)
	case *chooseInst:
		for _, branch := range value.When {
			if !boundedStreamModeXPath(branch.Test, use) || !streamIterationBody(branch.Body, use) {
				return false
			}
		}

		return streamIterationBody(value.Otherwise, use)
	case *applyTemplatesInst:
		if use.iterationMapApply != nil && streamIterationMapApply(value) {
			use.iterationMapApply[value] = struct{}{}

			return true
		}

		return boundedStreamModeInstruction(inst, use)
	default:
		return boundedStreamModeInstruction(inst, use)
	}
}

func (ec *execContext) readDocumentRecords(ctx context.Context, plan *documentSelection, options xdm.ParseOptions, input io.Reader, records tree.RecordOptions, visit func(xdm.Node) error) (int, error) {
	var (
		inputError  func(error)
		filterError error
	)

	if plan.guardsInputErrors() {
		inputError = func(err error) { plan.inputError = err }

		stop := records.StopSelection

		records.StopSelection = func() bool {
			return filterError != nil || stop != nil && stop()
		}
	}

	count, err := readStreamRecordsWithInputError(ctx, options, input, records, plan.path, plan.groupInput.shallow, plan.label, func(snapshot *tree.Document) error {
		node, err := ec.wrapStreamRecord(ctx, options, snapshot)
		if err != nil {
			return err
		}

		order := ec.docOrderCache

		ec.docOrderCache = xpath.NewDocOrderCache()
		defer func() { ec.docOrderCache = order }()

		filteredVisit := func(node xdm.Node) error {
			if filterError != nil {
				return nil //nolint:nilerr // Parse the rest of the source before returning a predicate error.
			}

			if plan.filter != nil {
				keep, err := ec.evalXPathEBV(ctx, plan.filter, node)
				if err != nil && inputError != nil {
					filterError = err

					return preserveControlFailure(ctx, err)
				}

				if err != nil || !keep {
					return err
				}
			}

			if plan.textNodes {
				return visitDocumentText(node, visit)
			}

			return visitDocumentRecord(ctx, node, plan.attribute, visit)
		}

		if plan.walkMatches {
			return walkSelectedRecords(ctx, node, plan.path[0], filteredVisit)
		}

		return filteredVisit(node)
	}, inputError)

	if err == nil && filterError != nil {
		plan.completed = true

		return count, filterError
	}

	return count, err
}

func visitDocumentText(parent xdm.Node, visit func(xdm.Node) error) error {
	for child := range xdm.Children(parent) {
		if child.Type() == xdm.TextNode || child.Type() == xdm.CDATASectionNode {
			if err := visit(child); err != nil {
				return err
			}
		}
	}

	return nil
}

func visitDocumentRecord(ctx context.Context, node xdm.Node, attribute *tree.RecordStep, visit func(xdm.Node) error) error {
	if attribute == nil {
		return visit(node)
	}

	element, ok := node.(*xdm.Element)
	if !ok {
		return nil
	}

	attributes := element.Attributes()
	if err := xpath.Charge(ctx, len(attributes)); err != nil {
		return err
	}

	for _, item := range attributes {
		name := tree.Name{Local: item.LocalName(), Space: item.URI()}
		if streamStepMatches(*attribute, name) {
			if err := visit(item); err != nil {
				return err
			}
		}
	}

	return nil
}

func walkSelectedRecords(ctx context.Context, node xdm.Node, step tree.RecordStep, visit func(xdm.Node) error) error {
	element, ok := node.(*xdm.Element)
	if !ok {
		return nil
	}

	if err := xpath.Charge(ctx, 1); err != nil {
		return err
	}

	if streamStepMatches(step, tree.Name{Local: element.LocalName(), Space: element.URI()}) {
		if err := visit(node); err != nil {
			return err
		}
	}

	for child := node.FirstChild(); child != nil; child = child.NextSibling() {
		if err := walkSelectedRecords(ctx, child, step, visit); err != nil {
			return err
		}
	}

	return nil
}

func (ec *execContext) readStreamIteration(ctx context.Context, plan *documentSelection, options xdm.ParseOptions, input io.Reader, records tree.RecordOptions) (int, error) {
	iteration, err := ec.newStreamIteration(ctx, plan.iterate)
	if err != nil {
		return 0, err
	}

	count, err := ec.readDocumentRecords(ctx, plan, options, input, records, func(node xdm.Node) error {
		return ec.stepStreamIteration(ctx, iteration, node)
	})
	if err != nil {
		return count, err
	}

	return count, ec.finishStreamIteration(ctx, iteration)
}

type streamIteration struct {
	inst     *iterateInst
	replay   *streamIterationReplay
	values   map[string]xdm.Sequence
	types    map[string]*xdm.SequenceType
	position int
	broken   bool
}

func (ec *execContext) newStreamIteration(ctx context.Context, inst *iterateInst) (*streamIteration, error) {
	defer ec.pushDeclarationBaseURI(inst.StaticBaseURI)()

	values, types, err := ec.initializeIterateParams(ctx, inst.Params)
	if err != nil {
		return nil, err
	}

	if !groundedStreamIterationState(values, ec.sourceDoc) {
		return nil, ErrSourceStreamingUnavailable
	}

	return &streamIteration{inst: inst, values: values, types: types}, nil
}

func (ec *execContext) stepStreamIteration(ctx context.Context, state *streamIteration, node xdm.Node) error {
	if state.broken {
		return nil
	}

	defer ec.pushDeclarationBaseURI(state.inst.StaticBaseURI)()
	defer ec.restoreExecutionFocus(ec.captureExecutionFocus())
	defer ec.pushIterationReplay(state.replay)()

	state.position++
	ec.setIterateContext(xdm.NodeItem{Node: node}, state.position)
	ec.size = 1

	bodyErr := ec.executeIterateBody(ctx, state.inst.Body, state.values)
	switch {
	case errors.Is(bodyErr, errBreak):
		state.broken = true

		return ec.outputIterateBreak()
	case errors.Is(bodyErr, errNextIter):
		if err := ec.updateIterateParams(ctx, state.values, state.types); err != nil {
			return err
		}

		if !groundedStreamIterationState(state.values, node.OwnerDocument()) {
			return ErrSourceStreamingUnavailable
		}

		return nil
	default:
		return bodyErr
	}
}

func (ec *execContext) finishStreamIteration(ctx context.Context, state *streamIteration) error {
	if state.broken {
		return nil
	}

	defer ec.pushDeclarationBaseURI(state.inst.StaticBaseURI)()
	defer ec.restoreExecutionFocus(ec.captureExecutionFocus())
	defer ec.pushIterationReplay(state.replay)()

	return ec.completeIterate(ctx, state.inst.OnCompletion, state.values)
}

func groundedStreamIterationState(values map[string]xdm.Sequence, streamed *xdm.Document) bool {
	for _, value := range values {
		for item := range xdm.SequenceItems(value) {
			switch value := item.(type) {
			case xdm.AtomicValue:
			case xdm.NodeItem:
				if value.Node.OwnerDocument() == streamed {
					return false
				}
			default:
				return false
			}
		}
	}

	return true
}

func streamEnvelopeIteration(inst *iterateInst) bool {
	if inst.Select == nil || outputPath(inst.Select.AST()).Absolute {
		return false
	}

	var plan documentSelectionPlan

	return plan.planIteration(inst) && len(plan.path) == 1 && !plan.path[0].Descendants && plan.path[0].Position == 0 && plan.filter == nil
}

func (s *documentStreamDispatch) iterateChildren(ctx context.Context, inst *iterateInst) error {
	if err := consumeDocumentEvents(&s.envelopeConsumed); err != nil {
		return err
	}

	state, err := s.ec.newStreamIteration(ctx, inst)
	if err != nil {
		return err
	}

	err = s.visitEnvelopeMatches(ctx, inst.Select, func(node xdm.Node) error {
		return s.ec.stepStreamIteration(ctx, state, node)
	})
	if err != nil {
		return err
	}

	return s.ec.finishStreamIteration(ctx, state)
}
