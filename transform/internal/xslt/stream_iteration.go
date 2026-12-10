package xslt

import (
	"context"
	"errors"
	"io"

	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/transform/internal/xdm"
	"github.com/skarm/xmlsec/transform/internal/xpath"
)

func (p *documentSelectionPlan) planIteration(inst *iterateInst) bool {
	if p.hasSelection() || inst.usesXSLT10() || !p.planRecordPath(inst.Select) {
		return false
	}

	for _, param := range inst.Params {
		if len(param.Body) != 0 || param.Select != nil && !motionlessSourceExpression(param.Select) {
			return false
		}
	}

	use := streamModeUse{withVariables: true}
	if !boundedStreamModeBody(inst.OnCompletion, use) {
		return false
	}

	use.position = true
	if !streamIterationBody(inst.Body, use) {
		return false
	}

	p.iterate = inst

	return true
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
	default:
		return boundedStreamModeInstruction(inst, use)
	}
}

func (ec *execContext) readDocumentRecords(ctx context.Context, plan *documentSelection, options xdm.ParseOptions, input io.Reader, records tree.RecordOptions, visit func(xdm.Node) error) (int, error) {
	return readStreamRecords(ctx, options, input, records, plan.path, plan.groupInput.shallow, plan.label, func(snapshot *tree.Document) error {
		node, err := ec.wrapStreamRecord(ctx, options, snapshot)
		if err != nil {
			return err
		}

		order := ec.docOrderCache

		ec.docOrderCache = xpath.NewDocOrderCache()
		defer func() { ec.docOrderCache = order }()

		filteredVisit := func(node xdm.Node) error {
			if plan.filter != nil {
				keep, err := ec.evalXPathEBV(ctx, plan.filter, node)
				if err != nil || !keep {
					return err
				}
			}

			return visit(node)
		}

		if plan.walkMatches {
			return walkSelectedRecords(ctx, node, plan.path[0], filteredVisit)
		}

		return filteredVisit(node)
	})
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
	inst := plan.iterate

	values, types, err := ec.initializeIterateParams(ctx, inst.Params)
	if err != nil {
		return 0, err
	}

	if !groundedStreamIterationState(values, ec.sourceDoc) {
		return 0, ErrSourceStreamingUnavailable
	}

	defer ec.restoreExecutionFocus(ec.captureExecutionFocus())

	position, broken := 0, false

	count, err := ec.readDocumentRecords(ctx, plan, options, input, records, func(node xdm.Node) error {
		if broken {
			return nil
		}

		position++
		ec.setIterateContext(xdm.NodeItem{Node: node}, position)
		ec.size = 1

		bodyErr := ec.executeIterateBody(ctx, inst.Body, values)
		switch {
		case errors.Is(bodyErr, errBreak):
			broken = true

			return ec.outputIterateBreak()
		case errors.Is(bodyErr, errNextIter):
			if err := ec.updateIterateParams(ctx, values, types); err != nil {
				return err
			}

			if !groundedStreamIterationState(values, node.OwnerDocument()) {
				return ErrSourceStreamingUnavailable
			}

			return nil
		default:
			return bodyErr
		}
	})
	if err != nil || broken {
		return count, err
	}

	return count, ec.completeIterate(ctx, inst.OnCompletion, values)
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
