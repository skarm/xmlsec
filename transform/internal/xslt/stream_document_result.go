package xslt

import (
	"context"
	"errors"
	"io"

	"github.com/skarm/xmlsec/internal/transform/xdm"
	"github.com/skarm/xmlsec/internal/transform/xpath"
)

// Construct an owned document directly from the input events. The result is
// grounded as required by the binding but there is no grounded source tree.
type streamDocumentResult struct {
	binding *variableInst
	test    *valueOfInst
	deep    *copyOfInst
	shallow *copyInst
}

func planStreamDocumentResult(inst *sourceDocumentInst) *sourceStreamPlan {
	if len(inst.Body) != 2 || len(inst.UseAccumulators) != 0 {
		return nil
	}

	binding, ok := inst.Body[0].(*variableInst)
	if !ok || binding.usesXSLT10() || binding.As != "" && binding.As != "node()" || binding.Select != nil || len(binding.Body) != 1 {
		return nil
	}

	test, ok := inst.Body[1].(*valueOfInst)
	if !ok || !streamResultTypeTest(test, binding.Name) {
		return nil
	}

	result := &streamDocumentResult{binding: binding, test: test}

	switch copyDocument := binding.Body[0].(type) {
	case *copyInst:
		if !streamDocumentShallowCopy(copyDocument) {
			return nil
		}

		result.shallow = copyDocument
	case *copyOfInst:
		if !streamRecordResultCopy(copyDocument) || !copyDocument.CopyNamespaces || !streamRecordResultContext(copyDocument.Select) {
			return nil
		}

		result.deep = copyDocument
	default:
		return nil
	}

	return &sourceStreamPlan{documentResult: result}
}

func streamDocumentShallowCopy(inst *copyInst) bool {
	if inst.usesXSLT10() || inst.CopyNamespacesAVT != nil || inst.InheritNamespacesAVT != nil ||
		len(inst.UseAttrSets) != 0 || len(inst.UseAttributeSets) != 0 ||
		!streamRecordResultContext(inst.Select) || len(inst.Body) != 1 {
		return false
	}

	children, ok := inst.Body[0].(*copyOfInst)

	return ok && children.CopyNamespaces && streamRecordResultChildCopy(children)
}

func (ec *execContext) canStreamDocumentResult(plan *streamDocumentResult) bool {
	if plan.shallow == nil {
		return true
	}

	child, _ := plan.shallow.Body[0].(*copyOfInst)
	validation := ec.effectiveValidation(child.Validation)

	return validation != validationStrict && validation != validationLax
}

func (ec *execContext) executeStreamDocumentResult(ctx context.Context, plan *streamDocumentResult, options xdm.ParseOptions, input io.Reader, reader io.Closer, original, resolved string) error {
	source := newStreamedDocument(resolved)
	result := newCopyDocument(source)

	defer ec.releaseValidatedStreamNode(result)
	defer ec.pushStreamConstructorFocus(source)()
	defer ec.forkRecordOrder()()

	completed, readErr := ec.withDocumentStream(ctx, options, input, int64(options.Limits.MaxBytes), source, original, "", nil, nil, true, func() error {
		return ec.documentStream.copyDocumentResult(result, plan.deep != nil)
	})
	if err := errors.Join(readErr, reader.Close(), ctx.Err()); err != nil {
		return err
	}

	if completed {
		markCompletedSourceStream(ctx)
	}

	if err := ec.validateStreamDocumentResult(ctx, plan, source, result); err != nil {
		return err
	}

	if plan.binding.As == "" {
		// The captured document is already private. Apply the implicit
		// variable document's base URI without copying its entire tree.
		if err := xpath.ChargeTree(ctx, result); err != nil {
			return err
		}

		base := plan.binding.StaticBaseURI
		if base == "" {
			base = ec.effectiveStaticBaseURI()
		}

		result.SetURL(base)
	}

	value := xdm.SingleNode(result)

	if plan.binding.As != "" {
		var err error

		value, err = checkSequenceType(ctx, value, parseSequenceType(plan.binding.As), errCodeXTTE0570, "variable $"+plan.binding.Name, ec)
		if err != nil {
			return err
		}
	}

	ec.pushVarScope()
	defer ec.popVarScope()

	ec.setVar(plan.binding.Name, value)

	return ec.executeInstruction(ctx, plan.test)
}

func (ec *execContext) validateStreamDocumentResult(ctx context.Context, plan *streamDocumentResult, source, result *xdm.Document) error {
	frame := &outputFrame{doc: result, current: result, sequenceMode: true, pendingItems: xdm.ItemSlice{xdm.NodeItem{Node: result}}}

	if plan.shallow != nil {
		// The child copy is the last instruction executed by xsl:copy
		// before it validates the completed document.
		children, _ := plan.shallow.Body[0].(*copyOfInst)
		ec.errSourceLine, ec.errSourceModule = children.getSourceLine(), children.getSourceModule()

		return ec.applyCopyValidation(ctx, plan.shallow, frame, nil, 0, source)
	}

	ec.errSourceLine, ec.errSourceModule = plan.deep.getSourceLine(), plan.deep.getSourceModule()

	return ec.applyCopyOfValidation(ctx, plan.deep, source, frame, nil, 0, ec.effectiveValidation(plan.deep.Validation))
}

func (s *documentStreamDispatch) copyDocumentResult(result *xdm.Document, deep bool) error {
	// A deep copy charges the document as a single tree. The body of a
	// shallow copy charges each child of the source document separately.
	depth := 0

	if deep {
		if err := xpath.ChargeTreeNodes(s.ctx, 1); err != nil {
			return err
		}

		depth = 1
	}

	if err := consumeDocumentEvents(&s.documentConsumed); err != nil {
		return err
	}

	for {
		event, ok, err := s.nextEvent()
		if err != nil || !ok {
			return err
		}

		if event.envelope != nil {
			if err := s.dispatchEnvelope(event.envelope, func(root *xdm.Element) error {
				return s.copyDocumentResultRoot(result, root, depth)
			}); err != nil {
				return err
			}

			continue
		}

		if err := s.copyDocumentResultEvent(result, result, event, false, depth); err != nil {
			return err
		}
	}
}

func (s *documentStreamDispatch) copyDocumentResultRoot(result *xdm.Document, root *xdm.Element, depth int) error {
	raw, err := s.appendDocumentResultNode(result, result, root, depth)
	if err != nil {
		return err
	}

	copied, ok := raw.(*xdm.Element)
	if !ok {
		return ErrSourceStreamingUnavailable
	}

	if err := consumeDocumentEvents(&s.envelopeConsumed); err != nil {
		return err
	}

	for {
		event, ok, err := s.nextEvent()
		if err != nil || !ok || event.closed {
			return err
		}

		if err := s.copyDocumentResultEvent(result, copied, event, true, depth+1); err != nil {
			return err
		}
	}
}

func (s *documentStreamDispatch) copyDocumentResultEvent(result *xdm.Document, parent xdm.MutableNode, event documentStreamEvent, enclosed bool, depth int) error {
	node, err := s.wrapEvent(event, enclosed)
	if err != nil || node == nil {
		return err
	}

	_, err = s.appendDocumentResultNode(result, parent, node, depth)

	return err
}

func (s *documentStreamDispatch) appendDocumentResultNode(result *xdm.Document, parent xdm.MutableNode, node xdm.Node, depth int) (xdm.Node, error) {
	if err := xpath.ChargeTreeAtDepth(s.ctx, node, depth); err != nil {
		return nil, err
	}

	copied, err := xdm.CopyNode(node, result)
	if err != nil {
		return nil, err
	}

	return copied, parent.AddChild(copied)
}
