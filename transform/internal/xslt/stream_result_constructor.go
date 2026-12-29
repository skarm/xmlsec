package xslt

import (
	"context"
	"errors"
	"io"

	"github.com/skarm/xmlsec/internal/lexicon"

	"github.com/skarm/xmlsec/internal/transform/xdm"
	"github.com/skarm/xmlsec/internal/transform/xpath"
	"github.com/skarm/xmlsec/internal/tree"
)

// A result tree can be grounded even when the source document is streamed.
// This plan copies the open root's children into one private result tree,
// then inspects that tree without exposing it or any source nodes.
type streamResultConstructor struct {
	root    tree.RecordStep
	loop    *forEachInst
	binding *variableInst
	copy    *copyOfInst
	result  *valueOfInst
	catch   *tryCatchInst
}

func (ec *execContext) canExecuteStreamResult(ctx context.Context, inst *sourceDocumentInst, validation string) bool {
	return sourceStreamingRequirement(ctx) != nil && validation != validationStrict && inst.TypeName == "" &&
		!ec.nonRollbackTry && len(ec.effectiveAccumulators()) == 0 &&
		(inst.StreamPlan.recordResult == nil || len(ec.stylesheet.usedPackages) == 0) &&
		(inst.StreamPlan.documentResult == nil || ec.canStreamDocumentResult(inst.StreamPlan.documentResult))
}

func planStreamResultConstructor(inst *sourceDocumentInst) *sourceStreamPlan {
	if len(inst.Body) != 1 || len(inst.UseAccumulators) != 0 {
		return nil
	}

	loop, ok := inst.Body[0].(*forEachInst)
	if !ok || loop.usesXSLT10() || loop.Select == nil || len(loop.Sort) != 0 {
		return nil
	}

	path, ok := streamChildPath(loop.Select)
	if !ok || len(path) != 1 || path[0].Position != 0 {
		return nil
	}

	if len(loop.Body) == 1 {
		block, ok := loop.Body[0].(*tryCatchInst)
		if !ok {
			return nil
		}

		copyChildren := streamResultTryCopy(block)
		if copyChildren == nil {
			return nil
		}

		return &sourceStreamPlan{result: &streamResultConstructor{root: path[0], loop: loop, copy: copyChildren, catch: block}}
	}

	if len(loop.Body) != 2 {
		return nil
	}

	binding, ok := loop.Body[0].(*variableInst)
	if !ok || binding.usesXSLT10() || binding.As != "" || binding.Select != nil || len(binding.Body) != 1 {
		return nil
	}

	copyChildren := streamResultChildCopy(binding.Body[0], true)

	result, ok := loop.Body[1].(*valueOfInst)
	if copyChildren == nil || !ok || !streamResultTypeTest(result, binding.Name) {
		return nil
	}

	return &sourceStreamPlan{result: &streamResultConstructor{
		root: path[0], loop: loop, binding: binding, copy: copyChildren, result: result,
	}}
}

func streamResultTryCopy(block *tryCatchInst) *copyOfInst {
	if block.usesXSLT10() || !block.RollbackOutput || block.Select != nil || len(block.Try) != 1 {
		return nil
	}

	for _, clause := range block.Catches {
		if clause.Select != nil || len(clause.Body) != 1 || !streamResultCatchValue(clause.Body[0]) {
			return nil
		}
	}

	return streamResultChildCopy(block.Try[0], true)
}

func streamResultCatchValue(inst instruction) bool {
	value, ok := inst.(*valueOfInst)
	if !ok || value.usesXSLT10() || value.Select == nil || !independentConstructorAVT(value.Separator) {
		return false
	}

	if streamProjectionIndependent(value.Select) {
		return true
	}

	call, ok := value.Select.AST().(xpath.FunctionCall)
	if !ok || len(call.Args) != 1 {
		return false
	}

	name, builtin := value.Select.StreamingFunction(call)
	_, variable := call.Args[0].(xpath.VariableExpr)

	return builtin && name == "local-name-from-QName" && variable
}

func streamResultChildCopy(constructor instruction, singleton bool) *copyOfInst {
	var body []instruction

	switch value := constructor.(type) {
	case *elementInst:
		if value.usesXSLT10() || len(value.UseAttrSets) != 0 || !streamResultRootAVT(value.Name, singleton) || !streamResultRootAVT(value.Namespace, singleton) {
			return nil
		}

		body = value.Body
	case *literalResultElement:
		if value.usesXSLT10() || len(value.UseAttrSets) != 0 {
			return nil
		}

		for _, attribute := range value.Attrs {
			if !streamResultRootAVT(attribute.Value, singleton) {
				return nil
			}
		}

		body = value.Body
	default:
		return nil
	}

	if len(body) != 1 {
		return nil
	}

	copyChildren, ok := body[0].(*copyOfInst)
	if !ok || copyChildren.usesXSLT10() || copyChildren.Select == nil || copyChildren.CopyNamespacesAVT != nil ||
		copyChildren.CopyAccumulators || copyChildren.TypeName != "" || !streamRecordCopyChildren(copyChildren.Select.AST()) {
		return nil
	}

	return copyChildren
}

func streamResultRootAVT(value *avt, singleton bool) bool {
	if value == nil {
		return true
	}

	for _, part := range value.parts {
		if part.expr == nil {
			continue
		}

		call, ok := part.expr.AST().(xpath.FunctionCall)
		if motionlessSourceExpression(part.expr) {
			if !singleton && ok {
				if name, builtin := part.expr.StreamingFunction(call); builtin && name == lexicon.FnLast {
					return false
				}
			}

			continue
		}

		if !ok {
			return false
		}

		name, builtin := part.expr.StreamingFunction(call)
		if !builtin || name != lexicon.FnName && name != streamFnNamespaceURI || len(call.Args) > 1 {
			return false
		}

		if len(call.Args) == 1 {
			if _, contextItem := call.Args[0].(xpath.ContextItemExpr); !contextItem {
				return false
			}
		}
	}

	return true
}

func streamResultTypeTest(inst *valueOfInst, binding string) bool {
	if inst.usesXSLT10() || inst.Select == nil || inst.Separator != nil {
		return false
	}

	test, ok := inst.Select.AST().(xpath.InstanceOfExpr)
	if !ok {
		return false
	}

	path, ok := test.Expr.(xpath.PathExpr)
	if !ok || path.Path.Absolute || len(path.Path.Steps) != 1 {
		return false
	}

	variable, ok := path.Filter.(xpath.VariableExpr)
	step := path.Path.Steps[0]

	return ok && inst.Select.StreamingVariableKey(variable) == binding && step.Axis == xpath.AxisChild && len(step.Predicates) == 0
}

func (ec *execContext) executeStreamResultConstructor(ctx context.Context, plan *streamResultConstructor, options xdm.ParseOptions, input io.Reader, reader io.Closer, original, resolved string) error {
	doc := newStreamedDocument(resolved)

	defer ec.pushStreamConstructorFocus(doc)()
	defer ec.forkRecordOrder()()

	if plan.binding == nil {
		return ec.executeStreamResultTry(ctx, plan, options, input, reader, doc, original)
	}

	ec.pushVarScope()
	defer ec.popVarScope()

	tracked := &streamRecordCopy{binding: plan.binding}
	saved := ec.streamRecordCopy
	ec.streamRecordCopy = tracked

	defer func() {
		ec.streamRecordCopy = saved

		if tracked.doc != nil {
			ec.releaseValidatedStreamNode(tracked.doc)
		}
	}()

	matched := false
	completed, readErr := ec.withDocumentStream(ctx, options, input, int64(options.Limits.MaxBytes), doc, original, "", nil, nil, true, func() error {
		state := ec.documentStream
		state.resultCopy = plan.copy

		return state.visitRoot(plan.root, func(root *xdm.Element) error {
			matched = true

			if plan.loop.StaticBaseURI != "" {
				defer ec.pushDeclarationBaseURI(plan.loop.StaticBaseURI)()
			}

			ec.setIterateContext(xdm.NodeItem{Node: root}, 1)
			ec.size = 1

			return ec.executeInstruction(ctx, plan.binding)
		})
	})

	if completed {
		markCompletedSourceStream(ctx)
	}

	if err := errors.Join(readErr, reader.Close(), ctx.Err()); err != nil || !matched {
		return err
	}

	if plan.loop.StaticBaseURI != "" {
		defer ec.pushDeclarationBaseURI(plan.loop.StaticBaseURI)()
	}

	return ec.executeInstruction(ctx, plan.result)
}

func (ec *execContext) executeStreamResultTry(ctx context.Context, plan *streamResultConstructor, options xdm.ParseOptions, input io.Reader, reader io.Closer, doc *xdm.Document, original string) error {
	completed, readErr := ec.withDocumentStream(ctx, options, input, int64(options.Limits.MaxBytes), doc, original, "", nil, nil, true, func() error {
		state := ec.documentStream
		state.resultCopy = plan.copy
		state.resultTry = plan.catch

		return state.visitRoot(plan.root, func(root *xdm.Element) error {
			return ec.executeStreamLoopItem(ctx, plan.loop, root, 1)
		})
	})

	if completed {
		markCompletedSourceStream(ctx)
	}

	return errors.Join(readErr, reader.Close(), ctx.Err())
}

func (s *documentStreamDispatch) completeResultTry(ctx context.Context, bodyErr error) error {
	if s.inputFailed || preserveControlFailure(ctx, bodyErr) != nil {
		return bodyErr
	}

	// An ordinary source is parsed before the try body runs. Validate the
	// tail before publishing the frame or spending work on its catch.
	if err := s.finish(); err != nil {
		return err
	}

	return bodyErr
}

func (s *documentStreamDispatch) copyResultChildren(inst *copyOfInst) error {
	if err := consumeDocumentEvents(&s.envelopeConsumed); err != nil {
		return err
	}

	validation := s.ec.effectiveValidation(inst.Validation)
	out := s.ec.currentOutput()

	for {
		event, ok, err := s.nextEvent()
		if err != nil || !ok || event.closed {
			return err
		}

		item, err := s.wrapEvent(event, true)
		if err != nil {
			return err
		}

		if item != nil {
			if err := xpath.Charge(s.ctx, 1); err != nil {
				return err
			}

			if err := s.ec.execCopyOfNode(s.ctx, inst, item, inst.CopyNamespaces, validation); err != nil {
				return err
			}

			out.prevWasAtomic = false
		}
	}
}
