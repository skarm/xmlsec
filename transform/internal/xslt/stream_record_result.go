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

// This constructor produces one element for each complete, detached input
// record. Only a singleton can be bound to the variable inspected afterward.
type streamRecordResult struct {
	path    []tree.RecordStep
	loop    *forEachInst
	binding *variableInst
	test    *valueOfInst
}

func planStreamRecordResult(inst *sourceDocumentInst) *sourceStreamPlan {
	if len(inst.Body) != 2 || len(inst.UseAccumulators) != 0 {
		return nil
	}

	binding, ok := inst.Body[0].(*variableInst)
	if !ok || binding.usesXSLT10() || binding.As != "node()" || binding.Select != nil || len(binding.Body) != 1 {
		return nil
	}

	test, ok := inst.Body[1].(*valueOfInst)
	if !ok || !streamRecordResultTypeTest(test, binding.Name) {
		return nil
	}

	selectExpr, loop := planRecordResultBody(binding.Body[0])
	if loop == nil {
		return nil
	}

	path := streamRecordResultPath(selectExpr)
	if path == nil {
		return nil
	}

	return &sourceStreamPlan{recordResult: &streamRecordResult{path: path, loop: loop, binding: binding, test: test}}
}

func planRecordResultBody(raw instruction) (*xpath.Expression, *forEachInst) {
	switch body := raw.(type) {
	case *forEachInst:
		if body.usesXSLT10() || body.Select == nil || len(body.Sort) != 0 || len(body.Body) != 1 {
			return nil, nil
		}

		if streamRecordResultElement(body.Body[0]) {
			return body.Select, body
		}
	case *copyOfInst:
		if !streamRecordResultCopy(body) {
			return nil, nil
		}

		contextItem, err := body.Select.CompileFragment(xpath.ContextItemExpr{})
		if err != nil {
			return nil, nil
		}

		item := *body
		item.Select = contextItem

		return body.Select, &forEachInst{Body: []instruction{&item}}
	}

	return nil, nil
}

func streamRecordResultElement(inst instruction) bool {
	copyElement, shallow := inst.(*copyInst)
	if !shallow {
		return streamResultChildCopy(inst, false) != nil
	}

	return !copyElement.usesXSLT10() && copyElement.CopyNamespacesAVT == nil &&
		copyElement.InheritNamespacesAVT == nil && len(copyElement.UseAttrSets) == 0 &&
		len(copyElement.UseAttributeSets) == 0 && streamRecordResultContext(copyElement.Select) &&
		len(copyElement.Body) == 1 && streamRecordResultChildCopy(copyElement.Body[0])
}

func streamRecordResultChildCopy(inst instruction) bool {
	copyChildren, ok := inst.(*copyOfInst)

	return ok && streamRecordResultCopy(copyChildren) && copyChildren.TypeName == "" && streamRecordCopyChildren(copyChildren.Select.AST())
}

func streamRecordResultContext(expr *xpath.Expression) bool {
	if expr == nil {
		return true
	}

	_, ok := expr.AST().(xpath.ContextItemExpr)

	return ok
}

func streamRecordResultCopy(inst *copyOfInst) bool {
	return !inst.usesXSLT10() && inst.Select != nil && inst.CopyNamespacesAVT == nil && !inst.CopyAccumulators
}

func streamRecordResultTypeTest(inst *valueOfInst, binding string) bool {
	if inst.usesXSLT10() || inst.Select == nil || inst.Separator != nil {
		return false
	}

	test, ok := inst.Select.AST().(xpath.InstanceOfExpr)
	if !ok {
		return false
	}

	variable, ok := test.Expr.(xpath.VariableExpr)

	return ok && inst.Select.StreamingVariableKey(variable) == binding
}

func streamRecordResultPath(expr *xpath.Expression) []tree.RecordStep {
	call, ok := expr.AST().(xpath.FunctionCall)
	if !ok || len(call.Args) != 1 {
		return nil
	}

	name, builtin := expr.StreamingFunction(call)
	if !builtin || name != lexicon.FnCopyOf {
		return nil
	}

	path, ok := expr.StreamingChildPath(call.Args[0])
	if !ok || len(path) != 2 {
		return nil
	}

	return path
}

func (ec *execContext) executeStreamRecordResult(ctx context.Context, plan *streamRecordResult, options xdm.ParseOptions, input io.Reader, reader io.Closer, original, resolved string) error {
	defer ec.pushStreamConstructorFocus(newStreamedDocument(resolved))()

	var (
		first    xdm.Node
		bodyErr  error
		position int
	)

	defer func() {
		if first != nil {
			ec.releaseValidatedStreamNode(first)
		}
	}()

	records := tree.RecordOptions{
		Limits: options.Limits, MaxInputBytes: int64(options.Limits.MaxBytes),
		ResolveXMLBase: xdm.BuildURI, KeepAncestorChain: true,
	}

	count, inputErr := readStreamRecords(ctx, options, input, records, plan.path, false, original, func(snapshot *tree.Document) error {
		position++

		record, err := ec.copyStreamRecordResult(ctx, options, snapshot)
		if err != nil {
			return err
		}

		defer ec.releaseValidatedStreamNode(record)

		// The ordinary select prepares every detached node before executing
		// the body. Preserve its remaining costs after a construction error.
		if bodyErr != nil {
			return preserveControlFailure(ctx, bodyErr)
		}

		node, err := ec.constructStreamRecordResult(ctx, plan, record, position)
		if err != nil {
			bodyErr = err

			return preserveControlFailure(ctx, err)
		}

		if first == nil {
			first = node
		} else {
			ec.releaseValidatedStreamNode(node)
		}

		return nil
	})

	if err := errors.Join(inputErr, reader.Close(), ctx.Err()); err != nil {
		return err
	}

	markCompletedSourceStream(ctx)

	if bodyErr != nil {
		return bodyErr
	}

	var items xdm.Sequence

	switch {
	case count == 1:
		items = xdm.SingleNode(first)
	case count > 1:
		// node() rejects this cardinality before inspecting any items.
		// Supply its exact count without retaining the rejected nodes.
		items = xdm.NewRangeSequence(1, int64(count))
	}

	bound, err := checkSequenceType(ctx, items, parseSequenceType(plan.binding.As), errCodeXTTE0570, "variable $"+plan.binding.Name, ec)
	if err != nil {
		return err
	}

	ec.pushVarScope()
	defer ec.popVarScope()

	ec.setVar(plan.binding.Name, bound)

	return ec.executeInstruction(ctx, plan.test)
}

func (ec *execContext) copyStreamRecordResult(ctx context.Context, options xdm.ParseOptions, snapshot *tree.Document) (xdm.Node, error) {
	original, err := ec.wrapStreamProjectionRecord(ctx, options, snapshot, tree.RecordDepth(snapshot))
	if err != nil {
		return nil, err
	}

	if err := xpath.Charge(ctx, 1); err != nil {
		return nil, err
	}

	return ec.copyFunctionNode(ctx, original)
}

func (ec *execContext) constructStreamRecordResult(ctx context.Context, plan *streamRecordResult, record xdm.Node, position int) (xdm.Node, error) {
	if plan.binding.StaticBaseURI != "" {
		defer ec.pushDeclarationBaseURI(plan.binding.StaticBaseURI)()
	}

	frame, err := ec.newSequenceOutput()
	if err != nil {
		return nil, err
	}

	ec.temporaryOutputDepth++
	defer func() { ec.temporaryOutputDepth-- }()
	defer ec.pushSequenceOutput(frame)()

	if err := ec.executeStreamLoopItem(ctx, plan.loop, record, position); err != nil {
		ec.releaseStreamResultItems(frame.pendingItems)

		return nil, err
	}

	if len(frame.pendingItems) == 1 {
		if item, ok := frame.pendingItems[0].(xdm.NodeItem); ok {
			return item.Node, nil
		}
	}

	ec.releaseStreamResultItems(frame.pendingItems)

	return nil, ErrSourceStreamingUnavailable
}

func (ec *execContext) releaseStreamResultItems(items xdm.ItemSlice) {
	for _, raw := range items {
		if item, ok := raw.(xdm.NodeItem); ok {
			ec.releaseValidatedStreamNode(item.Node)
		}
	}
}
