package xslt

import (
	"context"
	"io"
	"maps"
	"slices"

	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/transform/xdm"
	"github.com/skarm/xmlsec/internal/transform/xpath"
	"github.com/skarm/xmlsec/internal/tree"
)

type streamAncestorProjection struct {
	traceNames  bool
	selectNodes *xpath.Expression
	mapName     *xpath.Expression
	window      *xpath.Expression
}

func streamAncestorValueUse(use streamProjectionUse, aggregate string) bool {
	return aggregate == sourceAggregateCount || aggregate == "" && use == streamProjectionValueOf
}

func (p *streamProjectionBranch) planAncestorProjection(expr *xpath.Expression, operand xpath.Expr, aggregate string, name *xpath.Expression) bool {
	wrapped := streamNonEmptyOperand(expr, operand)
	if wrapped != nil {
		operand = wrapped
	}

	path, selection, atomicLeaf, ok := expr.StreamingAncestorProjection(operand)
	if !ok || name == nil && aggregate == "" && !atomicLeaf {
		return false
	}

	p.path, p.aggregate, p.requireItems = path, aggregate, wrapped != nil
	p.ancestors = &streamAncestorProjection{selectNodes: selection, mapName: name}

	return true
}

func streamAncestorNameMap(expr *xpath.Expression) bool {
	call, ok := forkFunctionCall(expr.AST())
	if !ok || len(call.Args) > 1 {
		return false
	}

	if len(call.Args) == 1 {
		if _, contextItem := call.Args[0].(xpath.ContextItemExpr); !contextItem {
			return false
		}
	}

	name, builtin := expr.StreamingFunction(call)
	if !builtin {
		return false
	}

	switch name {
	case lexicon.FnName, streamFnLocalName, streamFnNamespaceURI, streamFnNodeName:
		return true
	default:
		return false
	}
}

func (ec *execContext) readStreamAncestorProjection(ctx context.Context, options xdm.ParseOptions, input io.Reader, records tree.RecordOptions, branch streamProjectionBranch, result *streamForkValue, original string) error {
	records.KeepAncestorChain = true
	records.TrackElementOrder = true
	values := make(map[xdm.StreamedNodeKey]xdm.Item)

	_, err := readStreamRecords(ctx, options, input, records, branch.path, true, original, func(snapshot *tree.Document) error {
		node, err := ec.wrapStreamProjectionRecord(ctx, options, snapshot, tree.RecordDepth(snapshot))
		if err != nil {
			return err
		}

		return ec.collectStreamAncestors(ctx, branch, node, values)
	})
	if err != nil {
		return err
	}

	if len(values) == 0 && branch.requireItems {
		result.err = streamNonEmptyError(ctx)

		return nil
	}

	if branch.aggregate == sourceAggregateCount {
		result.sequence = xdm.SingleInteger(int64(branch.window.count(len(values))))

		return nil
	}

	if err := xpath.Charge(ctx, len(values)); err != nil {
		return err
	}

	keys := slices.SortedFunc(maps.Keys(values), xdm.CompareStreamedNodeKeys)

	items := make(xdm.ItemSlice, 0, branch.window.count(len(keys)))
	for i, key := range keys {
		if value := values[key]; value != nil && branch.window.includes(i+1) {
			items = append(items, value)
		}
	}

	result.sequence = items
	result.continuation = branch.ancestors.window

	return nil
}

func (ec *execContext) collectStreamAncestors(ctx context.Context, branch streamProjectionBranch, anchor xdm.Node, values map[xdm.StreamedNodeKey]xdm.Item) error {
	defer ec.restoreExecutionFocus(ec.captureExecutionFocus())
	defer ec.forkRecordOrder()()

	ec.setIterateContext(xdm.NodeItem{Node: anchor}, 1)
	ec.size = 1

	selected, err := ec.evalXPath(ctx, branch.ancestors.selectNodes, anchor)
	if err != nil {
		return err
	}

	for item := range xdm.SequenceItems(selected.Sequence()) {
		node, ok := item.(xdm.NodeItem)
		if !ok {
			return ErrSourceStreamingUnavailable
		}

		if err := ec.recordStreamAncestor(ctx, branch, node, values); err != nil {
			return err
		}
	}

	return nil
}

func (ec *execContext) recordStreamAncestor(ctx context.Context, branch streamProjectionBranch, node xdm.NodeItem, values map[xdm.StreamedNodeKey]xdm.Item) error {
	key, ok := xdm.StreamedNodeOrder(node.Node)
	if !ok {
		return ErrSourceStreamingUnavailable
	}

	if _, seen := values[key]; seen {
		return nil
	}

	if err := xpath.Charge(ctx, 1); err != nil {
		return err
	}

	if branch.aggregate == sourceAggregateCount {
		if err := xpath.ChargeTreeNodes(ctx, 1); err != nil {
			return err
		}

		values[key] = nil

		return nil
	}

	value, err := ec.streamAncestorValue(ctx, branch.ancestors, node)
	if err != nil {
		return err
	}

	if value != nil {
		if err := chargeForkAtomics(ctx, xdm.ItemSlice{value}); err != nil {
			return err
		}
	} else if err := xpath.ChargeTreeNodes(ctx, 1); err != nil {
		return err
	}

	values[key] = value

	return nil
}

func (ec *execContext) streamAncestorValue(ctx context.Context, plan *streamAncestorProjection, node xdm.NodeItem) (xdm.Item, error) {
	if plan.mapName == nil {
		return xpath.AtomizeItem(node)
	}

	ec.setIterateContext(node, 1)

	result, err := ec.evalXPath(ctx, plan.mapName, node.Node)
	if err != nil {
		return nil, err
	}

	items := result.Sequence()
	switch xdm.SequenceLen(items) {
	case 0:
		return nil, nil
	case 1:
		return items.Get(0), nil
	default:
		return nil, ErrSourceStreamingUnavailable
	}
}
