package xslt

import (
	"context"

	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/transform/xdm"
	"github.com/skarm/xmlsec/internal/transform/xpath"
	"github.com/skarm/xmlsec/internal/tree"
)

// This internal variable name cannot be spelled in a stylesheet.
const streamCopiedSetItems = "stream copied set items"

func (p *streamProjectionBranch) planCopiedSet(expr *xpath.Expression, selection xpath.Expr, function string) bool {
	path, selection := streamCopiedSetExpression(expr, selection)
	if len(path) == 0 {
		return false
	}

	if function != "" {
		selection = xpath.FunctionCall{Name: "Q{" + xpath.NSFn + "}" + function, Args: []xpath.Expr{selection}}
	}

	value, err := expr.CompileFragment(selection)
	if err != nil || !boundedStreamProjectionExpression(value, streamModeUse{position: true, knownSize: true, withVariables: true}) {
		return false
	}

	p.path, p.copyNodes, p.explicitCopy, p.copiedSet = path, true, true, value

	return true
}

func streamCopiedSetExpression(expr *xpath.Expression, selection xpath.Expr) ([]tree.RecordStep, xpath.Expr) {
	var path []tree.RecordStep

	switch op := selection.(type) {
	case xpath.UnionExpr:
		path, op.Left, op.Right = streamCopiedSetOperands(expr, op.Left, op.Right)
		return path, op
	case xpath.IntersectExceptExpr:
		path, op.Left, op.Right = streamCopiedSetOperands(expr, op.Left, op.Right)
		return path, op
	case xpath.FilterExpr:
		path, op.Expr = streamCopiedSetExpression(expr, op.Expr)
		return path, op
	case xpath.SimpleMapExpr:
		path, op.Left = streamCopiedSetExpression(expr, op.Left)
		return path, op
	default:
		return nil, nil
	}
}

func streamCopiedSetOperands(expr *xpath.Expression, a, b xpath.Expr) ([]tree.RecordStep, xpath.Expr, xpath.Expr) {
	binding := xpath.VariableExpr{Name: streamCopiedSetItems}
	if path := streamCopiedOperandPath(expr, a); len(path) != 0 && compileStreamProjectionGroundedArm(expr, b) != nil {
		return path, binding, b
	}

	if path := streamCopiedOperandPath(expr, b); len(path) != 0 && compileStreamProjectionGroundedArm(expr, a) != nil {
		return path, a, binding
	}

	return nil, nil, nil
}

func streamCopiedOperandPath(expr *xpath.Expression, operand xpath.Expr) []tree.RecordStep {
	call, ok := forkFunctionCall(operand)
	if !ok || len(call.Args) != 1 {
		return nil
	}

	name, builtin := expr.StreamingFunction(call)
	if !builtin || name != lexicon.FnCopyOf {
		return nil
	}

	path, ok := expr.StreamingCountPath(call.Args[0])
	if !ok || path[0].Descendants && len(path) != 1 {
		return nil
	}

	return path
}

func (ec *execContext) finishStreamCopiedSet(ctx context.Context, expr *xpath.Expression, nodes xdm.Sequence, result *streamForkValue) error {
	ec.pushVarScope()
	defer ec.popVarScope()

	ec.setVar(streamCopiedSetItems, nodes)

	value, err := ec.evalXPath(ctx, expr, ec.contextNode)
	if err != nil {
		result.err = err

		return preserveControlFailure(ctx, err)
	}

	result.sequence = value.Sequence()

	return nil
}
