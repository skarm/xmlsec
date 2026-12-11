package xslt

import (
	"context"
	"io"

	"github.com/skarm/xmlsec/internal/transform/xdm"
	"github.com/skarm/xmlsec/internal/transform/xpath"
	"github.com/skarm/xmlsec/internal/tree"
)

type streamProjectionDisjointSet struct {
	grounded        *xpath.Expression
	usesStreamCount bool
}

func (ec *execContext) canStreamDisjointSet(uri string) bool {
	// A grounded value could hold nodes from the materialized source. A
	// fresh parse has distinct identity, provided that resolving variables
	// later cannot load the source into the shared document cache.
	return len(ec.stylesheet.usedPackages) == 0 && len(ec.effectiveAccumulators()) == 0 &&
		len(ec.globalVarDefs) == 0 && len(ec.globalParamDefs) == 0 &&
		ec.docCache[ec.docCacheKey(uri)] == nil
}

func (p *streamProjectionBranch) planDisjointSet(expr *xpath.Expression, selection xpath.Expr, aggregate string) bool {
	var (
		path            []tree.RecordStep
		usesStreamCount bool
	)

	switch op := selection.(type) {
	case xpath.UnionExpr:
		path, op.Left, op.Right, _ = streamDisjointSetOperands(expr, op.Left, op.Right)
		selection, usesStreamCount = op, true
	case xpath.IntersectExceptExpr:
		var leftStreamed bool

		path, op.Left, op.Right, leftStreamed = streamDisjointSetOperands(expr, op.Left, op.Right)
		selection, usesStreamCount = op, leftStreamed && op.Op == xpath.TokenExcept
	default:
		return false
	}

	if len(path) == 0 {
		return false
	}

	value, err := expr.CompileFragment(selection)
	if err != nil {
		return false
	}

	p.path, p.aggregate = path, aggregate
	p.disjointSet = &streamProjectionDisjointSet{grounded: value, usesStreamCount: usesStreamCount}

	return true
}

func streamDisjointSetOperands(expr *xpath.Expression, left, right xpath.Expr) ([]tree.RecordStep, xpath.Expr, xpath.Expr, bool) {
	empty := xpath.SequenceExpr{}
	if path, ok := expr.StreamingCountPath(left); ok && compileStreamProjectionGroundedArm(expr, right) != nil {
		return path, empty, right, true
	}

	if path, ok := expr.StreamingCountPath(right); ok && compileStreamProjectionGroundedArm(expr, left) != nil {
		return path, left, empty, false
	}

	return nil, nil, nil, false
}

func (ec *execContext) readStreamDisjointSet(ctx context.Context, options xdm.ParseOptions, input io.Reader, records tree.RecordOptions, branch streamProjectionBranch, result *streamForkValue, original string) error {
	path := branch.path
	if !branch.disjointSet.usesStreamCount {
		path = []tree.RecordStep{{AnyLocal: true, AnyNamespace: true}}
	}

	count, err := readStreamRecords(ctx, options, input, records, path, true, original, nil)
	if err != nil {
		return err
	}

	value, err := ec.evalXPath(ctx, branch.disjointSet.grounded, ec.contextNode)
	if err != nil {
		result.err = err

		return preserveControlFailure(ctx, err)
	}

	aggregate := streamAggregate{operation: branch.aggregate, count: xdm.SequenceLen(value.Sequence())}
	if branch.disjointSet.usesStreamCount {
		aggregate.count += count
	}

	result.sequence = aggregate.aggregateResult()

	return xpath.Charge(ctx, count)
}
