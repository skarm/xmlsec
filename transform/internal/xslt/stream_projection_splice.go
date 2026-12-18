package xslt

import (
	"context"
	"math"
	"math/big"
	"strings"

	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/transform/xdm"
	"github.com/skarm/xmlsec/internal/transform/xpath"
)

// A comma expression or insert-before has one forward operand and one
// independent sequence. Keep the latter in its original order, including
// repeated nodes. The prefix belongs to whichever operand is the target.
type streamSplice struct {
	variable       string
	targetStreamed bool
	prefix         int
}

func streamSpliceOperands(expr *xpath.Expression, selection xpath.Expr) (xpath.Expr, xpath.Expr, int, bool) {
	switch op := selection.(type) {
	case xpath.SequenceExpr:
		if len(op.Items) == 2 {
			return op.Items[0], op.Items[1], math.MaxInt, true
		}
	case xpath.FunctionCall:
		name, builtin := expr.StreamingFunction(op)
		if builtin && name == streamFnInsertBefore && len(op.Args) == 3 {
			prefix, ok := streamInsertionPrefix(op.Args[1])
			return op.Args[0], op.Args[2], prefix, ok
		}
	}

	return nil, nil, 0, false
}

func streamInsertionPrefix(position xpath.Expr) (int, bool) {
	negative := false
	if sign, ok := position.(xpath.UnaryExpr); ok {
		negative = sign.Negate
		position = sign.Operand
	}

	literal, _ := position.(xpath.LiteralExpr)

	n, ok := literal.Value.(*big.Int)
	if !ok {
		return 0, false
	}

	if negative || n.Sign() <= 0 {
		return 0, true
	}

	if !n.IsInt64() || n.Int64() > int64(math.MaxInt) {
		return math.MaxInt, true
	}

	return int(n.Int64()) - 1, true
}

func (s *streamProjectionSet) planSplice(expr *xpath.Expression, selection xpath.Expr, atomize bool) bool {
	target, insert, prefix, ok := streamSpliceOperands(expr, selection)
	if !ok {
		return false
	}

	_, targetGrounded := target.(xpath.VariableExpr)

	source, ground := target, insert
	if targetGrounded {
		source, ground = insert, target
	}

	variable, ok := ground.(xpath.VariableExpr)
	if !ok || variable.Prefix != "" {
		return false
	}

	path, ok := expr.StreamingSetPath(source)
	if !ok && atomize {
		path, ok = expr.StreamingAncestorDataPath(source)
	}

	if !ok {
		return false
	}

	value, err := expr.CompileFragment(ground)
	if err != nil {
		return false
	}

	s.left, s.grounded = path, value
	s.splice = &streamSplice{variable: variable.Name, targetStreamed: !targetGrounded, prefix: prefix}

	return true
}

// A splice can contain arbitrary items in XPath. This reader delivers
// nodes, so leave unproven bindings to the ordinary evaluator.
func (ec *execContext) streamNodeVariable(name string) bool {
	value, found, err := ec.resolveLocalVariable([]string{name})
	if err != nil {
		return false
	}

	if !found {
		value, found = ec.globalVars[name]
	}

	if found {
		for item := range xdm.SequenceItems(value) {
			if _, ok := item.(xdm.NodeItem); !ok {
				return false
			}
		}

		return true
	}

	v := ec.globalVarDefs[name]
	if v == nil {
		return false
	}

	typ := parseSequenceType(v.As).ItemType
	_, simple := simpleNodeTestKind(typ)

	return simple || typ == lexicon.NodeTestNode || strings.HasPrefix(typ, lexicon.KindElement+"(")
}

// Evaluate the variable once per invocation. Splitting it by index avoids
// materializing another copy, even when the streamed operand is empty.
func (r *streamSetReader) loadGrounded(ctx context.Context, ec *execContext, uri string) error {
	value, err := ec.evalXPath(ctx, r.branch.set.grounded, ec.contextNode)
	if ec.docCache[ec.docCacheKey(uri)] != nil {
		return ErrSourceStreamingUnavailable
	}

	if err != nil {
		r.state.err = err
		return preserveControlFailure(ctx, err)
	}

	r.pending = value.Sequence()

	plan := r.branch.set.splice
	if plan == nil {
		return nil
	}

	if !plan.targetStreamed {
		return r.emitPending(ctx, ec, plan.prefix)
	}

	r.beforeInsert = plan.prefix
	if plan.prefix == 0 {
		return r.emitPending(ctx, ec, xdm.SequenceLen(r.pending))
	}

	return nil
}

func (r *streamSetReader) emitPending(ctx context.Context, ec *execContext, limit int) error {
	end := min(limit, xdm.SequenceLen(r.pending))
	for r.next < end && !r.state.settled() {
		item := r.pending.Get(r.next)
		r.next++

		node, ok := item.(xdm.NodeItem)
		if !ok {
			return ErrSourceStreamingUnavailable
		}

		if err := r.collect(ctx, ec, node.Node); err != nil {
			return err
		}
	}

	return nil
}

func (r *streamSetReader) beforeStreamItem(ctx context.Context, ec *execContext) error {
	if r.branch.set.splice == nil || !r.branch.set.splice.targetStreamed || r.next == xdm.SequenceLen(r.pending) {
		return nil
	}

	if r.beforeInsert > 0 {
		r.beforeInsert--
		return nil
	}

	return r.emitPending(ctx, ec, xdm.SequenceLen(r.pending))
}
