package xslt

import (
	"context"

	"github.com/skarm/xmlsec/internal/transform/xdm"
	"github.com/skarm/xmlsec/internal/transform/xpath"
)

type streamProjectionInstance struct {
	singleton *xpath.Expression
	typ       xdm.SequenceType
}

func (p *streamProjectionBranch) planInstance(expr *xpath.Expression, syntax xpath.InstanceOfExpr) bool {
	path, filter, ok := planStreamComparisonPath(expr, syntax.Expr)
	if !ok {
		return false
	}

	plan := &streamProjectionInstance{typ: syntax.Type}
	if !syntax.Type.Void {
		syntax.Expr = xpath.ContextItemExpr{}
		syntax.Type.Occurrence = xdm.OccurrenceExactlyOne

		singleton, err := expr.CompileFragment(syntax)
		if err != nil {
			return false
		}

		plan.singleton = singleton
	}

	p.path, p.filter, p.siblingFocus, p.instance = path, filter, filter != nil, plan

	return true
}

func (p *streamProjectionInstance) matches(count int, typeMismatch bool) bool {
	if p.typ.Void {
		return count == 0
	}

	if typeMismatch {
		return false
	}

	switch p.typ.Occurrence {
	case xdm.OccurrenceExactlyOne:
		return count == 1
	case xdm.OccurrenceZeroOrOne:
		return count <= 1
	case xdm.OccurrenceZeroOrMore:
		return true
	case xdm.OccurrenceOneOrMore:
		return count != 0
	}

	return false
}

func (ec *execContext) testStreamProjectionItem(ctx context.Context, plan *streamProjectionInstance, state *streamProjectionOutput, node xdm.Node) error {
	state.typedItems++
	if plan.singleton == nil || state.typeMismatch {
		return nil
	}

	matches, err := ec.evalXPathEBV(ctx, plan.singleton, node)
	if err != nil {
		return err
	}

	state.typeMismatch = !matches

	return nil
}
