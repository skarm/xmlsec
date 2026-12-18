package xslt

import "github.com/skarm/xmlsec/internal/transform/xpath"

// A set consumer runs while its record is live. Only the constructed output
// is replayed at the instruction, after the source has been validated.
func (p *sourceStreamConstructor) planSetConsumer(inst instruction, expr *xpath.Expression) bool {
	if expr == nil || p.aggregate != nil || p.accumulator != "" || p.projection != nil {
		return false
	}

	plan := &streamConstructorProjection{expression: expr, consumer: inst}
	branch := &plan.whenTrue

	if path, operand := streamOutermostDescendantPath(expr); path != nil {
		loop, ok := inst.(*forEachInst)
		if !ok || !streamAncestorSetBody(loop.Body) {
			return false
		}

		anchor, ok := expr.StreamingSetPath(operand)
		if !ok {
			return false
		}

		branch.set = &streamProjectionSet{left: anchor, outermost: true}
	} else {
		if !branch.planSet(expr, expr.AST(), "", false) || branch.set.climbing() || branch.set.left.Text || branch.set.right.Text {
			return false
		}

		if loop, ok := inst.(*forEachInst); ok && !boundedStreamModeBody(loop.Body, streamModeUse{position: true, localFork: true, isolatedIdentity: true}) {
			return false
		}
	}

	branch.set.consumer = inst
	p.projection = plan

	return true
}

func streamAncestorSetBody(body []instruction) bool {
	for _, inst := range body {
		switch v := inst.(type) {
		case *literalResultElement:
			if len(v.Attrs) != 0 || len(v.UseAttrSets) != 0 || !streamAncestorSetBody(v.Body) {
				return false
			}
		case *valueOfInst:
			if v.Select == nil || !independentConstructorAVT(v.Separator) || !streamAncestorSetOperand(v.Select, v.Select.AST()) {
				return false
			}
		default:
			return false
		}
	}

	return true
}

func streamAncestorSetOperand(expr *xpath.Expression, node xpath.Expr) bool {
	switch op := node.(type) {
	case xpath.UnionExpr:
		return streamAncestorSetOperand(expr, op.Left) && streamAncestorSetOperand(expr, op.Right)
	case xpath.IntersectExceptExpr:
		return streamAncestorSetOperand(expr, op.Left) && streamAncestorSetOperand(expr, op.Right)
	default:
		return streamAncestorPathPredicates(node, true, func(axis xpath.AxisType, predicate xpath.Expr) bool {
			return streamInspectionPredicate(expr, axis, predicate)
		})
	}
}

func (ec *execContext) canStreamSet(set *streamProjectionSet, uri string) bool {
	if set == nil {
		return true
	}

	if set.consumer != nil || set.grounded != nil {
		if len(ec.effectiveAccumulators()) != 0 || len(ec.stylesheet.usedPackages) != 0 {
			return false
		}
	}

	if set.splice != nil && !ec.streamNodeVariable(set.splice.variable) {
		return false
	}

	if set.grounded != nil {
		if ec.docCache[ec.docCacheKey(uri)] != nil || len(ec.globalParamDefs) != 0 {
			return false
		}
		// Lazy globals must not load this source through doc() while the two
		// operands are being treated as distinct documents.
		for _, v := range ec.globalVarDefs {
			if v.StaticValue == nil && (v.Select != nil && !streamProjectionIndependent(v.Select) || !boundedStreamModeBody(v.Body, streamModeUse{})) {
				return false
			}
		}
	}

	if apply, ok := set.consumer.(*applyTemplatesInst); ok {
		return ec.canApplyStreamedModeAtDepth(&sourceStreamPlan{apply: apply, applyOutermost: true}, max(len(set.left.Steps), len(set.right.Steps)))
	}

	return true
}
