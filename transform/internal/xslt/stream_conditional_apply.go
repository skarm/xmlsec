package xslt

import (
	"context"

	"github.com/skarm/xmlsec/internal/transform/xdm"
	"github.com/skarm/xmlsec/internal/transform/xpath"
	"github.com/skarm/xmlsec/internal/tree"
)

type streamConditionalApply struct {
	condition *xpath.Expression
	whenTrue  *sourceStreamPlan
	whenFalse *sourceStreamPlan
}

func planStreamConditionalApply(inst *applyTemplatesInst, conditional xpath.IfExpr) *streamConditionalApply {
	if len(inst.Sort) != 0 || len(inst.Params) != 0 || inst.usesXSLT10() {
		return nil
	}

	condition, err := inst.Select.CompileFragment(conditional.Cond)
	if err != nil || !independentConstructorExpression(condition) {
		return nil
	}

	yes, supportedTrue := planStreamConditionalModeArm(inst, conditional.Then)
	no, supportedFalse := planStreamConditionalModeArm(inst, conditional.Else)

	if !supportedTrue || !supportedFalse {
		return nil
	}

	return &streamConditionalApply{condition: condition, whenTrue: yes, whenFalse: no}
}

func planStreamConditionalModeArm(inst *applyTemplatesInst, arm xpath.Expr) (*sourceStreamPlan, bool) {
	if empty, ok := arm.(xpath.SequenceExpr); ok && len(empty.Items) == 0 {
		return nil, true
	}

	selection, err := inst.Select.CompileFragment(arm)
	if err != nil {
		return nil, false
	}

	plan := planStreamApplyTemplates(selection, inst, false)

	return plan, plan != nil && !plan.applyCopy
}

func (ec *execContext) executeStreamConditionalApply(ctx context.Context, plan *documentSelection) error {
	active, conditionErr := ec.selectStreamConditionalApply(ctx, plan.conditionalApply)
	if failure := preserveControlFailure(ctx, conditionErr); failure != nil {
		return failure
	}

	options, input, err := ec.documentSelectionInput(ctx, plan)
	if err != nil {
		return err
	}

	defer ec.withoutTemplateRule()()

	records := tree.RecordOptions{Limits: options.Limits, MaxInputBytes: plan.bytes, ResolveXMLBase: xdm.BuildURI}

	if active == nil || conditionErr != nil {
		_, parseErr := readStreamRecords(ctx, options, input, records, []tree.RecordStep{{AnyLocal: true, AnyNamespace: true}}, true, plan.label, nil)
		if parseErr != nil {
			return parseErr
		}

		plan.completed = true

		return conditionErr
	}

	if !ec.canApplyStreamedMode(active) {
		return ErrSourceStreamingUnavailable
	}

	emit, err := ec.sourceRecordEmitter(ctx, active, options.BaseURI)
	if err != nil {
		return err
	}

	var ruleErr error

	records.StopSelection = func() bool { return ruleErr != nil }
	records.KeepAncestorChain = ec.streamedModeRecordDepth(active) > 1

	count, err := readStreamRecords(ctx, options, input, records, active.path, false, plan.label, func(doc *tree.Document) error {
		if ruleErr == nil {
			ruleErr = emit(doc)
		}

		return preserveControlFailure(ctx, ruleErr)
	})
	if err != nil {
		return err
	}

	if err := xpath.Charge(ctx, count); err != nil {
		return err
	}

	plan.completed = true

	return streamSelectionError(ctx, active.requireItems, count, ruleErr)
}

func (ec *execContext) selectStreamConditionalApply(ctx context.Context, plan *streamConditionalApply) (*sourceStreamPlan, error) {
	test, err := ec.evalXPathEBV(ctx, plan.condition, ec.contextNode)
	if err != nil {
		return nil, err
	}

	if test {
		return plan.whenTrue, nil
	}

	return plan.whenFalse, nil
}
