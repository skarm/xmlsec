package xslt

import (
	"context"
	"io"

	"github.com/skarm/xmlsec/internal/transform/xdm"
	"github.com/skarm/xmlsec/internal/transform/xpath"
	"github.com/skarm/xmlsec/internal/tree"
)

type streamConditionalLoop struct {
	condition *xpath.Expression
	whenTrue  documentSelectionPlan
	whenFalse documentSelectionPlan
}

func planStreamConditionalLoop(expr *xpath.Expression, conditional xpath.IfExpr) *streamConditionalLoop {
	condition, err := expr.CompileFragment(conditional.Cond)
	if err != nil || !independentConstructorExpression(condition) {
		return nil
	}

	plan := &streamConditionalLoop{condition: condition}
	if !planLoopArm(&plan.whenTrue, expr, conditional.Then) || !planLoopArm(&plan.whenFalse, expr, conditional.Else) {
		return nil
	}

	return plan
}

func planLoopArm(plan *documentSelectionPlan, expr *xpath.Expression, arm xpath.Expr) bool {
	if empty, ok := arm.(xpath.SequenceExpr); ok && len(empty.Items) == 0 {
		return true
	}

	selection, err := expr.CompileFragment(arm)

	return err == nil && plan.planLoopPath(selection)
}

func (ec *execContext) readDocumentLoop(ctx context.Context, plan *documentSelection, options xdm.ParseOptions, input io.Reader, records tree.RecordOptions) (int, error) {
	selection := plan

	if conditional := plan.conditionalLoop; conditional != nil {
		test, err := ec.evalXPathEBV(ctx, conditional.condition, ec.contextNode)
		if failure := preserveControlFailure(ctx, err); failure != nil {
			return 0, failure
		}

		arm := &conditional.whenFalse
		if test {
			arm = &conditional.whenTrue
		}

		if err != nil || len(arm.path) == 0 {
			// A grounded false arm still requires a well-formed source.
			path := []tree.RecordStep{{AnyLocal: true, AnyNamespace: true}}

			_, parseErr := readStreamRecords(ctx, options, input, records, path, true, plan.label, nil)
			if parseErr != nil {
				return 0, plan.guardSourceInputError(parseErr, plan.guardsInputErrors())
			}

			plan.completed = true

			return 0, err
		}

		active := *plan
		active.path, active.filter, active.attribute = arm.path, arm.filter, arm.attribute
		active.textNodes, active.window = arm.textNodes, arm.window
		active.requireItems = arm.requireItems
		selection = &active
	}

	seen, position := 0, 0
	window := selection.window

	var bodyErr error

	records.StopSelection = func() bool {
		return bodyErr != nil || window.last != 0 && seen >= window.last
	}
	if selection.attribute == nil && !selection.textNodes && !selection.path[0].Descendants {
		window = window.applyToRecords(&records)
	}

	count, parseErr := ec.readDocumentRecords(ctx, selection, options, input, records, func(node xdm.Node) error {
		if bodyErr != nil {
			return nil //nolint:nilerr // finish validating the input before replaying the body error
		}

		seen++
		if !window.includes(seen) {
			return nil
		}

		position++
		bodyErr = ec.executeStreamLoopItem(ctx, plan.loop, node, position)

		return preserveControlFailure(ctx, bodyErr)
	})
	if parseErr != nil {
		plan.inputError, plan.completed = selection.inputError, selection.completed

		return count, parseErr
	}

	plan.completed = true

	return count, streamSelectionError(ctx, selection.requireItems, seen, bodyErr)
}

func (p *documentSelection) guardSourceInputError(err error, enabled bool) error {
	if enabled {
		p.inputError = err
	}

	return err
}
