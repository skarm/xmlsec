package xslt

import (
	"github.com/skarm/xmlsec/internal/transform/xpath"
)

// An unparsed entity lookup depends only on the document prolog. A named
// element rule also needs its start tag and in-scope namespaces.
func (ss *Stylesheet) entityStream(mode string) *documentSelection {
	rules := ss.modeTemplates[mode]
	if len(rules) != 1 || len(ss.modeTemplates[modeAll]) != 0 || len(rules[0].Params) != 0 {
		return nil
	}

	rule := rules[0]
	if !ss.usesEntityMetadata(rule.Body, true) {
		return nil
	}

	if streamModeOnlyDocument(rule.Match) {
		plan := planStreamOutput(rule.Body)
		if plan == nil || plan.choice != nil {
			return nil
		}

		if e := plan.projection.expression; e != nil && !plan.documentSnapshot {
			steps, ok := e.StreamingChildPath(e.AST())
			if !ok || len(steps) != 1 || !steps[0].AnyLocal || !steps[0].AnyNamespace {
				return nil
			}

			plan.documentElementCopy = true
		}

		return &documentSelection{whole: true, entities: true, textProjection: plan}
	}

	if !simpleStreamModeMatch(rule.Match) || !ss.entityMetadataBody(rule.Body) {
		return nil
	}

	return &documentSelection{whole: true, entities: true, textProjection: &streamOutputPlan{rootLoop: true, projection: &streamConstructorProjection{}}}
}

func (ss *Stylesheet) usesEntityMetadata(body []instruction, follow bool) bool {
	for _, inst := range body {
		var e *xpath.Expression

		switch v := inst.(type) {
		case *literalResultElement:
			if ss.usesEntityMetadata(v.Body, follow) {
				return true
			}
		case *forEachInst:
			if ss.usesEntityMetadata(v.Body, follow) {
				return true
			}
		case *valueOfInst:
			e = v.Select
		case *xslSequenceInst:
			e = v.Select
		}

		if e == nil {
			continue
		}

		if ss.entityLookup(e, follow) {
			return true
		}
	}

	return false
}

func (ss *Stylesheet) entityLookup(e *xpath.Expression, follow bool) bool {
	found := false

	xpath.WalkExpr(e.AST(), func(x xpath.Expr) bool {
		call, ok := forkFunctionCall(x)
		if ok {
			name, builtin := e.StreamingFunction(call)
			if builtin && (name == nameUnparsedEntityURI || name == nameUnparsedEntityPublicID) {
				found = true
			}

			if !builtin && follow {
				fn := ss.functions[funcKey{Name: e.StreamingFunctionName(call), Arity: len(call.Args)}]
				if fn != nil && ss.usesEntityMetadata(fn.Body, false) {
					found = true
				}
			}
		}

		return !found
	})

	return found
}

func (ss *Stylesheet) entityMetadataBody(body []instruction) bool {
	for _, inst := range body {
		switch v := inst.(type) {
		case *literalResultElement:
			if len(v.UseAttrSets) > 0 || !ss.entityMetadataBody(v.Body) {
				return false
			}

			for _, a := range v.Attrs {
				if !independentOutputAVT(a.Value) {
					return false
				}
			}
		case *valueOfInst:
			if len(v.Body) != 0 || !independentOutputAVT(v.Separator) || !ss.entityExpression(v.Select) {
				return false
			}
		case *xslSequenceInst:
			if !ss.entityExpression(v.Select) {
				return false
			}
		default:
			return false
		}
	}

	return true
}

func (ss *Stylesheet) entityExpression(e *xpath.Expression) bool {
	if e == nil {
		return false
	}

	if outputIndependent(e) {
		return true
	}

	call, ok := forkFunctionCall(e.AST())
	if !ok || len(call.Args) != 1 {
		return false
	}

	arg, ok := forkFunctionCall(call.Args[0])
	if !ok || len(arg.Args) != 1 || !snapshotOperand(e, arg) {
		return false
	}

	if _, ok := arg.Args[0].(xpath.ContextItemExpr); !ok {
		return false
	}

	fn := ss.functions[funcKey{Name: e.StreamingFunctionName(call), Arity: 1}]

	return fn != nil && entityFunctionBody(fn.Body)
}

func entityFunctionBody(body []instruction) bool {
	for _, inst := range body {
		switch v := inst.(type) {
		case *literalResultElement:
			if len(v.Attrs)+len(v.UseAttrSets) != 0 || !entityFunctionBody(v.Body) {
				return false
			}
		case *valueOfInst:
			if v.Select == nil || v.Separator != nil {
				return false
			}

			valid := true

			xpath.WalkExpr(v.Select.AST(), func(x xpath.Expr) bool {
				switch op := x.(type) {
				case xpath.VariableExpr, xpath.LiteralExpr:
				case xpath.FunctionCall:
					name, builtin := v.Select.StreamingFunction(op)
					valid = valid && builtin && (name == "ends-with" || name == nameUnparsedEntityURI || name == nameUnparsedEntityPublicID)
				default:
					valid = false
				}

				return valid
			})

			if !valid {
				return false
			}
		default:
			return false
		}
	}

	return true
}
