package xslt

import (
	"context"

	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/transform/internal/xdm"
	"github.com/skarm/xmlsec/transform/internal/xpath"
)

func planStreamApplyTemplates(selection *xpath.Expression, inst *applyTemplatesInst, copyInput bool) *sourceStreamPlan {
	if len(inst.Params) != 0 || len(inst.Sort) != 0 || inst.usesXSLT10() {
		return nil
	}

	if copyInput && !streamAppliesToCopy(inst.Select) {
		return nil
	}

	path, ok := streamChildPath(selection)
	if !ok || len(path) < 2 {
		return nil
	}

	return &sourceStreamPlan{path: path, apply: inst, applyCopy: copyInput}
}

func streamAppliesToCopy(expr *xpath.Expression) bool {
	if expr == nil {
		return false
	}

	parsed, err := xpath.Parse(expr.String())
	if err != nil {
		return false
	}

	call, ok := parsed.(xpath.FunctionCall)
	if !ok {
		return false
	}

	name, builtin := expr.StreamingFunction(call)
	if !builtin || name != fnNameCopyOf {
		return false
	}

	if len(call.Args) == 1 {
		_, dot := call.Args[0].(xpath.ContextItemExpr)
		return dot
	}

	return len(call.Args) == 0
}

func (ec *execContext) canApplyStreamedMode(plan *sourceStreamPlan) bool {
	if len(ec.effectiveStripSpace()) != 0 || len(ec.effectiveAccumulators()) != 0 {
		return false
	}

	mode, restore := ec.pushMode(plan.apply.Mode)
	defer restore()

	sheet := ec.activeModePackage()
	if sheet == nil || len(sheet.usedPackages) != 0 {
		return false
	}

	def := ec.lookupModeDef(mode)
	if !plan.applyCopy && (def == nil || !def.Streamable || def.Typed != "" && def.Typed != "no") {
		return false
	}

	for _, group := range [][]*template{sheet.modeTemplates[mode], sheet.modeTemplates[modeAll]} {
		for _, rule := range group {
			if len(rule.Params) != 0 || rule.ContextItemAs != "" || !simpleStreamModeMatch(rule.Match) ||
				!boundedStreamModeBody(rule.Body, plan.applyCopy) {
				return false
			}
		}
	}

	return true
}

func simpleStreamModeMatch(match *pattern) bool {
	if match == nil {
		return false
	}

	for _, branch := range match.Alternatives {
		var path xpath.LocationPath

		switch value := branch.expr.(type) {
		case xpath.LocationPath:
			path = value
		case *xpath.LocationPath:
			path = *value
		default:
			return false
		}

		if path.Absolute || len(path.Steps) != 1 || len(path.Steps[0].Predicates) != 0 {
			return false
		}

		step := path.Steps[0]
		if step.Axis != xpath.AxisChild && step.Axis != xpath.AxisSelf && step.Axis != xpath.AxisAttribute {
			return false
		}
	}

	return true
}

func boundedStreamModeBody(body []instruction, detached bool) bool {
	for _, inst := range body {
		if !boundedStreamModeInstruction(inst, detached) {
			return false
		}
	}

	return true
}

func boundedStreamModeInstruction(inst instruction, detached bool) bool {
	if source, ok := inst.(interface{ usesXSLT10() bool }); ok && source.usesXSLT10() {
		return false
	}

	switch v := inst.(type) {
	case *literalResultElement:
		return boundedStreamModeElement(v, detached)
	case *literalTextInst:
		return boundedStreamModeAVT(v.TVT, detached)
	case *textInst:
		return boundedStreamModeAVT(v.TVT, detached)
	case *valueOfInst:
		return boundedStreamModeXPath(v.Select, detached) && boundedStreamModeAVT(v.Separator, detached) && boundedStreamModeBody(v.Body, detached)
	case *copyOfInst:
		return !v.CopyAccumulators && boundedStreamModeXPath(v.Select, detached) && boundedStreamModeAVT(v.CopyNamespacesAVT, detached)
	case *ifInst:
		return boundedStreamModeXPath(v.Test, detached) && boundedStreamModeBody(v.Body, detached)
	case *forEachInst:
		return len(v.Sort) == 0 && boundedStreamModeXPath(v.Select, detached) && boundedStreamModeBody(v.Body, detached)
	default:
		return false
	}
}

func boundedStreamModeElement(inst *literalResultElement, detached bool) bool {
	if len(inst.UseAttrSets) != 0 || !boundedStreamModeBody(inst.Body, detached) {
		return false
	}

	for _, attr := range inst.Attrs {
		if !boundedStreamModeAVT(attr.Value, detached) {
			return false
		}
	}

	return true
}

func boundedStreamModeAVT(value *avt, detached bool) bool {
	if value == nil {
		return true
	}

	for _, part := range value.parts {
		if !boundedStreamModeXPath(part.expr, detached) {
			return false
		}
	}

	return true
}

func boundedStreamModeXPath(expr *xpath.Expression, detached bool) bool {
	if expr == nil {
		return true
	}

	valid := true

	xpath.WalkExpr(expr.AST(), func(e xpath.Expr) bool {
		if !valid {
			return false
		}

		switch v := e.(type) {
		case xpath.VariableExpr, xpath.NamedFunctionRef, xpath.DynamicFunctionCall, xpath.InlineFunctionExpr,
			xpath.PlaceholderExpr, xpath.MapConstructorExpr, xpath.ArrayConstructorExpr:
			valid = false
		case xpath.RootExpr:
			valid = detached
		case xpath.LocationPath:
			valid = boundedStreamModePath(v, detached)
		case xpath.FunctionCall:
			name, builtin := expr.StreamingFunction(v)
			valid = builtin && boundedStreamModeFunction(name, detached)
		}

		return valid
	})

	return valid
}

func boundedStreamModePath(path xpath.LocationPath, detached bool) bool {
	if detached {
		return true
	}

	if path.Absolute {
		return false
	}

	for _, step := range path.Steps {
		switch step.Axis {
		case xpath.AxisSelf, xpath.AxisChild, xpath.AxisAttribute, xpath.AxisDescendant, xpath.AxisDescendantOrSelf:
		default:
			return false
		}
	}

	return true
}

func boundedStreamModeFunction(name string, detached bool) bool {
	switch name {
	case sourceAggregateCount, sourceAggregateExists, sourceAggregateEmpty, "boolean", "not", "string", "string-join", "number", "data", "concat",
		"normalize-space", "string-length", "name", "local-name", "node-name", "namespace-uri", "true", "false",
		"upper-case", "lower-case", "sum", "min", "max", "avg", lexicon.FnPosition:
		return name != lexicon.FnPosition || detached
	case lexicon.FnLast, nameBaseURI, "document-uri":
		return detached
	default:
		return false
	}
}

func (ec *execContext) applyStreamedRecord(ctx context.Context, plan *sourceStreamPlan, snapshot *tree.Document, resolved string) error {
	if options := ec.inputParseOptions(); options != nil && options.BeforeWrap != nil {
		if err := options.BeforeWrap(ctx, snapshot); err != nil {
			return err
		}
	}

	doc, err := xdm.WrapDocument(ctx, snapshot)
	if err != nil {
		return err
	}

	if err := xpath.Charge(ctx, 1); err != nil {
		return err
	}

	saved := ec.captureExecutionFocus()
	defer ec.restoreExecutionFocus(saved)
	defer ec.pushDeclarationBaseURI(plan.apply.StaticBaseURI)()

	order := ec.docOrderCache

	ec.docOrderCache = xpath.NewDocOrderCache()
	defer func() { ec.docOrderCache = order }()

	item := xdm.NodeItem{Node: doc.DocumentElement()}
	ec.setIterateContext(item, 1)
	ec.size = 1

	if plan.applyCopy {
		// CopyTree inherits the source document URL from the XDM wrapper.
		doc.SetURL(resolved)

		return ec.execApplyTemplates(ctx, plan.apply, nil)
	}

	return ec.applyTemplatesToSequence(ctx, xdm.ItemSlice{item}, plan.apply.Mode, nil)
}
