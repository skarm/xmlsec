package xslt

import (
	"github.com/skarm/xmlsec/internal/transform/xdm"
	"github.com/skarm/xmlsec/internal/transform/xpath"
)

type streamRecordCopy struct {
	binding *variableInst
	doc     *xdm.Document
}

type streamRecordCopyPlan struct {
	record      *variableInst
	sheet       *Stylesheet
	mode        string
	validated   bool
	children    bool
	destination bool
	dispatch    bool
}

// This template can only inspect the private copy or apply templates to
// its children. The audited destination cannot retain any of the copy's nodes.
func (ec *execContext) planStreamRecordCopy(sheet *Stylesheet, mode string, rule *template, validated bool) *variableInst {
	if rule.As != "" || rule.ContextItemAs != "" || rule.ContextItemUse == ctxItemAbsent ||
		len(rule.Params) != 0 || !simpleStreamModeMatch(rule.Match) {
		return nil
	}

	plan := streamRecordCopyPlan{sheet: sheet, mode: mode, validated: validated}

	for _, inst := range rule.Body {
		if variable, ok := inst.(*variableInst); ok {
			if !plan.addVariable(variable) {
				return nil
			}

			continue
		}

		if !ec.streamRecordCopyInstruction(inst, &plan) {
			return nil
		}
	}

	if !plan.dispatch && !plan.children {
		return nil
	}

	return plan.record
}

func (p *streamRecordCopyPlan) addVariable(inst *variableInst) bool {
	if inst.As != "" || inst.usesXSLT10() {
		return false
	}

	if inst.Select != nil {
		return (p.record == nil || inst.Name != p.record.Name) && streamGroupSequenceAtomic(inst.Select) &&
			boundedStreamModeXPath(inst.Select, streamModeUse{withVariables: true, validatedRecord: true, isolatedIdentity: true})
	}

	if p.record != nil || len(inst.Body) != 1 {
		return false
	}

	constructor, ok := inst.Body[0].(*copyOfInst)
	if !ok || constructor.Select == nil || constructor.TypeName != "" || constructor.CopyAccumulators || constructor.CopyNamespacesAVT != nil {
		return false
	}

	switch constructor.Validation {
	case "", validationStrip, validationPreserve:
	default:
		return false
	}

	if p.validated && streamRecordCopyChildren(constructor.Select.AST()) {
		p.record, p.children = inst, true

		return true
	}

	switch constructor.Select.AST().(type) {
	case xpath.ContextItemExpr, *xpath.ContextItemExpr:
		p.record = inst

		return true
	default:
		return false
	}
}

func streamRecordCopyChildren(syntax xpath.Expr) bool {
	var path xpath.LocationPath

	switch value := syntax.(type) {
	case xpath.LocationPath:
		path = value
	case *xpath.LocationPath:
		path = *value
	default:
		return false
	}

	if path.Absolute || len(path.Steps) != 1 {
		return false
	}

	step := path.Steps[0]
	test, ok := step.NodeTest.(xdm.TypeTest)

	return ok && test.Kind == xdm.NodeKindNode && step.Axis == xpath.AxisChild && len(step.Predicates) == 0
}

func (ec *execContext) streamRecordCopyInstruction(inst instruction, p *streamRecordCopyPlan) bool {
	use := streamModeUse{
		withVariables: !p.destination, position: true, knownSize: p.destination,
		validatedRecord: true, isolatedIdentity: true, typedAncestors: p.validated,
	}

	if source, ok := inst.(interface{ usesXSLT10() bool }); ok && source.usesXSLT10() {
		return false
	}

	switch value := inst.(type) {
	case *applyTemplatesInst:
		return ec.streamRecordCopyApply(value, p)
	case *literalResultElement:
		return ec.streamRecordCopyElement(value, p, use)
	case *attributeInst:
		return untypedStreamConstructor(value.TypeName, value.Validation) &&
			boundedStreamModeAVT(value.Name, use) && boundedStreamModeAVT(value.Namespace, use) &&
			boundedStreamModeAVT(value.Separator, use) && boundedStreamModeXPath(value.Select, use) &&
			ec.streamRecordCopyBody(value.Body, p)
	case *valueOfInst:
		return len(value.Body) == 0 && boundedStreamModeXPath(value.Select, use) && boundedStreamModeAVT(value.Separator, use)
	case *textInst:
		return value.TVT == nil
	case *literalTextInst:
		return value.TVT == nil
	default:
		return false
	}
}

func (ec *execContext) streamRecordCopyElement(value *literalResultElement, p *streamRecordCopyPlan, use streamModeUse) bool {
	if !untypedStreamConstructor(value.TypeName, value.Validation) ||
		!untypedStreamConstructor("", value.DefaultValidation) || len(value.UseAttrSets) != 0 {
		return false
	}

	for _, attr := range value.Attrs {
		if !boundedStreamModeAVT(attr.Value, use) {
			return false
		}
	}

	return ec.streamRecordCopyBody(value.Body, p)
}

func (ec *execContext) streamRecordCopyBody(body []instruction, p *streamRecordCopyPlan) bool {
	for _, inst := range body {
		if !ec.streamRecordCopyInstruction(inst, p) {
			return false
		}
	}

	return true
}

func (ec *execContext) streamRecordCopyApply(inst *applyTemplatesInst, p *streamRecordCopyPlan) bool {
	if len(inst.Params) != 0 || len(inst.Sort) != 0 {
		return false
	}

	use := streamModeUse{mode: p.mode, defaultMode: p.sheet.defaultMode}
	target := use.resolveMode(inst.Mode)

	if p.destination {
		return target == p.mode && boundedStreamChildSelection(inst.Select, use)
	}

	if p.record == nil || inst.Select == nil || target == p.mode {
		return false
	}

	selection, ok := inst.Select.AST().(xpath.PathExpr)
	if !ok || selection.Path == nil || selection.Path.Absolute {
		return false
	}

	binding, ok := selection.Filter.(xpath.VariableExpr)
	if !ok || inst.Select.StreamingVariableKey(binding) != p.record.Name {
		return false
	}

	if _, ok := inst.Select.StreamingChildPath(*selection.Path); !ok {
		return false
	}

	if !ec.canDispatchRecordCopy(p.sheet, target) {
		return false
	}

	p.dispatch = true

	return true
}

func (ec *execContext) canDispatchRecordCopy(sheet *Stylesheet, mode string) bool {
	if def := ec.lookupModeDef(mode); def != nil && (def.OnNoMatch == onNoMatchDeepCopy || def.OnNoMatch == onNoMatchShallowCopy) {
		return false
	}

	return ec.streamRecordModeRules(sheet, mode, func(rule *template) bool {
		plan := streamRecordCopyPlan{sheet: sheet, mode: mode, destination: true}

		return ec.streamRecordCopyBody(rule.Body, &plan)
	})
}

func (ec *execContext) streamRecordCopiesAllowed(sourceDocument bool) bool {
	return sourceDocument && !ec.nonRollbackTry && len(ec.effectiveAccumulators()) == 0 &&
		untypedStreamConstructor("", ec.defaultValidation)
}

func (s *documentStreamDispatch) planRecordCopies() map[*template]*variableInst {
	if !s.ec.streamRecordCopiesAllowed(s.sourceDocument) {
		return nil
	}

	var copies map[*template]*variableInst

	sheet := s.ec.effectiveStylesheet()

	for _, group := range [][]*template{sheet.modeTemplates[s.mode], sheet.modeTemplates[modeAll]} {
		for _, rule := range group {
			if variable := s.ec.planStreamRecordCopy(sheet, s.mode, rule, s.validation != nil); variable != nil {
				if copies == nil {
					copies = make(map[*template]*variableInst)
				}

				copies[rule] = variable
			}
		}
	}

	return copies
}

func (ec *execContext) withStreamRecordCopy(tmpl *template, node xdm.Node, mode string) (func(), error) {
	stream := ec.documentStream
	if stream == nil || stream.owns(node) || stream.mode != mode || stream.recordCopies[tmpl] == nil {
		return func() {}, nil
	}

	if node == nil || node.Type() != xdm.ElementNode || !ec.streamRecordCopiesAllowed(stream.sourceDocument) {
		return nil, ErrSourceStreamingUnavailable
	}

	previous := ec.streamRecordCopy
	restoreOrder := ec.forkRecordOrder()
	tracked := &streamRecordCopy{binding: stream.recordCopies[tmpl]}

	ec.streamRecordCopy = tracked

	return func() {
		if tracked.doc != nil {
			ec.releaseValidatedStreamNode(tracked.doc)
		}

		restoreOrder()

		ec.streamRecordCopy = previous
	}, nil
}
