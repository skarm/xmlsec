package xslt

import (
	"strings"

	"github.com/skarm/xmlsec/internal/transform/xdm"
	"github.com/skarm/xmlsec/internal/transform/xpath"
)

type independentStreamTunnel struct {
	rule    *template
	binding *variableInst
	name    string
}

type independentStreamTunnelValue struct {
	plan  *independentStreamTunnel
	nodes map[xdm.Node]struct{}
}

func (ec *execContext) planIndependentStreamTunnel(sheet *Stylesheet, mode string, sourceDocument, validated bool) *independentStreamTunnel {
	if validated || !ec.streamRecordCopiesAllowed(sourceDocument) {
		return nil
	}

	var plan *independentStreamTunnel

	for _, group := range [][]*template{sheet.modeTemplates[mode], sheet.modeTemplates[modeAll]} {
		for _, rule := range group {
			if !streamModeOnlyDocument(rule.Match) {
				continue
			}

			if plan != nil {
				return nil
			}

			plan = ec.independentStreamTunnelRule(sheet, mode, rule)
			if plan == nil {
				return nil
			}
		}
	}

	return plan
}

func (ec *execContext) independentStreamTunnelRule(sheet *Stylesheet, mode string, rule *template) *independentStreamTunnel {
	if rule.As != "" || rule.ContextItemAs != "" || rule.ContextItemUse == ctxItemAbsent ||
		len(rule.Params) != 0 || len(rule.Body) != 2 {
		return nil
	}

	binding, ok := rule.Body[0].(*variableInst)
	if !ok || binding.usesXSLT10() || binding.Select != nil || len(binding.Body) != 1 || !streamElementSequenceType(binding.As) {
		return nil
	}

	apply, ok := rule.Body[1].(*applyTemplatesInst)
	if !ok || !streamDefaultChildApply(apply, sheet, mode) || len(apply.Params) != 1 {
		return nil
	}

	param := apply.Params[0]
	if !param.Tunnel || param.As != "" || len(param.Body) != 0 || !streamTunnelVariable(param.Select, binding.Name) {
		return nil
	}

	target, guard, ok := independentStreamTunnelSource(binding.Body[0], sheet, mode)
	if !ok || !ec.independentStreamTunnelMode(sheet, target, guard) {
		return nil
	}

	return &independentStreamTunnel{rule: rule, binding: binding, name: param.Name}
}

func streamElementSequenceType(name string) bool {
	typ, err := xpath.ParseSequenceType(name)
	if err != nil {
		return false
	}

	_, element := typ.ItemTest.(xdm.ElementTest)

	return element && !typ.Void
}

func streamDefaultChildApply(apply *applyTemplatesInst, sheet *Stylesheet, mode string) bool {
	use := streamModeUse{mode: mode, defaultMode: sheet.defaultMode}

	return apply.Select == nil && len(apply.Sort) == 0 && !apply.usesXSLT10() && use.resolveMode(apply.Mode) == mode
}

func independentStreamTunnelSource(inst instruction, sheet *Stylesheet, mode string) (string, bool, bool) {
	var (
		apply *applyTemplatesInst
		guard bool
	)

	switch item := inst.(type) {
	case *applyTemplatesInst:
		if !streamIndependentDocCall(item.Select) {
			return "", false, false
		}

		apply = item
	case *sourceDocumentInst:
		href, literal := item.Href.staticValue()
		if !item.Streamable || len(item.UseAccumulators) != 0 || !literal || href == "" || strings.Contains(href, "#") ||
			!untypedStreamConstructor(item.TypeName, item.Validation) || len(item.Body) != 1 {
			return "", false, false
		}

		var ok bool

		apply, ok = item.Body[0].(*applyTemplatesInst)
		if !ok || !streamAppliesToDocument(apply, false) {
			return "", false, false
		}

		guard = true
	default:
		return "", false, false
	}

	use := streamModeUse{mode: mode, defaultMode: sheet.defaultMode}
	target := use.resolveMode(apply.Mode)

	return target, guard, target != mode && !apply.usesXSLT10() && len(apply.Params) == 0 && len(apply.Sort) == 0
}

func streamIndependentDocCall(expr *xpath.Expression) bool {
	if expr == nil {
		return false
	}

	call, ok := forkFunctionCall(expr.AST())
	if !ok || len(call.Args) != 1 {
		return false
	}

	name, builtin := expr.StreamingFunction(call)
	literal, constant := call.Args[0].(xpath.LiteralExpr)
	_, stringValue := literal.Value.(string)

	return builtin && name == nameDoc && constant && stringValue
}

func (ec *execContext) independentStreamTunnelMode(sheet *Stylesheet, mode string, guard bool) bool {
	def := ec.lookupModeDef(mode)
	if def == nil {
		if guard {
			return false
		}
	} else if def.OwnerPackage != nil || def.Streamable != guard || def.Typed != "" && def.Typed != "no" ||
		def.UseAccumulators != nil && *def.UseAccumulators != "" ||
		def.OnNoMatch == onNoMatchDeepCopy || def.OnNoMatch == onNoMatchShallowCopy {
		return false
	}

	for _, group := range [][]*template{sheet.modeTemplates[mode], sheet.modeTemplates[modeAll]} {
		for _, rule := range group {
			if !independentStreamTunnelTargetRule(sheet, mode, rule) {
				return false
			}
		}
	}

	return true
}

func independentStreamTunnelTargetRule(sheet *Stylesheet, mode string, rule *template) bool {
	if rule.As != "" || rule.ContextItemAs != "" || rule.ContextItemUse == ctxItemAbsent || len(rule.Params) != 0 {
		return false
	}

	if streamModeOnlyDocument(rule.Match) {
		if len(rule.Body) != 1 {
			return false
		}

		apply, ok := rule.Body[0].(*applyTemplatesInst)

		return ok && streamDefaultChildApply(apply, sheet, mode) && len(apply.Params) == 0
	}

	if !simpleStreamModeMatch(rule.Match) {
		return false
	}

	if len(rule.Body) == 0 {
		return true
	}

	if len(rule.Body) != 1 {
		return false
	}

	constructor, ok := rule.Body[0].(*copyOfInst)
	if !ok || constructor.usesXSLT10() || constructor.Select == nil || !untypedStreamConstructor(constructor.TypeName, constructor.Validation) ||
		constructor.CopyAccumulators || constructor.CopyNamespacesAVT != nil {
		return false
	}

	switch constructor.Select.AST().(type) {
	case xpath.ContextItemExpr, *xpath.ContextItemExpr:
		return true
	default:
		return false
	}
}

func (p *independentStreamTunnel) parameter(rule *template) string {
	if p == nil {
		return ""
	}

	for _, param := range rule.Params {
		if param.Name == p.name && param.Tunnel && param.Required && param.Select == nil &&
			len(param.Body) == 0 && streamElementSequenceType(param.As) {
			return p.name
		}
	}

	return ""
}

func streamTunnelVariable(expr *xpath.Expression, name string) bool {
	if name == "" || expr == nil {
		return false
	}

	binding, ok := expr.AST().(xpath.VariableExpr)

	return ok && binding.Name == name && binding.Prefix == ""
}

func (ec *execContext) checkIndependentStreamSourceURI(uri string) error {
	stream := ec.documentStream
	if stream == nil || stream.independentTunnel.plan == nil || ec.contextNode != stream.document ||
		ec.currentTemplate != stream.independentTunnel.plan.rule {
		return nil
	}

	if ec.resolveDocumentURI(stream.document.URL(), "") == ec.resolveDocumentURI(uri, ec.baseDir()) {
		return ErrSourceStreamingUnavailable
	}

	return nil
}

func (ec *execContext) registerIndependentStreamTunnel(inst *variableInst, value xdm.Sequence) error {
	stream := ec.documentStream
	if stream == nil || stream.independentTunnel.plan == nil || ec.contextNode != stream.document ||
		stream.independentTunnel.plan.binding != inst {
		return nil
	}

	state := &stream.independentTunnel
	state.nodes = make(map[xdm.Node]struct{}, xdm.SequenceLen(value))

	for item := range xdm.SequenceItems(value) {
		element, ok := item.(xdm.NodeItem)
		if !ok || element.Node.Type() != xdm.ElementNode {
			return ErrSourceStreamingUnavailable
		}

		state.nodes[element.Node] = struct{}{}
	}

	return nil
}

func (ec *execContext) checkIndependentStreamTunnel(expr *xpath.Expression, value xdm.Sequence) error {
	stream := ec.documentStream
	if stream == nil || stream.independentTunnel.plan == nil || stream.mode != ec.currentMode ||
		!streamTunnelVariable(expr, stream.independentTunnel.plan.name) {
		return nil
	}

	for raw := range xdm.SequenceItems(value) {
		item, ok := raw.(xdm.NodeItem)
		if !ok {
			return ErrSourceStreamingUnavailable
		}

		if _, detached := stream.independentTunnel.nodes[item.Node]; !detached {
			return ErrSourceStreamingUnavailable
		}
	}

	return nil
}
