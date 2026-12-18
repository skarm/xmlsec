package xslt

import (
	"math/big"

	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/transform/xdm"
	"github.com/skarm/xmlsec/internal/transform/xpath"
	"github.com/skarm/xmlsec/internal/tree"
)

const (
	sourceAggregateAverage = "avg"
	sourceAggregateSum     = "sum"
	sourceAggregateMinimum = "min"
	sourceAggregateMaximum = "max"
	streamFnNot            = "not"
)

type streamForkPlan struct {
	inst   *forkInst
	inputs []streamForkInput
}

type streamForkInput struct {
	inst              instruction
	iterationMapApply map[*applyTemplatesInst]struct{}
	expression        *xpath.Expression
	filter            *xpath.Expression
	aggregate         string
	path              []tree.RecordStep
	round             []xdm.Sequence
	checkedMode       bool
	outermost         bool
}

func planStreamFork(inst *forkInst, relative bool) *streamForkPlan {
	plan := &streamForkPlan{inst: inst}
	for _, branch := range inst.Branches {
		before := len(plan.inputs)
		if !plan.planForkBody(branch, relative) || len(plan.inputs)-before > 1 {
			return nil
		}
	}

	return plan
}

func (p *streamForkPlan) planForkBody(body []instruction, relative bool) bool {
	for _, inst := range body {
		if !p.planForkInstruction(inst, relative) {
			return false
		}
	}

	return true
}

func (p *streamForkPlan) planForkInstruction(inst instruction, relative bool) bool {
	if source, ok := inst.(interface{ usesXSLT10() bool }); ok && source.usesXSLT10() {
		return false
	}

	switch value := inst.(type) {
	case *sequenceInst:
		return p.planForkBody(value.Body, relative)
	case *literalResultElement:
		return forkLiteralElement(value) && p.planForkBody(value.Body, relative)
	case *resultDocumentInst:
		return forkResultOptions(value) && p.planForkBody(value.Body, relative)
	case *tryCatchInst:
		return value.Select == nil && streamForkCatches(value.Catches) && p.planForkBody(value.Try, relative)
	case *valueOfInst:
		if relative && value.Select != nil && len(value.Body) == 0 && motionlessSourceAVT(value.Separator) && streamRecordChildPath(value.Select.AST()) {
			if path, ok := value.Select.StreamingChildPath(value.Select.AST()); ok && len(path) == 1 {
				p.inputs = append(p.inputs, streamForkInput{expression: value.Select, path: path})
				return true
			}
		}

		return value.Select != nil && len(value.Body) == 0 && motionlessSourceAVT(value.Separator) &&
			p.planForkExpression(value.Select, relative)
	case *xslSequenceInst:
		return p.planForkExpression(value.Select, relative)
	default:
		return p.planForkConsumer(inst, relative)
	}
}

func (p *streamForkPlan) planForkConsumer(inst instruction, relative bool) bool {
	switch value := inst.(type) {
	case *copyOfInst:
		if value.TypeName != "" || value.Validation != "" || value.CopyNamespacesAVT != nil || value.CopyAccumulators {
			return false
		}

		return p.planForkSelection(inst, value.Select, relative)
	case *forEachInst:
		if len(value.Sort) != 0 || !boundedStreamModeBody(value.Body, streamModeUse{position: true, withVariables: true, localFork: true}) {
			return false
		}

		return p.planForkSelection(inst, value.Select, relative)
	case *forEachGroupInst:
		// The body (including secondary results) executes in declaration
		// order, after the detached population has been gathered.
		return value.Select != nil && streamGroupCopySelection(value.Select) != nil &&
			motionlessSourceAVT(value.Collation) && streamGroupSortAttributes(value.Sort) &&
			p.planForkExpression(value.Select, relative)
	case *iterateInst:
		selection := documentSelectionPlan{}

		deferred := make(map[*applyTemplatesInst]struct{})
		if !selection.planIterationWithMapApply(value, deferred) || !streamForkPath(value.Select.AST(), selection.path, relative) {
			return false
		}

		p.inputs = append(p.inputs, streamForkInput{inst: inst, path: selection.path, filter: selection.filter, iterationMapApply: deferred})

		return true
	case *applyTemplatesInst:
		if value.Select == nil && relative && len(value.Sort) == 0 && streamModeArgumentsIndependent(value.Params) {
			p.inputs = append(p.inputs, streamForkInput{inst: inst})

			return true
		}

		return len(value.Sort) == 0 && streamModeArgumentsIndependent(value.Params) && p.planForkSelection(inst, value.Select, relative)
	default:
		return motionlessSourceBody([]instruction{inst})
	}
}

func forkLiteralElement(inst *literalResultElement) bool {
	if inst.usesXSLT10() || len(inst.UseAttrSets) != 0 {
		return false
	}

	for _, attr := range inst.Attrs {
		if !motionlessSourceAVT(attr.Value) {
			return false
		}
	}

	return true
}

func forkResultOptions(inst *resultDocumentInst) bool {
	for _, attribute := range resultDocumentAVTs(inst) {
		if !motionlessSourceAVT(attribute) {
			return false
		}
	}

	return true
}

func streamForkCatches(catches []*catchClause) bool {
	for _, clause := range catches {
		if clause.Select != nil && !motionlessSourceExpression(clause.Select) || !motionlessSourceBody(clause.Body) {
			return false
		}
	}

	return true
}

func (p *streamForkPlan) planForkSelection(inst instruction, expr *xpath.Expression, relative bool) bool {
	plan := documentSelectionPlan{}
	if !plan.planRecordPath(expr) || !streamForkPath(expr.AST(), plan.path, relative) {
		return false
	}

	p.inputs = append(p.inputs, streamForkInput{inst: inst, path: plan.path, filter: plan.filter})

	return true
}

func streamForkPath(syntax xpath.Expr, path []tree.RecordStep, relative bool) bool {
	if len(path) == 0 || !relative && path[len(path)-1].Position != 0 {
		return false
	}

	if relative {
		switch location := syntax.(type) {
		case xpath.LocationPath:
			return !location.Absolute && len(path) == 1 && !path[0].Descendants
		case *xpath.LocationPath:
			return !location.Absolute && len(path) == 1 && !path[0].Descendants
		default:
			return false
		}
	}

	return true
}

func (p *streamForkPlan) planForkExpression(expr *xpath.Expression, relative bool) bool {
	if expr == nil {
		return false
	}

	if motionlessSourceExpression(expr) {
		return true
	}

	if copied := streamGroupCopySelection(expr); copied != nil {
		path, ok := expr.StreamingCountPath(copied)
		if !ok || !streamForkPath(copied, path, relative) || path[0].Descendants && len(path) != 1 {
			return false
		}

		p.inputs = append(p.inputs, streamForkInput{expression: expr, path: path})

		return true
	}

	call, ok := forkFunctionCall(expr.AST())
	if !ok {
		return false
	}

	operation := streamForkInput{expression: expr}
	if name, builtin := expr.StreamingFunction(call); builtin && name == fnNameRound {
		if len(call.Args) == 0 || len(call.Args) > 2 {
			return false
		}

		operation.round = []xdm.Sequence{nil}

		if len(call.Args) == 2 {
			precision, ok := call.Args[1].(xpath.LiteralExpr)
			if !ok {
				return false
			}

			number, ok := precision.Value.(*big.Int)
			if !ok {
				return false
			}

			operation.round = append(operation.round, xdm.SingleIntegerBig(number))
		}

		call, ok = forkFunctionCall(call.Args[0])
		if !ok {
			return false
		}
	}

	if !operation.planAggregate(expr, call, relative) {
		return false
	}

	p.inputs = append(p.inputs, operation)

	return true
}

func (p *streamForkInput) planAggregate(expr *xpath.Expression, call xpath.FunctionCall, relative bool) bool {
	name, builtin := expr.StreamingFunction(call)
	if !builtin || len(call.Args) != 1 {
		return false
	}

	switch name {
	case sourceAggregateSum, sourceAggregateAverage, sourceAggregateMinimum, sourceAggregateMaximum,
		fnNameString, sourceAggregateCount, sourceAggregateExists, sourceAggregateEmpty, lexicon.TypeBoolean, streamFnNot:
	default:
		return false
	}

	input := call.Args[0]
	if wrapper, ok := forkFunctionCall(input); ok && len(wrapper.Args) == 1 {
		if name, builtin := expr.StreamingFunction(wrapper); builtin && name == fnNameOutermost {
			p.outermost = true
			input = wrapper.Args[0]
		}
	}

	path, ok := expr.StreamingCountPath(input)
	if !ok || !streamForkPath(input, path, relative) || path[0].Descendants && len(path) != 1 {
		return false
	}

	p.path, p.aggregate = path, name

	return true
}

func (p streamForkInput) startTagOnly() bool {
	return !p.outermost && streamHeaderAggregate(p.aggregate)
}

func forkFunctionCall(expr xpath.Expr) (xpath.FunctionCall, bool) {
	switch call := expr.(type) {
	case xpath.FunctionCall:
		return call, true
	case *xpath.FunctionCall:
		return *call, true
	default:
		return xpath.FunctionCall{}, false
	}
}

// When a fork is inside one complete record, it can reuse the ordinary
// executor. The branch still cannot expose navigation outside that record.
func boundedLocalForkInstruction(inst instruction, use streamModeUse) bool {
	switch value := inst.(type) {
	case *forkInst:
		for _, branch := range value.Branches {
			if !boundedStreamModeBody(branch, use) {
				return false
			}
		}

		return true
	case *sequenceInst:
		return boundedStreamModeBody(value.Body, use)
	case *wherePopulatedInst:
		return use.constructing && boundedStreamModeBody(value.Body, use)
	case *xslSequenceInst:
		return boundedStreamModeXPath(value.Select, use) && (use.constructing || localForkAtomic(value.Select))
	case *attributeInst:
		return value.TypeName == "" && value.Validation == "" &&
			boundedStreamModeXPath(value.Select, use) && boundedStreamModeAVT(value.Name, use) &&
			boundedStreamModeAVT(value.Namespace, use) && boundedStreamModeAVT(value.Separator, use) &&
			boundedStreamModeBody(value.Body, use)
	default:
		return false
	}
}

func localForkAtomic(expr *xpath.Expression) bool {
	if streamGroupSequenceAtomic(expr) {
		return true
	}

	if expr == nil {
		return false
	}

	call, ok := forkFunctionCall(expr.AST())
	if !ok {
		return false
	}

	name, builtin := expr.StreamingFunction(call)

	return builtin && (name == lexicon.TypeNumber || name == fnNameString || name == lexicon.FnName)
}

// A nested element with a consuming fork needs its own envelope. Determine
// its exact name from local template patterns so unrelated records remain
// grounded as usual.
func (ec *execContext) forkChildEnvelopes(mode string) map[tree.Name]bool {
	sheet := ec.effectiveStylesheet()
	names := make(map[tree.Name]bool)

	for _, rules := range [][]*template{sheet.modeTemplates[mode], sheet.modeTemplates[modeAll]} {
		for _, rule := range rules {
			if simpleStreamModeMatch(rule.Match) && containsStreamFork(rule.Body) {
				addForkEnvelopeNames(names, rule.Match)
			}
		}
	}

	return names
}

func containsStreamFork(body []instruction) bool {
	for _, inst := range body {
		switch value := inst.(type) {
		case *forkInst:
			return streamForkGroup(value) == nil && planStreamFork(value, true) != nil
		case *copyInst:
			if containsStreamFork(value.Body) {
				return true
			}
		case *literalResultElement:
			if containsStreamFork(value.Body) {
				return true
			}
		}
	}

	return false
}

func addForkEnvelopeNames(names map[tree.Name]bool, pattern *pattern) {
	for _, alternative := range pattern.Alternatives {
		var path xpath.LocationPath

		switch value := alternative.expr.(type) {
		case xpath.LocationPath:
			path = value
		case *xpath.LocationPath:
			path = *value
		default:
			continue
		}

		step := path.Steps[0]
		name, ok := step.NodeTest.(xdm.NameTest)

		if !ok || step.Axis != xpath.AxisChild || name.Local == "*" || name.Prefix == "*" {
			continue
		}

		uri := name.URI
		switch {
		case name.URIQualified:
		case name.Prefix != "":
			uri = pattern.nsBindings[name.Prefix]
		default:
			uri = pattern.xpathDefaultNS
		}

		names[tree.Name{Local: name.Local, Space: uri}] = true
	}
}
