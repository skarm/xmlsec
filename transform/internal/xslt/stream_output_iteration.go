package xslt

import (
	"context"

	"github.com/skarm/xmlsec/internal/transform/xdm"
	"github.com/skarm/xmlsec/internal/transform/xpath"
	"github.com/skarm/xmlsec/internal/tree"
)

func outputMapKeys(e *xpath.Expression) bool {
	call, ok := forkFunctionCall(e.AST())
	if !ok || len(call.Args) != 1 {
		return false
	}

	ref := e.StreamingFunctionName(call)

	_, variable := call.Args[0].(xpath.VariableExpr)

	return variable && ref.URI == xpath.NSMap && ref.Name == "keys"
}

func (p *streamOutputPlan) outputIteration(v *iterateInst) bool {
	if v.Select == nil {
		return false
	}

	if !groundedIterationParams(v) {
		return false
	}

	if outputIndependent(v.Select) {
		return true
	}

	if p.projection != nil {
		return false
	}

	e := v.Select

	p.targeted = true
	plan := &streamConstructorProjection{expression: e}

	b := &plan.whenTrue
	if b.outermostHeaders(v) || b.projectNames(e) {
		p.projection = plan
		return true
	}

	if path, _ := streamOutermostDescendantPath(e); len(path) > 0 {
		b.path, b.outermost = path, true
		if !b.snapshotSelection(e) {
			return false
		}
	} else if path, filter, ok := planStreamComparisonPath(e, e.AST()); ok {
		b.path, b.filter, b.siblingFocus = path, filter, filter != nil
		if !b.snapshotSelection(e) {
			return false
		}
	} else if call, ok := outputSequenceCall(e, e.AST()); ok {
		inner, ok := snapshotRecords(e, call.Args[0], b)
		if !ok {
			return p.expression(e, streamProjectionSequence)
		}

		call.Args[0] = inner

		cont, err := e.CompileFragment(call)
		if err != nil {
			return false
		}

		plan.continuation = cont
	} else if b.planLeafProjection(e, e.AST(), false) {
		if !b.snapshotSelection(e) {
			return false
		}
	} else {
		return p.expression(e, streamProjectionSequence)
	}

	p.projection = plan

	return true
}

func groundedIterationParams(inst *iterateInst) bool {
	for _, param := range inst.Params {
		if len(param.Body) != 0 {
			return false
		}

		if param.Select == nil || outputIndependent(param.Select) {
			continue
		}

		if m, ok := param.Select.AST().(xpath.MapConstructorExpr); ok && len(m.Pairs) == 0 {
			continue
		}

		call, ok := forkFunctionCall(param.Select.AST())

		name, builtin := param.Select.StreamingFunction(call)
		if !ok || !builtin || name != streamFnHead || len(call.Args) != 1 || !outputLocal(param.Select, call.Args[0]) {
			return false
		}
	}

	return true
}

// Project all text nodes in order for a leading binding. Later iterations
// run on local sequences and never revisit the principal document.
func planPrincipalText(body []instruction) *streamOutputPlan {
	if len(body) < 2 {
		return nil
	}

	binding, ok := body[0].(*variableInst)
	if !ok || binding.Select == nil {
		return nil
	}

	e := binding.Select

	m, ok := e.AST().(xpath.SimpleMapExpr)
	if !ok || !allDescendantKind(m.Left, xdm.NodeKindText) || !boundedStreamModeSyntax(e, m.Right, streamModeUse{}) {
		return nil
	}

	m.Left = xpath.VariableExpr{Name: streamProjectionInput}

	cont, err := e.CompileFragment(m)
	if err != nil {
		return nil
	}

	p := &streamOutputPlan{projection: &streamConstructorProjection{expression: e, continuation: cont, whenTrue: streamProjectionBranch{allText: true}}}
	if !p.body(body[1:]) {
		return nil
	}

	return p
}

// For an iteration inspecting names only, retain the matching start tags.
// Test the same predicate on ancestors to exclude nested matches.
func (p *streamProjectionBranch) outermostHeaders(v *iterateInst) bool {
	if len(v.Body) != 1 || len(v.Params)+len(v.OnCompletion) != 0 {
		return false
	}

	literal, ok := v.Body[0].(*literalResultElement)
	if !ok || len(literal.Body) != 1 || len(literal.Attrs)+len(literal.UseAttrSets) != 0 {
		return false
	}

	out, ok := literal.Body[0].(*valueOfInst)
	if !ok || out.Select == nil || !streamAncestorNameMap(out.Select) || out.Separator != nil {
		return false
	}

	e := v.Select
	call, ok := forkFunctionCall(e.AST())

	name, builtin := e.StreamingFunction(call)
	if !ok || !builtin || name != fnNameOutermost || len(call.Args) != 1 {
		return false
	}

	path := outputPath(call.Args[0])
	if len(path.Steps) != 1 {
		return false
	}

	step := path.Steps[0]
	if step.Axis != xpath.AxisDescendant || len(step.Predicates) != 1 || !streamInspectionPredicate(e, xpath.AxisAncestor, step.Predicates[0]) {
		return false
	}

	// The predicate is moved to self and ancestor axes. Only a
	// non-positional boolean comparison is invariant under that change.
	predicate, ok := step.Predicates[0].(xpath.BinaryExpr)
	if !ok || !generalStreamComparison(predicate.Op) || !boundedStreamModeSyntax(e, predicate, streamModeUse{}) {
		return false
	}

	self, ancestor := step, step
	self.Axis = xpath.AxisSelf
	ancestor.Axis = xpath.AxisAncestor
	exclude := xpath.FunctionCall{Name: "Q{" + xpath.NSFn + "}" + streamFnNot, Args: []xpath.Expr{xpath.LocationPath{Steps: []xpath.Step{ancestor}}}}

	filter, err := e.CompileFragment(xpath.BinaryExpr{Left: xpath.LocationPath{Steps: []xpath.Step{self}}, Op: xpath.TokenAnd, Right: exclude})
	if err != nil {
		return false
	}

	p.path = []tree.RecordStep{{AnyLocal: true, AnyNamespace: true, Descendants: true}}
	p.keepAncestors, p.shallowMetadata, p.copyNodes, p.filter = true, true, true, filter

	return true
}

func (p *streamProjectionBranch) projectNames(e *xpath.Expression) bool {
	step, ok := e.AST().(xpath.PathStepExpr)
	if !ok || step.DescOrSelf {
		return false
	}

	local, err := e.CompileFragment(step.Right)
	if err != nil || !streamAncestorNameMap(local) {
		return false
	}

	path, ok := e.StreamingCountPath(step.Left)
	if !ok || len(path) != 1 || !path[0].Descendants {
		return false
	}

	p.path, p.mapRight, p.shallowMetadata = path, local, true

	return true
}

func (p *streamOutputPlan) principalProjection(ss *Stylesheet) bool {
	return p.projection.expression != nil && p.choice == nil && !p.rootLoop && p.position == 0 && p.root == nil && p.projection.guard == nil && p.projection.consumer == nil && p.streamableAttributes(ss) && p.projection.whenTrue.ancestors == nil && p.projection.whenFalse.ancestors == nil
}

func (p *streamOutputPlan) metadataLoop(v *forEachInst) bool {
	if len(v.Body) != 1 {
		return false
	}

	seq, ok := v.Body[0].(*xslSequenceInst)
	if !ok || seq.Select == nil || !streamProjectionMetadata(seq.Select, seq.Select.AST()) && !streamAncestorInspection(seq.Select) {
		return false
	}

	e := v.Select

	var b streamProjectionBranch
	if !b.planAncestorInspection(e, e.AST(), nil) {
		if !b.planWindow(e, e.AST(), streamProjectionCopyOf, "") || len(b.path) == 0 {
			return false
		}

		b.keepAncestors, b.shallowMetadata = true, true
	}

	if !b.snapshotSelection(e) {
		return false
	}

	p.projection = &streamConstructorProjection{expression: e, whenTrue: b}

	return true
}

func (p *streamOutputPlan) namedLoop(v *forEachInst) bool {
	if len(v.Body) != 1 {
		return false
	}

	call, ok := v.Body[0].(*callTemplateInst)
	if !ok || call.Compat {
		return false
	}

	for _, param := range call.Params {
		if param.Select == nil || !boundedStreamModeXPath(param.Select, streamModeUse{withVariables: true}) {
			return false
		}
	}

	p.named = call.Name

	return p.expression(v.Select, streamProjectionCopyOf)
}

func defaultRecordMode(sheet *Stylesheet) bool {
	mode := sheet.defaultMode
	if mode == modeUnnamed {
		mode = ""
	}

	def := sheet.modeDefs[mode]
	if def == nil {
		def = sheet.modeDefs[modeDefault]
	}

	if def == nil || !def.Streamable || len(sheet.modeTemplates[modeAll]) != 0 {
		return false
	}

	use := streamModeUse{ancestorMetadata: true, withVariables: true, attributeRules: true}

	for _, rule := range sheet.modeTemplates[mode] {
		if streamModeOnlyDocument(rule.Match) {
			continue
		}

		if !simpleStreamModeMatch(rule.Match) || len(rule.Params) != 0 || !outputRecordBody(rule.Body, use) {
			return false
		}
	}

	return true
}

// Predicates over node names need only the name and node kind. Retain
// one atomic placeholder per match for a focus-independent loop body.
func (p *streamOutputPlan) nameLoop(v *forEachInst) bool {
	path := outputPath(v.Select.AST())
	if len(path.Steps) != 2 || len(path.Steps[1].Predicates) != 1 || !outputStaticBody(v.Body) {
		return false
	}

	pred := path.Steps[1].Predicates[0]
	path.Steps = append([]xpath.Step(nil), path.Steps...)

	path.Steps[1].Predicates = nil
	if !allDescendantKind(path, xdm.NodeKindNode) {
		return false
	}

	op, ok := pred.(xpath.BinaryExpr)
	if !ok || !generalStreamComparison(op.Op) || !outputLocal(v.Select, op.Right) {
		return false
	}

	call, ok := forkFunctionCall(op.Left)
	if !ok || len(call.Args) != 0 {
		return false
	}

	if name, builtin := v.Select.StreamingFunction(call); !builtin || name != "name" {
		return false
	}

	filter, err := v.Select.CompileFragment(pred)
	if err != nil {
		return false
	}

	p.nameFilter = filter
	p.projection = &streamConstructorProjection{expression: v.Select}

	return true
}

func (p *streamOutputPlan) projectCopiedRecords(e *xpath.Expression) bool {
	filter, ok := e.AST().(xpath.FilterExpr)
	if !ok {
		return false
	}

	call, ok := forkFunctionCall(filter.Expr)
	if !ok || len(call.Args) != 1 {
		return false
	}

	name, builtin := e.StreamingFunction(call)
	if !builtin || name != "copy-of" {
		return false
	}

	inner, err := e.CompileFragment(call.Args[0])
	if err != nil {
		return false
	}

	path, _ := streamOutermostDescendantPath(inner)
	if len(path) == 0 {
		return false
	}

	filter.Expr = xpath.VariableExpr{Name: streamProjectionInput}

	cont, err := e.CompileFragment(filter)
	if err != nil {
		return false
	}

	p.projection = &streamConstructorProjection{expression: e, continuation: cont, whenTrue: streamProjectionBranch{path: path, outermost: true, copyNodes: true, explicitCopy: true}}
	p.targeted = true

	return true
}

// Resolve mode-dependent projections on the invocation, without mutating
// the compiled source instruction shared by concurrent transformations.
func (ec *execContext) selectSourceProjection(ctx context.Context, inst *sourceDocumentInst, uri, fragment string) *sourceDocumentInst {
	plan := inst.StreamPlan
	if plan == nil {
		return inst
	}

	alternative := *inst

	output := plan.output
	if plan.selection != nil && output != nil {
		alternative.StreamPlan = &sourceStreamPlan{selection: plan.selection}
		inst = &alternative
	} else if plan.rootApply != nil && len(inst.UseAccumulators) == 0 && sourceStreamingRequirement(ctx) != nil {
		output = ec.documentApplyProjection(plan.rootApply)
	} else {
		return inst
	}

	if output != nil {
		projected := *inst

		projected.StreamPlan = &sourceStreamPlan{output: output}
		if ec.canExecuteSourceStream(ctx, &projected, uri, fragment) {
			return &projected
		}
	}

	return inst
}

func (ec *execContext) documentApplyProjection(outer *applyTemplatesInst) *streamOutputPlan {
	if outer.Select == nil || !streamModeArguments(outer.Params, true) {
		return nil
	}

	if _, ok := outer.Select.AST().(xpath.ContextItemExpr); !ok {
		return nil
	}

	mode := ec.streamDispatchMode(outer.Mode)

	def := ec.lookupModeDef(mode)
	if def == nil || !def.Streamable || def.Typed != "" || def.UseAccumulators != nil {
		return nil
	}

	sheet := ec.effectiveStylesheet()
	if len(sheet.modeTemplates[modeAll]) != 0 {
		return nil
	}

	var root *template

	for _, t := range sheet.modeTemplates[mode] {
		if streamModeOnlyDocument(t.Match) {
			if root != nil {
				return nil
			}

			root = t
		} else if !simpleStreamModeMatch(t.Match) {
			return nil
		}
	}

	if root == nil || len(root.Body) != 1 || len(root.Params) != 0 {
		return nil
	}

	inner, ok := root.Body[0].(*applyTemplatesInst)
	if !ok || len(inner.Sort) != 0 || !streamModeArguments(inner.Params, true) {
		return nil
	}

	return outermostRecordProjection(inner.Select)
}

func outermostRecordProjection(e *xpath.Expression) *streamOutputPlan {
	path, _ := streamOutermostDescendantPath(e)
	if len(path) == 0 {
		return nil
	}

	b := streamProjectionBranch{path: path, outermost: true}
	if !b.snapshotSelection(e) {
		return nil
	}

	return &streamOutputPlan{projection: &streamConstructorProjection{expression: e, whenTrue: b}, targeted: true}
}

func (ss *Stylesheet) outermostValueProjection(mode string) *streamOutputPlan {
	if len(ss.modeTemplates[modeAll]) != 0 {
		return nil
	}

	var root *template

	for _, rule := range ss.modeTemplates[mode] {
		if streamModeOnlyDocument(rule.Match) {
			if root != nil {
				return nil
			}

			root = rule
		} else {
			for _, branch := range rule.Match.Alternatives {
				path := outputPath(branch.expr)
				if len(path.Steps) == 0 || path.Steps[0].Axis != xpath.AxisChild {
					return nil
				}
			}
		}
	}

	if root == nil || len(root.Body) != 1 || len(root.Params) != 0 {
		return nil
	}

	wrapper, ok := root.Body[0].(*literalResultElement)
	if !ok || len(wrapper.Body) != 1 || len(wrapper.Attrs)+len(wrapper.UseAttrSets) != 0 {
		return nil
	}

	val, ok := wrapper.Body[0].(*valueOfInst)
	if !ok || len(val.Body) != 1 || !independentOutputAVT(val.Separator) {
		return nil
	}

	apply, ok := val.Body[0].(*applyTemplatesInst)
	if !ok || len(apply.Params)+len(apply.Sort) != 0 {
		return nil
	}

	return outermostRecordProjection(apply.Select)
}

func (p *streamOutputPlan) currentLoop(v *forEachInst) bool {
	if len(v.Body) != 1 {
		return false
	}

	copyInst, ok := v.Body[0].(*copyOfInst)
	if !ok || !streamRecordResultCopy(copyInst) {
		return false
	}

	e := copyInst.Select

	path := outputPath(e.AST())
	if len(path.Steps) == 1 && path.Steps[0].Axis == xpath.AxisChild && len(path.Steps[0].Predicates) == 1 {
		op, ok := path.Steps[0].Predicates[0].(xpath.BinaryExpr)
		if !ok || op.Op != xpath.TokenIs || !streamAncestorPath(op.Left, false) || !currentNodeCall(e, op.Right) {
			return false
		}
	} else {
		step, ok := e.AST().(xpath.PathStepExpr)
		if !ok {
			return false
		}

		local, err := e.CompileFragment(step.Right)
		if err != nil || !streamAncestorNameMap(local) || !streamAncestorPathPredicates(step.Left, false, func(_ xpath.AxisType, pred xpath.Expr) bool { return boundedStreamModeSyntax(e, pred, streamModeUse{}) }) {
			return false
		}
	}

	var b streamProjectionBranch
	if path, ok := v.Select.StreamingPositionalChildPath(v.Select.AST()); ok && len(path) > 1 {
		b.path = path
	} else if !b.planWindow(v.Select, v.Select.AST(), streamProjectionCopyOf, "") {
		return false
	}

	if !b.snapshotSelection(v.Select) {
		return false
	}

	p.projection = &streamConstructorProjection{expression: v.Select, whenTrue: b}

	return true
}

func currentNodeCall(e *xpath.Expression, x xpath.Expr) bool {
	call, ok := forkFunctionCall(x)
	name, builtin := e.StreamingFunction(call)

	return ok && builtin && name == "current" && len(call.Args) == 0
}
