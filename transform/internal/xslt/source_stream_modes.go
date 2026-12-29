package xslt

import (
	"context"
	"slices"

	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/transform/xdm"
	"github.com/skarm/xmlsec/internal/transform/xpath"
	"github.com/skarm/xmlsec/internal/tree"
)

const (
	fnNameData       = "data"
	fnNameString     = "string"
	fnNameStringJoin = "string-join"
	fnNameRound      = "round"
)

func planStreamApplyTemplates(selection *xpath.Expression, inst *applyTemplatesInst, copyInput bool) *sourceStreamPlan {
	if len(inst.Sort) != 0 || inst.usesXSLT10() {
		return nil
	}

	if !copyInput && selection != nil {
		path, call, ok := selection.StreamingContextProjection(selection.AST())

		name, builtin := selection.StreamingFunction(call)
		if ok && builtin && name == lexicon.FnCopyOf && streamModeArgumentsIndependent(inst.Params) {
			return &sourceStreamPlan{path: path, apply: inst, applyCopy: true, applyProjection: true}
		}
	}

	if !streamModeArgumentsIndependent(inst.Params) || copyInput && len(inst.Params) != 0 {
		return nil
	}

	if copyInput && !streamAppliesToCopy(inst.Select) {
		return nil
	}

	if selection != nil {
		if operand := streamNonEmptyOperand(selection, selection.AST()); operand != nil {
			path, ok := selection.StreamingPositionalChildPath(operand)
			if !ok || len(inst.Params) != 0 {
				return nil
			}

			return &sourceStreamPlan{path: path, apply: inst, applyCopy: copyInput, requireItems: true}
		}
	}

	path, ok := streamChildPath(selection)
	if ok {
		return &sourceStreamPlan{path: path, apply: inst, applyCopy: copyInput}
	}

	if copyInput {
		return nil
	}

	path, _ = streamOutermostDescendantPath(selection)
	if path == nil {
		return nil
	}

	return &sourceStreamPlan{path: path, apply: inst, applyOutermost: true}
}

// A descendant scan with a single name test can emit complete outermost
// matches directly. The reader keeps an open record until its end tag.
func streamOutermostDescendantPath(expr *xpath.Expression) ([]tree.RecordStep, xpath.Expr) {
	if expr == nil {
		return nil, nil
	}

	call, ok := forkFunctionCall(expr.AST())
	if !ok || len(call.Args) != 1 {
		return nil, nil
	}

	name, builtin := expr.StreamingFunction(call)
	if !builtin || name != fnNameOutermost {
		return nil, nil
	}

	path, ok := expr.StreamingCountPath(call.Args[0])
	if !ok || len(path) != 1 || !path[0].Descendants {
		return nil, nil
	}

	return path, call.Args[0]
}

func streamModeArgumentsIndependent(params []*withParam) bool {
	return streamModeArguments(params, false)
}

func streamModeArguments(params []*withParam, arithmetic bool) bool {
	for _, param := range params {
		if param.Select == nil || len(param.Body) != 0 {
			return false
		}

		if !streamModeArgumentSyntax(param.Select.AST(), arithmetic) {
			return false
		}
	}

	return true
}

// Arithmetic on already bound values does not navigate the streamed focus.
func streamModeArgumentSyntax(expr xpath.Expr, arithmetic bool) bool {
	switch value := expr.(type) {
	case xpath.VariableExpr, xpath.LiteralExpr:
		return true
	case xpath.UnaryExpr:
		return arithmetic && streamModeArgumentSyntax(value.Operand, arithmetic)
	case xpath.BinaryExpr:
		switch value.Op {
		case xpath.TokenPlus, xpath.TokenMinus, xpath.TokenStar, xpath.TokenDiv, xpath.TokenIdiv, xpath.TokenMod:
			return arithmetic && streamModeArgumentSyntax(value.Left, arithmetic) && streamModeArgumentSyntax(value.Right, arithmetic)
		}
	}

	return false
}

type streamModeUse struct {
	attributeRules    bool
	recordMode        func(string) bool
	textMode          func(string) bool
	iterationMapApply map[*applyTemplatesInst]struct{}
	independentTunnel string
	mode              string
	defaultMode       string
	ancestorMetadata  bool
	typedAncestors    bool
	nextTextMatch     bool
	isolatedIdentity  bool
	validatedRecord   bool
	untypedTempDocs   bool
	recordCopies      bool
	mapDispatch       bool
	localDispatch     bool
	argArithmetic     bool
	resultDocuments   bool
	position          bool
	detached          bool
	singleton         bool
	withVariables     bool
	grouped           bool
	constructing      bool
	knownSize         bool
	groupAttributes   bool
	groupText         bool
	groupParent       bool
	groupWithinRecord bool
	localFork         bool
	absentGroup       bool
}

func streamAppliesToCopy(expr *xpath.Expression) bool {
	if expr == nil {
		return false
	}

	call, ok := expr.AST().(xpath.FunctionCall)
	if !ok {
		return false
	}

	name, builtin := expr.StreamingFunction(call)
	if !builtin || name != lexicon.FnCopyOf {
		return false
	}

	if len(call.Args) == 1 {
		_, dot := call.Args[0].(xpath.ContextItemExpr)
		return dot
	}

	return len(call.Args) == 0
}

func planStreamAtomicProjection(expr *xpath.Expression) *sourceStreamPlan {
	if expr == nil {
		return nil
	}

	path, call, ok := expr.StreamingContextProjection(expr.AST())
	if !ok {
		return nil
	}

	name, builtin := expr.StreamingFunction(call)
	if builtin && name == fnNameData {
		return &sourceStreamPlan{path: path, projection: xdm.TypeUntypedAtomic}
	}

	if expr.StreamingFunctionName(call) == (xpath.QualifiedName{URI: lexicon.NamespaceXSD, Name: lexicon.TypeDecimal}) {
		return &sourceStreamPlan{path: path, projection: xdm.TypeDecimal}
	}

	return nil
}

func streamStepMatches(step tree.RecordStep, name tree.Name) bool {
	return (step.AnyLocal || step.Local == name.Local) && (step.AnyNamespace || step.Space == name.Space)
}

func (ec *execContext) projectStreamedAtomics(ctx context.Context, plan *sourceStreamPlan, root tree.Element) error {
	if !plan.path[0].Descendants {
		return ec.writeStreamProjection(ctx, plan, root)
	}

	return ec.walkStreamProjection(ctx, plan, root)
}

func (ec *execContext) walkStreamProjection(ctx context.Context, plan *sourceStreamPlan, node tree.Element) error {
	if err := xpath.Charge(ctx, 1); err != nil {
		return err
	}

	if streamStepMatches(plan.path[0], node.Name()) {
		if err := ec.writeStreamProjection(ctx, plan, node); err != nil {
			return err
		}
	}

	for _, child := range node.Children() {
		if err := ec.walkStreamProjection(ctx, plan, child); err != nil {
			return err
		}
	}

	return nil
}

func (ec *execContext) writeStreamProjection(ctx context.Context, plan *sourceStreamPlan, node tree.Element) error {
	text := node.Text()
	if err := xpath.ChargeString(ctx, len(text)); err != nil {
		return err
	}

	item := xdm.AtomicValue{TypeName: xdm.TypeUntypedAtomic, Value: text}
	if plan.projection != item.TypeName {
		var err error

		item, err = xpath.CastAtomicContext(ctx, item, plan.projection)
		if err != nil {
			return err
		}
	}

	return ec.writeStreamAtomic(ctx, plan, item)
}

func (ec *execContext) canApplyStreamedMode(plan *sourceStreamPlan) bool {
	return ec.canApplyStreamedModeAtDepth(plan, plan.modeMatchDepth())
}

func (ec *execContext) canApplyStreamedModeAtDepth(plan *sourceStreamPlan, available int) bool {
	if len(ec.effectiveAccumulators()) != 0 {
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

	depth := requiredStreamModeDepth(sheet, mode, available)
	use := streamModeUse{
		mode: mode, defaultMode: sheet.defaultMode, localDispatch: !plan.applyCopy, position: !plan.applyCopy,
		detached: plan.applyCopy, singleton: plan.applyCopy && !plan.applyProjection, withVariables: true,
		groupWithinRecord: plan.allowsLocalModeGrouping(depth), isolatedIdentity: plan.applyOutermost,
	}

	for _, group := range [][]*template{sheet.modeTemplates[mode], sheet.modeTemplates[modeAll]} {
		for _, rule := range group {
			if streamModeOnlyDocument(rule.Match) {
				continue
			}

			if !streamModeRuleParameters(rule.Params, use) || rule.ContextItemAs != "" ||
				!boundedStreamModeMatch(rule.Match, depth) || !boundedStreamModeBody(rule.Body, use) && !absorbingRecordBody(sheet, rule.Body) {
				return false
			}
		}
	}

	return true
}

func (p *sourceStreamPlan) allowsLocalModeGrouping(depth int) bool {
	if len(p.path) < 2 || depth > 1 {
		return false
	}

	// Local grouping can publish secondary results before parsing finishes.
	// Keep it out of the new paths with positioned intermediate steps.
	return !slices.ContainsFunc(p.path[:len(p.path)-1], func(step tree.RecordStep) bool {
		return step.Position != 0
	})
}

func (p *sourceStreamPlan) modeMatchDepth() int {
	if !p.applyCopy && len(p.path) > 1 && !p.path[0].Descendants {
		return len(p.path)
	}

	return 1
}

func requiredStreamModeDepth(sheet *Stylesheet, mode string, available int) int {
	if available > 1 && sheet != nil {
		for _, group := range [][]*template{sheet.modeTemplates[mode], sheet.modeTemplates[modeAll]} {
			for _, rule := range group {
				if !streamModeOnlyDocument(rule.Match) && !simpleStreamModeMatch(rule.Match) {
					return available
				}
			}
		}
	}

	return 1
}

func (ec *execContext) streamedModeRecordDepth(plan *sourceStreamPlan) int {
	depth := plan.modeMatchDepth()
	if depth == 1 {
		return depth
	}

	mode, restore := ec.pushMode(plan.apply.Mode)
	defer restore()

	return requiredStreamModeDepth(ec.activeModePackage(), mode, depth)
}

// A document rule cannot be invoked by a selection consisting of element
// records. This also applies to the element copies used by a projected mode.
func streamModeOnlyDocument(match *pattern) bool {
	if match == nil {
		return false
	}

	for _, branch := range match.Alternatives {
		switch path := branch.expr.(type) {
		case xpath.RootExpr, *xpath.RootExpr:
		case xpath.LocationPath:
			if !path.Absolute || len(path.Steps) != 0 {
				return false
			}
		case *xpath.LocationPath:
			if !path.Absolute || len(path.Steps) != 0 {
				return false
			}
		default:
			return false
		}
	}

	return len(match.Alternatives) != 0
}

func streamModeRuleParameters(params []*param, use streamModeUse) bool {
	for _, param := range params {
		if (use.validatedRecord && len(param.Body) != 0) || !boundedStreamModeXPath(param.Select, use) || !boundedStreamModeBody(param.Body, use) {
			return false
		}
	}

	return true
}

func simpleStreamModeMatch(match *pattern) bool {
	return boundedStreamModeMatch(match, 1)
}

func boundedStreamModeMatch(match *pattern, depth int) bool {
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

		if path.Absolute || len(path.Steps) == 0 || len(path.Steps) > depth {
			return false
		}

		for _, step := range path.Steps {
			if len(step.Predicates) != 0 || !streamModePatternAxis(step, len(path.Steps)) || streamDocumentElementTest(step.NodeTest) {
				return false
			}
		}
	}

	return true
}

func streamModePatternAxis(step xpath.Step, steps int) bool {
	return step.Axis == xpath.AxisChild || steps == 1 && (step.Axis == xpath.AxisSelf || step.Axis == xpath.AxisAttribute)
}

func boundedStreamModeBody(body []instruction, use streamModeUse) bool {
	for _, inst := range body {
		if !boundedStreamModeInstruction(inst, use) {
			return false
		}
	}

	return true
}

func boundedStreamModeInstruction(inst instruction, use streamModeUse) bool {
	if source, ok := inst.(interface{ usesXSLT10() bool }); ok && source.usesXSLT10() {
		return false
	}

	switch v := inst.(type) {
	case *literalResultElement:
		return boundedStreamModeElement(v, use)
	case *attributeInst:
		return boundedStreamAttribute(v, use)
	case *literalTextInst:
		return boundedStreamModeAVT(v.TVT, use)
	case *textInst:
		return boundedStreamModeAVT(v.TVT, use)
	case *valueOfInst:
		return boundedStreamModeXPath(v.Select, use) && boundedStreamModeAVT(v.Separator, use) && boundedStreamModeBody(v.Body, use)
	case *copyOfInst:
		return !v.CopyAccumulators && boundedStreamModeXPath(v.Select, use) && boundedStreamModeAVT(v.CopyNamespacesAVT, use)
	case *ifInst:
		return boundedStreamModeXPath(v.Test, use) && boundedStreamModeBody(v.Body, use)
	case *tryCatchInst:
		return boundedStreamTry(v, use)
	case *elementInst:
		return boundedGroupElement(v, use)
	case *copyInst:
		return boundedStreamLocalCopy(v, use)
	case *variableInst:
		return boundedStreamVariable(v, use)
	case *applyTemplatesInst:
		return boundedStreamApply(v, use)
	case *nextMatchInst:
		return use.nextTextMatch && streamModeArgumentsIndependent(v.Params)
	case *forEachInst:
		return boundedStreamLocalLoop(v, use)
	case *forEachGroupInst:
		return (use.grouped || use.groupWithinRecord) && boundedNestedGroup(v, use)
	default:
		return boundedStreamCompositeInstruction(inst, use)
	}
}

func boundedStreamVariable(inst *variableInst, use streamModeUse) bool {
	if !use.withVariables || !boundedStreamModeXPath(inst.Select, use) {
		return false
	}

	if use.validatedRecord && len(inst.Body) != 0 && !use.untypedTempDocs {
		return inst.As != "" && boundedStreamAtomicConstructor(inst.Body, use)
	}

	return boundedStreamModeBody(inst.Body, use)
}

// An explicit as type captures the atomic items directly in the variable.
func boundedStreamAtomicConstructor(body []instruction, use streamModeUse) bool {
	for _, inst := range body {
		sequence, ok := inst.(*xslSequenceInst)
		if !ok || sequence.usesXSLT10() || !streamGroupSequenceAtomic(sequence.Select) ||
			!boundedStreamModeXPath(sequence.Select, use) {
			return false
		}
	}

	return true
}

func boundedStreamCompositeInstruction(inst instruction, use streamModeUse) bool {
	switch v := inst.(type) {
	case *documentInst:
		use.constructing = true

		return boundedStreamModeBody(v.Body, use)
	case *commentInst:
		return boundedStreamSimpleContent(v.Select, v.Body, use)
	case *piInst:
		return boundedStreamModeAVT(v.Name, use) && boundedStreamSimpleContent(v.Select, v.Body, use)
	case *namespaceInst:
		return boundedStreamModeAVT(v.Name, use) && boundedStreamSimpleContent(v.Select, v.Body, use)
	case *resultDocumentInst:
		if use.resultDocuments && streamedResultDocumentConstructor(v) && boundedGroupResultDocument(v, use) {
			return true
		}
	case *xslSequenceInst:
		if use.validatedRecord && streamGroupSequenceAtomic(v.Select) && boundedStreamModeXPath(v.Select, use) {
			return true
		}
	case *iterateInst:
		if path, inner := streamOutermostDescendantPath(v.Select); len(path) > 0 && !outputPath(inner).Absolute {
			var plan documentSelectionPlan
			return plan.planIteration(v)
		}
	case *chooseInst:
		return boundedStreamChoose(v, use)
	case *onEmptyInst:
		return use.constructing && boundedStreamModeXPath(v.Select, use) && boundedStreamModeBody(v.Body, use)
	case *onNonEmptyInst:
		return use.constructing && boundedStreamModeXPath(v.Select, use) && boundedStreamModeBody(v.Body, use)
	}

	return use.grouped && boundedStreamGroupingInstruction(inst, use) || use.localFork && boundedLocalForkInstruction(inst, use)
}

func boundedStreamChoose(inst *chooseInst, use streamModeUse) bool {
	for _, branch := range inst.When {
		if !boundedStreamModeXPath(branch.Test, use) || !boundedStreamModeBody(branch.Body, use) {
			return false
		}
	}

	return boundedStreamModeBody(inst.Otherwise, use)
}

func boundedStreamSimpleContent(expr *xpath.Expression, body []instruction, use streamModeUse) bool {
	use.constructing = true

	return boundedStreamModeXPath(expr, use) && boundedStreamModeBody(body, use)
}

func boundedStreamApply(inst *applyTemplatesInst, use streamModeUse) bool {
	return boundedStreamLocalApply(inst, use) || use.grouped && boundedGroupApply(inst, use)
}

func boundedStreamAttribute(inst *attributeInst, use streamModeUse) bool {
	return inst.TypeName == "" && inst.Validation == "" && boundedStreamModeAVT(inst.Name, use) &&
		boundedStreamModeAVT(inst.Namespace, use) && boundedStreamModeAVT(inst.Separator, use) &&
		boundedStreamModeXPath(inst.Select, use) && boundedStreamModeBody(inst.Body, use)
}

func boundedStreamGroupingInstruction(inst instruction, use streamModeUse) bool {
	switch v := inst.(type) {
	case *wherePopulatedInst:
		return boundedStreamModeBody(v.Body, use)
	case *sequenceInst:
		return boundedStreamModeBody(v.Body, use)
	case *iterateInst:
		return boundedGroupIteration(v, use)
	case *forkInst:
		for _, branch := range v.Branches {
			if !boundedStreamModeBody(branch, use) {
				return false
			}
		}

		return true
	case *resultDocumentInst:
		return boundedGroupResultDocument(v, use)
	case *callTemplateInst:
		return boundedGroupArguments(v.Params, use)
	case *mapInst:
		return boundedStreamModeBody(v.Body, use)
	case *mapEntryInst:
		return boundedStreamModeXPath(v.Key, use) && boundedStreamModeXPath(v.Select, use) && boundedStreamModeBody(v.Body, use)
	case *xslSequenceInst:
		return boundedStreamModeXPath(v.Select, use) &&
			(use.constructing || streamGroupSequenceGrounded(v.Select) || use.groupParent && streamGroupReadsParentName(v.Select))
	default:
		return false
	}
}

func boundedStreamLocalCopy(inst *copyInst, use streamModeUse) bool {
	return (inst.Select == nil || localForkAtomic(inst.Select) && boundedStreamModeXPath(inst.Select, use)) &&
		len(inst.UseAttrSets) == 0 && inst.TypeName == "" && inst.Validation == "" &&
		boundedStreamModeAVT(inst.CopyNamespacesAVT, use) && boundedStreamModeAVT(inst.InheritNamespacesAVT, use) &&
		boundedStreamModeBody(inst.Body, use)
}

func boundedStreamLocalLoop(inst *forEachInst, use streamModeUse) bool {
	if boundedStreamAncestorLoop(inst, use) {
		return true
	}

	if len(inst.Sort) != 0 || !boundedStreamModeXPath(inst.Select, use) {
		return false
	}

	if use.grouped {
		use.knownSize = true
	}

	return boundedStreamModeBody(inst.Body, use)
}

// Local dispatch stays within the selected record, and only targets a mode
// whose rules have already been admitted for this execution.
func boundedStreamLocalApply(inst *applyTemplatesInst, use streamModeUse) bool {
	if !use.localDispatch || len(inst.Sort) != 0 || !streamModeArguments(inst.Params, use.argArithmetic) {
		return false
	}

	mode := use.resolveMode(inst.Mode)

	if mode != use.mode {
		return streamCrossModeApply(inst, use, mode)
	}

	if use.mapDispatch && streamLocalMapApply(inst) {
		return true
	}

	if boundedStreamChildSelection(inst.Select, use) {
		return true
	}

	_, operand := streamOutermostDescendantPath(inst.Select)

	return operand != nil && boundedStreamModeSyntax(inst.Select, operand, use)
}

func (use streamModeUse) resolveMode(name string) string {
	mode := name
	switch mode {
	case modeCurrent:
		mode = use.mode
	case "", modeDefault:
		mode = use.defaultMode
	}

	if mode == modeUnnamed {
		mode = ""
	}

	return mode
}

func streamCrossModeApply(inst *applyTemplatesInst, use streamModeUse, mode string) bool {
	if use.textMode != nil && streamedTextSelection(inst.Select) && use.textMode(mode) {
		return true
	}

	if use.recordMode == nil || len(inst.Params) != 0 {
		return false
	}

	// The default child selection and copied attributes need no navigation
	// outside the completed current record.
	return (inst.Select == nil || streamEnvelopeAttributeSyntax(streamGroupCopySelection(inst.Select))) && use.recordMode(mode)
}

// A mode change may reuse the ordinary dispatcher on text already inside
// the current record, including snapshots that preserve its ancestor metadata.
func streamedTextSelection(expr *xpath.Expression) bool {
	if expr == nil {
		return false
	}

	selection := expr.AST()
	if mapping, ok := selection.(xpath.SimpleMapExpr); ok {
		call, ok := forkFunctionCall(mapping.Right)
		if !ok || !streamTextSnapshot(expr, call) {
			return false
		}

		selection = mapping.Left
	}

	var path xpath.LocationPath

	switch value := selection.(type) {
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

	return ok && test.Kind == xdm.NodeKindText && step.Axis == xpath.AxisChild && len(step.Predicates) == 0
}

func streamTextSnapshot(expr *xpath.Expression, call xpath.FunctionCall) bool {
	name, builtin := expr.StreamingFunction(call)
	if !builtin || name != lexicon.FnSnapshot {
		return false
	}

	if len(call.Args) == 0 {
		return true
	}

	if len(call.Args) != 1 {
		return false
	}

	switch call.Args[0].(type) {
	case xpath.ContextItemExpr, *xpath.ContextItemExpr:
		return true
	default:
		return false
	}
}

func boundedStreamChildSelection(expr *xpath.Expression, use streamModeUse) bool {
	if expr == nil {
		return true
	}

	return streamRecordChildPath(expr.AST()) && boundedStreamModeXPath(expr, use)
}

func streamRecordChildPath(syntax xpath.Expr) bool {
	var path xpath.LocationPath

	switch value := syntax.(type) {
	case xpath.LocationPath:
		path = value
	case *xpath.LocationPath:
		path = *value
	default:
		return false
	}

	if path.Absolute || len(path.Steps) == 0 {
		return false
	}

	switch path.Steps[0].Axis {
	case xpath.AxisChild, xpath.AxisAttribute, xpath.AxisDescendant:
		return true
	default:
		return false
	}
}

func boundedStreamModeElement(inst *literalResultElement, use streamModeUse) bool {
	if len(inst.UseAttrSets) != 0 {
		return false
	}

	for _, attr := range inst.Attrs {
		if !boundedStreamModeAVT(attr.Value, use) {
			return false
		}
	}

	use.constructing = true

	for _, child := range inst.Body {
		if !boundedStreamModeInstruction(child, use) && !boundedStreamElementSequence(child, use) {
			return false
		}
	}

	return true
}

// A literal result element copies children into its own result tree. A
// sequence that may return streamed nodes is only allowed directly inside
// that element, where temporary sequence captures cannot retain those nodes.
func boundedStreamElementSequence(inst instruction, use streamModeUse) bool {
	sequence, ok := inst.(*xslSequenceInst)

	if ok && !sequence.usesXSLT10() && streamTunnelVariable(sequence.Select, use.independentTunnel) {
		return true
	}

	return use.ancestorMetadata && ok && !sequence.usesXSLT10() && sequence.Select != nil &&
		streamRecordSequenceSelection(sequence.Select.AST()) && boundedStreamModeXPath(sequence.Select, use)
}

func streamRecordSequenceSelection(syntax xpath.Expr) bool {
	switch value := syntax.(type) {
	case xpath.IfExpr:
		return streamRecordSequenceSelection(value.Then) && streamRecordSequenceSelection(value.Else)
	case xpath.SequenceExpr:
		return len(value.Items) == 0
	default:
		return streamRecordChildPath(syntax)
	}
}

func boundedStreamModeAVT(value *avt, use streamModeUse) bool {
	if value == nil {
		return true
	}

	for _, part := range value.parts {
		if !boundedStreamModeXPath(part.expr, use) &&
			!(use.ancestorMetadata && streamAncestorPath(part.expr.AST(), true)) &&
			!(use.typedAncestors && streamSchemaAncestorValue(part.expr, part.expr.AST())) {
			return false
		}
	}

	return true
}

func boundedStreamModeXPath(expr *xpath.Expression, use streamModeUse) bool {
	if expr == nil {
		return true
	}

	if streamGroupRecordNavigation(expr, use) {
		return true
	}

	return boundedStreamModeSyntax(expr, expr.AST(), use)
}

func boundedStreamModeSyntax(expr *xpath.Expression, syntax xpath.Expr, use streamModeUse) bool {
	valid := true

	xpath.WalkExpr(syntax, func(e xpath.Expr) bool {
		if !valid {
			return false
		}

		switch v := e.(type) {
		case xpath.VariableExpr:
			valid = use.withVariables
		case xpath.BinaryExpr:
			valid = v.Op != xpath.TokenNodePre && v.Op != xpath.TokenNodeFol &&
				(!use.isolatedIdentity || v.Op != xpath.TokenIs)
		case xpath.UnionExpr, xpath.IntersectExceptExpr:
			// A streamed record and a separately retrieved tree cannot
			// share node identity even when both refer to the same URI.
			valid = !use.isolatedIdentity
		case xpath.NamedFunctionRef, xpath.DynamicFunctionCall, xpath.InlineFunctionExpr,
			xpath.PlaceholderExpr:
			valid = false
		case xpath.MapConstructorExpr, xpath.ArrayConstructorExpr:
			valid = use.grouped
		case xpath.FilterExpr:
			if use.localDispatch {
				valid = boundedStreamModeFilter(expr, v, use)

				return false
			}
		case xpath.RootExpr:
			valid = use.detached
		case xpath.LocationPath:
			valid = boundedStreamModePath(v, use)
		case xpath.FunctionCall:
			valid = boundedStreamModeCall(expr, v, use)
		}

		return valid
	})

	return valid
}

func boundedStreamModeCall(expr *xpath.Expression, call xpath.FunctionCall, use streamModeUse) bool {
	name, builtin := expr.StreamingFunction(call)
	if !builtin {
		return expr.StreamingFunctionName(call).URI == lexicon.NamespaceXSD
	}

	// A complete record preserves the current node's identity within its
	// local focus. The strict streaming path isolates source identities.
	if name == lexicon.FnGenerateID && use.localDispatch && !use.isolatedIdentity && streamContextNodeArgument(call) {
		return true
	}

	return boundedStreamModeFunction(name, use)
}

func streamContextNodeArgument(call xpath.FunctionCall) bool {
	if len(call.Args) == 0 {
		return true
	}

	if len(call.Args) != 1 {
		return false
	}

	switch call.Args[0].(type) {
	case xpath.ContextItemExpr, *xpath.ContextItemExpr:
		return true
	default:
		return false
	}
}

func boundedStreamModeFilter(expr *xpath.Expression, filter xpath.FilterExpr, use streamModeUse) bool {
	if !boundedStreamModeSyntax(expr, filter.Expr, use) {
		return false
	}

	// The ordinary XPath evaluator supplies a complete local population
	// to each predicate, even if the template's outer focus is streamed.
	use.position, use.knownSize = true, true

	for _, predicate := range filter.Predicates {
		if !boundedStreamModeSyntax(expr, predicate, use) {
			return false
		}
	}

	return true
}

func boundedStreamModePath(path xpath.LocationPath, use streamModeUse) bool {
	if use.detached {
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

func boundedStreamModeFunction(name string, use streamModeUse) bool {
	switch name {
	case streamFnHasChildren, "current-dateTime", streamFnCurrentDate, streamFnHead, streamFnRemove, fnNameOutermost, "index-of", streamFnZeroOrOne, streamFnExactlyOne, streamFnReverse, streamFnXMLToJSON, streamFnUnordered, streamFnTrace, streamFnSubsequence, sourceAggregateCount, sourceAggregateExists, sourceAggregateEmpty, lexicon.TypeBoolean, streamFnNot, fnNameString, fnNameStringJoin, lexicon.TypeNumber, fnNameData, "concat",
		"normalize-space", fnNameStringLength, lexicon.FnName, streamFnLocalName, streamFnNodeName, streamFnNamespaceURI, lexicon.ValueTrue, lexicon.ValueFalse,
		"upper-case", "lower-case", "abs", sourceAggregateSum, sourceAggregateMinimum, sourceAggregateMaximum, sourceAggregateAverage, "month-from-date", "year-from-date", "day-from-date", fnNameFormatDate,
		streamFnInsertBefore, streamFnTail, streamFnOneOrMore, streamFnTokenize, "local-name-from-QName", "namespace-uri-from-QName", "ends-with", fnNameRound, "round-half-to-even", lexicon.FnFormatNumber, sourceAggregateDistinct,
		"string-to-codepoints", "codepoints-to-string", "contains", "starts-with", streamSubstring, "substring-before", fnNameSubstringAfter, "matches", "replace",
		lexicon.FnPosition:
		return name != lexicon.FnPosition || use.singleton || use.position
	case lexicon.FnLast:
		return use.singleton || use.knownSize
	case "lang":
		return use.ancestorMetadata
	case lexicon.FnCurrentGroup, lexicon.FnCurrentGroupingKey:
		return use.grouped || use.absentGroup
	case lexicon.FnGenerateID:
		return use.localFork
	case lexicon.FnCopyOf:
		return !use.validatedRecord
	case lexicon.FnCurrent:
		return true
	case nameBaseURI:
		return use.detached || use.validatedRecord && use.ancestorMetadata && use.localDispatch
	case streamFnDocumentURI:
		return use.detached
	default:
		return false
	}
}

func (ec *execContext) applyStreamedRecord(ctx context.Context, plan *sourceStreamPlan, snapshot *tree.Document, resolved string, arguments streamedModeArguments, position, depth int) error {
	var options xdm.ParseOptions
	if configured := ec.inputParseOptions(); configured != nil {
		options = *configured
	}

	node, err := ec.wrapStreamRecordAtDepth(ctx, options, snapshot, depth)
	if err != nil {
		return err
	}

	if err := xpath.Charge(ctx, 1); err != nil {
		return err
	}

	saved := ec.captureExecutionFocus()
	defer ec.restoreExecutionFocus(saved)
	defer ec.pushDeclarationBaseURI(plan.apply.StaticBaseURI)()

	savedMerge := ec.inMergeAction
	defer func() { ec.inMergeAction = savedMerge }()

	order := ec.docOrderCache

	ec.docOrderCache = xpath.NewDocOrderCache()
	defer func() { ec.docOrderCache = order }()

	doc := node.OwnerDocument()
	item := xdm.NodeItem{Node: node}
	ec.setIterateContext(item, position)
	ec.size = 1
	ec.inMergeAction = false

	defer ec.leaveStreamedGroupingContext()()

	if plan.applyProjection {
		doc.SetURL(resolved)

		defer ec.pushTunnelArguments(arguments.tunnel)()

		return ec.applyStreamedProjection(ctx, plan, doc.DocumentElement(), arguments.regular)
	}

	if plan.applyCopy {
		// CopyTree inherits the source document URL from the XDM wrapper.
		doc.SetURL(resolved)

		return ec.execApplyTemplates(ctx, plan.apply, nil)
	}

	defer ec.pushTunnelArguments(arguments.tunnel)()

	return ec.applyTemplates(ctx, node, plan.apply.Mode, arguments.regular)
}

type streamedModeArguments struct {
	regular map[string]xdm.Sequence
	tunnel  map[string]xdm.Sequence
}

func (ec *execContext) applyStreamedProjection(ctx context.Context, plan *sourceStreamPlan, node *xdm.Element, params map[string]xdm.Sequence) error {
	if err := xpath.Charge(ctx, 1); err != nil {
		return err
	}

	leading := plan.path[0]
	if !leading.Descendants || streamStepMatches(leading, tree.Name{Space: node.URI(), Local: node.LocalName()}) {
		copied, err := ec.copyFunctionNode(ctx, node)
		if err != nil {
			return err
		}

		if err := ec.applyTemplatesToSequence(ctx, xdm.ItemSlice{xdm.NodeItem{Node: copied}}, plan.apply.Mode, params); err != nil {
			return err
		}
	}

	if leading.Descendants {
		for child := range xdm.Children(node) {
			if element, ok := child.(*xdm.Element); ok {
				if err := ec.applyStreamedProjection(ctx, plan, element, params); err != nil {
					return err
				}
			}
		}
	}

	return nil
}

// A validated record's implicit variable document must not add entries for its
// temporary nodes to the invocation-wide schema annotation maps. Check the
// whole mode because local apply-templates can enter another rule.
func streamModeConstructsUntypedTemporaries(sheet *Stylesheet, modeDef *modeDef, mode, defaultValidation string) bool {
	if !untypedStreamConstructor("", defaultValidation) ||
		modeDef.OnNoMatch == onNoMatchShallowCopy || modeDef.OnNoMatch == onNoMatchDeepCopy {
		return false
	}

	for _, group := range [][]*template{sheet.modeTemplates[mode], sheet.modeTemplates[modeAll]} {
		for _, rule := range group {
			if streamMapOnlyPattern(rule.Match) {
				continue
			}

			if rule.As != "" || !streamUntypedTemporaryBody(rule.Body, nil) {
				return false
			}
		}
	}

	return true
}

func streamUntypedTemporaryBody(body []instruction, names []string) bool {
	for _, inst := range body {
		if variable, ok := inst.(*variableInst); ok {
			if variable.Select != nil || variable.As != "" || len(variable.Body) == 0 ||
				!streamUntypedTemporaryBody(variable.Body, names) {
				return false
			}

			names = append(names, variable.Name)

			continue
		}

		if !streamUntypedTemporaryInstruction(inst, names) {
			return false
		}
	}

	return true
}

func streamUntypedTemporaryInstruction(inst instruction, names []string) bool {
	switch value := inst.(type) {
	case *literalResultElement:
		return untypedStreamConstructor(value.TypeName, value.Validation) &&
			untypedStreamConstructor("", value.DefaultValidation) && len(value.UseAttrSets) == 0 &&
			streamUntypedTemporaryBody(value.Body, names)
	case *attributeInst:
		return untypedStreamConstructor(value.TypeName, value.Validation) && streamUntypedTemporaryBody(value.Body, names)
	case *valueOfInst:
		return streamUntypedTemporaryBody(value.Body, names)
	case *copyOfInst:
		if !untypedStreamConstructor(value.TypeName, value.Validation) || value.Select == nil || value.CopyAccumulators {
			return false
		}

		variable, ok := value.Select.AST().(xpath.VariableExpr)

		return ok && slices.Contains(names, value.Select.StreamingVariableKey(variable))
	case *textInst, *literalTextInst, *applyTemplatesInst:
		return true
	case *ifInst, *chooseInst, *forEachInst:
		for _, nested := range instructionChildren(value) {
			if !streamUntypedTemporaryBody(nested, names) {
				return false
			}
		}

		return true
	default:
		return false
	}
}

func untypedStreamConstructor(typeName, validation string) bool {
	return typeName == "" && (validation == "" || validation == validationStrip)
}

const streamFnTokenize = "tokenize"
