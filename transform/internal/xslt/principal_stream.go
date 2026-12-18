package xslt

import (
	"context"
	"errors"
	"io"

	"github.com/skarm/xmlsec/internal/nilcheck"
	"github.com/skarm/xmlsec/internal/transform/xdm"
	"github.com/skarm/xmlsec/internal/transform/xpath"
	"github.com/skarm/xmlsec/internal/tree"
)

type documentSelectionPlan struct {
	principal        bool
	path             []tree.RecordStep
	loop             *forEachInst
	conditionalLoop  *streamConditionalLoop
	conditionalApply *streamConditionalApply
	iterate          *iterateInst
	group            *forEachGroupInst
	fork             *streamForkPlan
	groupInput       streamGroupInput
	attribute        *tree.RecordStep
	textNodes        bool
	guardInputErrors bool
	window           streamProjectionWindow
	walkMatches      bool
	requireItems     bool
	filter           *xpath.Expression
	apply            *sourceStreamPlan
}

type documentSelection struct {
	documentSelectionPlan
	reader         io.Reader
	bytes          int64
	inputError     error
	label          string
	owner          *xdm.Document
	started        bool
	completed      bool
	whole          bool
	packageCall    bool
	textProjection *streamOutputPlan
	validateOnly   bool
	entities       bool
	typed          *principalAttributePlan
}

type streamedPrincipalError struct{ cause error }

func (e *streamedPrincipalError) Error() string { return e.cause.Error() }

func (e *streamedPrincipalError) Unwrap() error { return e.cause }

// StreamedPrincipalFailure reports an error raised after a bounded principal read.
func StreamedPrincipalFailure(err error) bool {
	_, streamed := errors.AsType[*streamedPrincipalError](err)

	return streamed
}

// ExecuteStream uses a caller-owned XML reader as the initial match selection.
func (inv Invocation) ExecuteStream(ctx context.Context, input io.Reader, sourceURI string, maxInputBytes int64, strict bool) (*Execution, error) {
	if err := inv.validate(); err != nil {
		return nil, err
	}

	if inv.cfg.kind != invocationTransform || inv.cfg.source != nil || nilcheck.IsNil(input) || maxInputBytes <= 0 {
		return nil, ErrSourceStreamingUnavailable
	}

	ss := inv.cfg.ss

	plan := ss.planPrincipalStream(inv.cfg.mode)
	if strict && plan != nil {
		plan = ss.validatedPrincipalPlan(inv.cfg.mode)
	}

	if plan == nil {
		return nil, ErrSourceStreamingUnavailable
	}

	if err := ss.CheckStreamability(ctx, true); err != nil {
		return nil, err
	}

	plan.reader, plan.bytes, plan.label = input, maxInputBytes, sourceURI

	cfg := inv.toTransformConfig()
	cfg.principalStream = plan
	cfg.globalContextAbsent = cfg.globalContextItem == nil

	// Dispatch starts on a document node with the principal source URI. The
	// shell must never be published as an available document for fn:doc().
	source := newStreamedDocument(sourceURI)

	result, err := inv.execute(ctx, source, cfg)
	if err == nil && !plan.completed {
		return nil, ErrSourceStreamingUnavailable
	}

	if err != nil && plan.completed {
		return nil, &streamedPrincipalError{cause: err}
	}

	return result, err
}

func (ss *Stylesheet) planPrincipalStream(mode string) *documentSelection {
	if ss.processorLanguage() != processorXSLT30 {
		return nil
	}

	if mode == "" || mode == modeDefault {
		mode = ss.defaultMode
	}

	if mode == modeUnnamed {
		mode = ""
	}

	def := ss.modeDefs[mode]
	if def == nil && mode == "" {
		def = ss.modeDefs[modeDefault]
	}

	if len(ss.usedPackages) != 0 {
		return ss.packagePrincipal(mode, def)
	}

	if untypedModeCheck(ss, mode, def) {
		return &documentSelection{whole: true}
	}

	if def == nil || !def.Streamable && !accumulatorMode(def) || def.Typed != "" && def.Typed != "no" {
		return nil
	}

	if def.UseAccumulators != nil && *def.UseAccumulators != "" {
		for accumulator := range modeAccumulatorGrant(ss, def) {
			if !recordAccumulator(accumulator) {
				return nil
			}
		}

		return &documentSelection{whole: true}
	}

	if entities := ss.entityStream(mode); entities != nil {
		return entities
	}

	if projection := ss.outermostValueProjection(mode); projection != nil {
		return &documentSelection{whole: true, textProjection: projection}
	}

	if plan := ss.planPrincipalDocumentRule(ss.principalDocumentRule(mode)); plan != nil {
		return plan
	}

	return &documentSelection{whole: true}
}

func (ss *Stylesheet) planPrincipalDocumentRule(rule *template) *documentSelection {
	if rule == nil || len(rule.Params) != 0 || rule.ContextItemAs != "" || rule.ContextItemUse == ctxItemAbsent {
		return nil
	}

	if len(rule.Body) == 1 {
		if source, ok := rule.Body[0].(*sourceDocumentInst); ok && source.Streamable && source.StreamPlan != nil && independentOutputAVT(source.Href) {
			return &documentSelection{validateOnly: true}
		}
	}

	if plan := planDocumentSelection(rule.Body, true); plan != nil {
		return &documentSelection{documentSelectionPlan: *plan}
	}

	if text := planPrincipalText(rule.Body); text != nil {
		return &documentSelection{whole: true, textProjection: text}
	}

	if output := planStreamOutput(rule.Body); output != nil && output.principalProjection(ss) {
		return &documentSelection{whole: true, textProjection: output}
	}

	if projection := ss.principalFunctionBody(rule.Body); projection != nil {
		return &documentSelection{whole: true, textProjection: &streamOutputPlan{projection: projection}}
	}

	if merge, independent := principalIndependentMergeBody(rule.Body); merge && independent {
		return &documentSelection{validateOnly: true}
	}

	return nil
}

// A merge may use the principal document URI to open independent sources
// without consuming any nodes of the principal input itself.
func principalIndependentMergeBody(body []instruction) (merges, independent bool) {
	for _, step := range body {
		switch v := step.(type) {
		case *literalResultElement:
			if v.usesXSLT10() || len(v.UseAttrSets) != 0 {
				return false, false
			}

			for _, attr := range v.Attrs {
				if !motionlessSourceAVT(attr.Value) {
					return false, false
				}
			}

			nested, ok := principalIndependentMergeBody(v.Body)
			if !ok {
				return false, false
			}

			merges = merges || nested
		case *variableInst:
			if v.usesXSLT10() || v.Select == nil || !motionlessSourceExpression(v.Select) {
				return false, false
			}
		case *mergeInst:
			if !principalIndependentMerge(v) {
				return false, false
			}

			merges = true
		default:
			if !motionlessSourceBody([]instruction{step}) {
				return false, false
			}
		}
	}

	return merges, true
}

func principalIndependentMerge(inst *mergeInst) bool {
	for _, source := range inst.Sources {
		anchor := source.ForEachSource
		if anchor == nil {
			anchor = source.ForEachItem
		}

		if anchor == nil {
			anchor = source.Select
		}

		if anchor == nil || !motionlessSourceExpression(anchor) {
			return false
		}

		for _, key := range source.Keys {
			if !motionlessSourceAVT(key.OrderAVT) || !motionlessSourceAVT(key.DataTypeAVT) ||
				!motionlessSourceAVT(key.CollationAVT) || !motionlessSourceAVT(key.LangAVT) ||
				!motionlessSourceAVT(key.CaseOrderAVT) {
				return false
			}
		}
	}

	return true
}

func planDocumentSelection(body []instruction, principal bool) *documentSelectionPlan {
	plan := &documentSelectionPlan{principal: principal}
	if !plan.planBody(body) || !plan.hasSelection() {
		return nil
	}

	return plan
}

func (ss *Stylesheet) principalDocumentRule(mode string) *template {
	var rule *template

	for _, group := range [][]*template{ss.modeTemplates[mode], ss.modeTemplates[modeAll]} {
		for _, candidate := range group {
			if streamModeOnlyDocument(candidate.Match) {
				if rule != nil {
					return nil
				}

				rule = candidate
			} else if !rootStreamPattern(candidate.Match, true) && !streamNamedAttributePattern(candidate.Match) {
				// Other rules must be known not to match the document.
				return nil
			}
		}
	}

	return rule
}

func (p *documentSelectionPlan) planBody(body []instruction) bool {
	for _, inst := range body {
		if !p.planInstruction(inst) {
			return false
		}
	}

	return true
}

func (p *documentSelectionPlan) planInstruction(inst instruction) bool {
	switch value := inst.(type) {
	case *literalResultElement:
		if value.usesXSLT10() || len(value.UseAttrSets) != 0 {
			return false
		}

		for _, attr := range value.Attrs {
			if !motionlessSourceAVT(attr.Value) {
				return false
			}
		}

		return p.planBody(value.Body)
	case *forEachInst:
		return p.planLoop(value)
	case *iterateInst:
		return p.planIteration(value)
	case *forEachGroupInst:
		return p.planGrouping(value, false)
	case *forkInst:
		group := streamForkGroup(value)

		if group != nil {
			return p.planGrouping(group, true)
		}

		if p.hasSelection() {
			return false
		}

		p.fork = planStreamFork(value, false)

		return p.fork != nil
	case *wherePopulatedInst:
		return p.planWherePopulated(value)
	case *tryCatchInst:
		return p.planTry(value)
	case *applyTemplatesInst:
		return p.planApply(value)
	default:
		return p.planConstructor(inst)
	}
}

func (p *documentSelectionPlan) planWherePopulated(inst *wherePopulatedInst) bool {
	if len(inst.Body) != 1 {
		return false
	}

	loop, ok := inst.Body[0].(*forEachInst)

	// The ordinary where-populated instruction buffers its input sequence.
	// Use a single-position window so that it retains at most one iteration.
	if !ok || !p.planLoop(loop) || p.window.first <= 0 || p.window.last != p.window.first {
		return false
	}

	p.guardInputErrors = true

	return true
}

func (p *documentSelectionPlan) planTry(inst *tryCatchInst) bool {
	hadSelection := p.hasSelection()

	// Malformed source XML is an error of source-document, outside the
	// scope of a catch in its sequence constructor.
	return inst.Select == nil && streamForkCatches(inst.Catches) && p.planBody(inst.Try) &&
		(hadSelection || !p.requiresNonEmptySelection())
}

func (p *documentSelectionPlan) guardsInputErrors() bool {
	loop := p.conditionalLoop

	return p.guardInputErrors || loop != nil && (loop.whenTrue.guardInputErrors || loop.whenFalse.guardInputErrors)
}

func (p *documentSelectionPlan) requiresNonEmptySelection() bool {
	if p.requireItems || p.apply != nil && p.apply.requireItems {
		return true
	}

	if loop := p.conditionalLoop; loop != nil {
		return loop.whenTrue.requireItems || loop.whenFalse.requireItems
	}

	if apply := p.conditionalApply; apply != nil {
		return apply.whenTrue != nil && apply.whenTrue.requireItems || apply.whenFalse != nil && apply.whenFalse.requireItems
	}

	return false
}

func (p *documentSelectionPlan) usesOutermostApply() bool {
	if p.apply != nil && p.apply.applyOutermost {
		return true
	}

	apply := p.conditionalApply

	return apply != nil &&
		(apply.whenTrue != nil && apply.whenTrue.applyOutermost || apply.whenFalse != nil && apply.whenFalse.applyOutermost)
}

func (p *documentSelectionPlan) planConstructor(inst instruction) bool {
	if source, ok := inst.(interface{ usesXSLT10() bool }); ok && source.usesXSLT10() {
		return false
	}

	switch v := inst.(type) {
	case *documentInst:
		return p.planBody(v.Body)
	case *elementInst:
		return len(v.UseAttrSets) == 0 && motionlessSourceAVT(v.Name) &&
			motionlessSourceAVT(v.Namespace) && p.planBody(v.Body)
	case *attributeInst:
		return motionlessSourceAVT(v.Name) && motionlessSourceAVT(v.Namespace) &&
			motionlessSourceAVT(v.Separator) && p.planConstructorContent(v.Select, v.Body)
	case *valueOfInst:
		return p.principal && v.Select != nil && len(v.Body) == 0 && motionlessSourceExpression(v.Select) && motionlessSourceAVT(v.Separator)
	case *commentInst:
		return p.planConstructorContent(v.Select, v.Body)
	case *piInst:
		return motionlessSourceAVT(v.Name) && p.planConstructorContent(v.Select, v.Body)
	case *namespaceInst:
		return motionlessSourceAVT(v.Name) && p.planConstructorContent(v.Select, v.Body)
	default:
		return motionlessSourceBody([]instruction{inst})
	}
}

func (p *documentSelectionPlan) planConstructorContent(expr *xpath.Expression, body []instruction) bool {
	if expr == nil {
		return p.planBody(body)
	}

	return motionlessSourceExpression(expr)
}

func (p *documentSelectionPlan) planApply(value *applyTemplatesInst) bool {
	if p.hasSelection() {
		return false
	}

	if streamAppliesToDocument(value, false) {
		p.apply = &sourceStreamPlan{rootApply: value}

		return true
	}

	if value.Select != nil {
		if conditional, ok := value.Select.AST().(xpath.IfExpr); ok {
			p.conditionalApply = planStreamConditionalApply(value, conditional)
			if p.conditionalApply != nil {
				p.apply = &sourceStreamPlan{apply: value}

				return true
			}
		}
	}

	p.apply = planStreamApplyTemplates(value.Select, value, false)

	return p.apply != nil
}

func (p *documentSelectionPlan) planLoop(loop *forEachInst) bool {
	if p.hasSelection() || loop.usesXSLT10() || len(loop.Sort) != 0 || loop.Select == nil {
		return false
	}

	if !principalRecordBody(loop.Body) {
		return false
	}

	if conditional, ok := loop.Select.AST().(xpath.IfExpr); ok {
		p.conditionalLoop = planStreamConditionalLoop(loop.Select, conditional)
		if p.conditionalLoop == nil {
			return false
		}
	} else if !p.planLoopPath(loop.Select) {
		return false
	}

	p.loop = loop

	return true
}

func (p *documentSelectionPlan) planLoopPath(selectExpr *xpath.Expression) bool {
	if operand := streamNonEmptyOperand(selectExpr, selectExpr.AST()); operand != nil {
		path, ok := selectExpr.StreamingChildPath(operand)
		p.path, p.requireItems = path, ok

		return ok
	}

	if call, ok := forkFunctionCall(selectExpr.AST()); ok {
		if window, supported := streamWindowOptions(selectExpr, call); supported {
			return p.planLoopWindow(selectExpr, call.Args[0], window)
		}
	}

	if call, ok := forkFunctionCall(selectExpr.AST()); ok && len(call.Args) == 1 {
		if name, builtin := selectExpr.StreamingFunction(call); builtin && name == fnNameOutermost {
			path, ok := selectExpr.StreamingCountPath(call.Args[0])
			if ok && (!path[0].Descendants || len(path) == 1) {
				p.path = path

				return true
			}

			return false
		}
	}

	return p.planLoopNodes(selectExpr)
}

func (p *documentSelectionPlan) planLoopWindow(expr *xpath.Expression, syntax xpath.Expr, window streamProjectionWindow) bool {
	operand, err := expr.CompileFragment(syntax)
	if err != nil {
		return false
	}

	if !p.planLoopNodes(operand) && !p.planFirstDescendant(operand, window) {
		return false
	}

	if p.filter != nil {
		return false
	}

	p.window = window

	return true
}

func (p *documentSelectionPlan) planFirstDescendant(operand *xpath.Expression, window streamProjectionWindow) bool {
	if window.first != 1 || window.last != 1 || window.skip != 0 {
		return false
	}

	path, ok := operand.StreamingCountPath(operand.AST())
	if !ok || len(path) != 1 || !path[0].Descendants || path[0].AnyLocal || path[0].Position != 0 {
		return false
	}

	// The first matching start tag is the first element in document order,
	// including when a later match is nested within it.
	p.path = path
	p.guardInputErrors = true

	return true
}

func (p *documentSelectionPlan) planLoopNodes(selectExpr *xpath.Expression) bool {
	if !p.planRecordPath(selectExpr) {
		if path, ok := selectExpr.StreamingTextParentPath(selectExpr.AST()); ok && !path[0].Descendants {
			p.path, p.textNodes = path, true

			return true
		}

		parent, attribute, ok := selectExpr.StreamingAttributeSelection()
		if !ok || !p.planRecordPath(parent) {
			return false
		}

		p.attribute = &attribute
	}

	return true
}

func (p *documentSelectionPlan) hasSelection() bool {
	return p.loop != nil || p.apply != nil || p.iterate != nil || p.group != nil || p.fork != nil
}

func (p *documentSelectionPlan) planRecordPath(expr *xpath.Expression) bool {
	if path, ok := streamChildPath(expr); ok {
		p.path = path

		return true
	}

	if expr == nil {
		return false
	}

	path, filter, ok := expr.StreamingRecordFilter()
	if !ok || !boundedStreamModeXPath(filter, streamModeUse{withVariables: true}) {
		return false
	}

	p.path, p.filter = path, filter

	return true
}

func principalRecordBody(body []instruction) bool {
	use := streamModeUse{withVariables: true, localFork: true, position: true}

	for _, inst := range body {
		switch value := inst.(type) {
		case *variableInst:
			if !principalRecordBinding(value, use) {
				return false
			}
		case *sourceDocumentInst:
			if !value.Streamable || value.StreamPlan == nil || !independentConstructorAVT(value.Href) {
				return false
			}
		default:
			if !boundedStreamModeInstruction(inst, use) {
				return false
			}
		}
	}

	return true
}

func principalRecordBinding(inst *variableInst, use streamModeUse) bool {
	if len(inst.Body) == 0 {
		return principalRecordValue(inst.Select, use)
	}

	return inst.Select == nil && inst.As != "" && boundedStreamModeBody(inst.Body, use)
}

func principalRecordValue(expr *xpath.Expression, use streamModeUse) bool {
	if expr == nil {
		return false
	}

	switch value := expr.AST().(type) {
	case xpath.LiteralExpr, xpath.VariableExpr:
		return true
	case xpath.FunctionCall:
		name, builtin := expr.StreamingFunction(value)

		return builtin && (name == fnNameString || name == fnNameData) && boundedStreamModeXPath(expr, use)
	default:
		return false
	}
}

func (ec *execContext) executeDocumentSelection(ctx context.Context, plan *documentSelection) error {
	if plan.started || ec.nonRollbackTry && plan.usesOutermostApply() {
		return ErrSourceStreamingUnavailable
	}

	plan.started = true

	if plan.conditionalApply != nil {
		return ec.executeStreamConditionalApply(ctx, plan)
	}

	if plan.apply != nil {
		if plan.apply.rootApply != nil {
			return ec.executeDocumentApplySelection(ctx, plan, plan.apply.rootApply, nil)
		}

		if !ec.canApplyStreamedMode(plan.apply) {
			if root := ec.streamedRootSelection(plan.apply, false); root != nil {
				return ec.executeDocumentApplySelection(ctx, plan, plan.apply.apply, root)
			}

			return ErrSourceStreamingUnavailable
		}
	}

	options, input, err := ec.documentSelectionInput(ctx, plan)
	if err != nil {
		return plan.guardSourceInputError(err, plan.guardsInputErrors())
	}

	defer ec.withoutTemplateRule()()

	records := tree.RecordOptions{Limits: options.Limits, MaxInputBytes: plan.bytes, ResolveXMLBase: xdm.BuildURI}

	count, err := ec.readDocumentSelection(ctx, plan, options, input, records)
	if err != nil {
		return err
	}

	if err := xpath.Charge(ctx, count); err != nil {
		return err
	}

	plan.completed = true

	return nil
}

func (ec *execContext) readDocumentSelection(ctx context.Context, plan *documentSelection, options xdm.ParseOptions, input io.Reader, records tree.RecordOptions) (int, error) {
	if plan.validateOnly {
		return readStreamRecords(ctx, options, input, records, []tree.RecordStep{{AnyLocal: true, AnyNamespace: true}}, true, plan.label, nil)
	}

	if plan.fork != nil {
		return 0, ec.readStreamFork(ctx, plan, options, input, records)
	}

	if plan.group != nil {
		return ec.readStreamGroups(ctx, plan, options, input, records)
	}

	if plan.iterate != nil {
		return ec.readStreamIteration(ctx, plan, options, input, records)
	}

	if plan.loop != nil {
		return ec.readDocumentLoop(ctx, plan, options, input, records)
	}

	return ec.readDocumentApplyRecords(ctx, plan, options, input, records)
}

func (ec *execContext) readDocumentApplyRecords(ctx context.Context, plan *documentSelection, options xdm.ParseOptions, input io.Reader, records tree.RecordOptions) (int, error) {
	emitter, ruleErr := ec.sourceRecordEmitter(ctx, plan.apply, options.BaseURI)
	if failure := preserveControlFailure(ctx, ruleErr); failure != nil {
		return 0, failure
	}

	records.StopSelection = func() bool { return ruleErr != nil }

	var emit streamRecordEmitter

	if emitter != nil {
		emit = func(doc *tree.Document) error {
			ruleErr = emitter(doc)

			return preserveControlFailure(ctx, ruleErr)
		}
	}

	records.KeepAncestorChain = ec.streamedModeRecordDepth(plan.apply) > 1

	count, err := readStreamRecords(ctx, options, input, records, plan.apply.path, false, plan.label, emit)
	if err != nil {
		return count, err
	}

	plan.completed = true

	return count, streamSelectionError(ctx, plan.apply.requireItems, count, ruleErr)
}

func (ec *execContext) documentSelectionInput(ctx context.Context, plan *documentSelection) (xdm.ParseOptions, io.Reader, error) {
	var options xdm.ParseOptions
	if configured := ec.inputParseOptions(); configured != nil {
		options = *configured
	}

	options.BaseURI = ec.sourceDoc.URL()
	options = options.WithByteLimit(plan.bytes)

	if !options.AllowDTD {
		return options, plan.reader, nil
	}

	input, hasDTD, err := options.ProbeDTD(ctx, plan.reader)
	if err != nil {
		return options, nil, documentParsingError(plan.label, errors.Join(err, ctx.Err()))
	}

	if hasDTD {
		if !plan.whole || plan.typed != nil || !plan.entities {
			return options, nil, ErrSourceStreamingUnavailable
		}

		source, ok, err := options.ReadEntityProlog(ctx, input, ec.sourceDoc)
		if err != nil {
			return options, nil, documentParsingError(plan.label, err)
		}

		if !ok {
			return options, nil, ErrSourceStreamingUnavailable
		}

		return options, source, nil
	}

	return options, input, nil
}

func newStreamedDocument(uri string) *xdm.Document {
	doc := xdm.NewDefaultDocument()
	doc.SetURL(uri)
	doc.SetProperties(xdm.DocInternal | xdm.DocStreamedShell)

	return doc
}

func (ec *execContext) executeDocumentApplySelection(ctx context.Context, plan *documentSelection, apply *applyTemplatesInst, root *tree.RecordStep) error {
	if root == nil && !ec.canDispatchStreamedDocument(apply, false, false) {
		return ErrSourceStreamingUnavailable
	}

	options, input, err := ec.documentSelectionInput(ctx, plan)
	if err != nil {
		return err
	}

	var dispatch *documentStreamDispatch

	plan.completed, err = ec.withDocumentStream(ctx, options, input, plan.bytes, ec.sourceDoc, plan.label, ec.streamDispatchMode(apply.Mode), nil, nil, false, func() error {
		dispatch = ec.documentStream
		return ec.dispatchStreamedDocument(ctx, apply, root)
	})
	// A surrounding try runs after the dispatcher has drained the source
	// and left scope. Preserve parser failures for activeSourceInputError.
	if dispatch != nil {
		plan.inputError = dispatch.resultInputError
	}

	return err
}

func (ec *execContext) activeDocumentSelection() *documentSelection {
	if selected := ec.selectionStream; selected != nil && selected.owner == ec.contextNode {
		return selected
	}

	if ec.transformConfig != nil && ec.sourceDoc != nil && ec.contextNode == ec.sourceDoc && ec.sourceDoc.HasProperty(xdm.DocStreamedShell) {
		return ec.transformConfig.principalStream
	}

	return nil
}

func (ec *execContext) executePrincipalDocumentMode(ctx context.Context, plan *documentSelection, node xdm.Node, mode string, params map[string]xdm.Sequence) error {
	plan.started = true
	if plan.typed != nil {
		return ec.executeValidatedPrincipal(ctx, plan, node, mode, params)
	}

	if p := plan.textProjection; p != nil {
		options, input, err := ec.documentSelectionInput(ctx, plan)
		if err != nil {
			return err
		}

		var value streamForkValue
		if plan.entities || p.needsChildEvents() {
			value, err = ec.readOutputChildren(ctx, p, options, input, ec.sourceDoc, plan.label)
		} else {
			records := tree.RecordOptions{Limits: options.Limits, MaxInputBytes: plan.bytes, ResolveXMLBase: xdm.BuildURI}

			value, err = ec.readStreamProjectionValue(ctx, options, input, records, ec.sourceDoc, p.projection, plan.label)
			if p.projection.continuation != nil {
				value.continuation = p.projection.continuation
			}
		}

		if err != nil {
			return err
		}

		plan.completed = true

		defer ec.pushStreamConstructorProjection(p.projection, value)()

		return ec.applyTemplates(ctx, node, mode, params)
	}

	if !plan.packageCall && !ec.canDispatchStreamedDocument(&applyTemplatesInst{Mode: mode}, false, false) {
		return ErrSourceStreamingUnavailable
	}

	options, input, err := ec.documentSelectionInput(ctx, plan)
	if err != nil {
		return err
	}

	streamMode := ec.streamDispatchMode(mode)

	var accum *rootStreamAccumulators

	if def := ec.lookupModeDef(streamMode); def != nil && def.UseAccumulators != nil && *def.UseAccumulators != "" {
		state := grantedRootAccumulators(ec.effectiveStylesheet(), modeAccumulatorGrant(ec.effectiveStylesheet(), def))
		accum = &state
	}

	plan.completed, err = ec.withDocumentStream(ctx, options, input, plan.bytes, ec.sourceDoc, plan.label, streamMode, accum, nil, false, func() error {
		ec.documentStream.packageEntry = plan.packageCall
		if err := ec.applyTemplates(ctx, node, mode, params); err != nil {
			return err
		}

		if plan.packageCall && (ec.documentStream.packageEntry || !ec.documentStream.documentConsumed) {
			return ErrSourceStreamingUnavailable
		}

		return nil
	})

	return err
}

func untypedModeCheck(ss *Stylesheet, mode string, def *modeDef) bool {
	return def != nil && def.Typed == "yes" && def.OnNoMatch == onNoMatchShallowCopy && len(ss.modeTemplates[mode])+len(ss.modeTemplates[modeAll])+len(ss.accumulators) == 0
}

type principalGlobalError struct{ error }

func (e *principalGlobalError) Unwrap() error { return e.error }

// PrincipalGlobalFailure identifies the global initialization phase of
// ExecuteStream when the streamed input is unavailable as global focus.
func PrincipalGlobalFailure(err error) bool {
	_, ok := errors.AsType[*principalGlobalError](err)
	return ok
}
