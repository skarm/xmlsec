package xslt

import (
	"context"
	"errors"
	"io"
	"math"

	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/streamio"
	"github.com/skarm/xmlsec/internal/transform/unparsedtext"
	"github.com/skarm/xmlsec/internal/transform/xdm"
	"github.com/skarm/xmlsec/internal/transform/xpath"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/xsd"
)

const (
	sourceAggregateCount  = "count"
	sourceAggregateEmpty  = "empty"
	sourceAggregateExists = "exists"
)

type sourceStreamPlan struct {
	output            *streamOutputPlan
	constructor       *sourceStreamConstructor
	result            *streamResultConstructor
	recordResult      *streamRecordResult
	documentResult    *streamDocumentResult
	copy              *copyOfInst
	shallow           *copyInst
	apply             *applyTemplatesInst
	rootApply         *applyTemplatesInst
	selection         *documentSelectionPlan
	typeTest          *streamedTypeTest
	valueOf           *valueOfInst
	aggregate         string
	projection        string
	path              []tree.RecordStep
	predicates        []xpath.StreamAttributeEquality
	tail              []instruction
	accumulatorSource bool
	applyCopy         bool
	applyProjection   bool
	applyOutermost    bool
	motionless        bool
	textNodes         bool
	requireItems      bool
}

// ErrSourceStreamingUnavailable reports that guarded execution could not use
// the bounded source-document reader.
var ErrSourceStreamingUnavailable = errors.New("xslt: no supported streamed source-document execution")

type sourceStreamRequirementKey struct{}

// SourceStreamRequirement records the actual source execution within this
// invocation, including nested stylesheet function calls.
type SourceStreamRequirement struct {
	completed  bool
	guardMerge bool
}

// RequireSourceStreaming attaches a streaming requirement to an invocation.
func RequireSourceStreaming(ctx context.Context) (context.Context, *SourceStreamRequirement) {
	requirement := &SourceStreamRequirement{}

	return context.WithValue(ctx, sourceStreamRequirementKey{}, requirement), requirement
}

// GuardStreamedResources also rejects materialization by a streamable merge source.
func GuardStreamedResources(ctx context.Context) (context.Context, *SourceStreamRequirement) {
	ctx, requirement := RequireSourceStreaming(ctx)
	requirement.guardMerge = true

	return ctx, requirement
}

// Completed reports whether at least one bounded source read completed.
func (r *SourceStreamRequirement) Completed() bool { return r.completed }

// Check reports when an invocation did not reach a supported source.
func (r *SourceStreamRequirement) Check(err error) error {
	if r.completed || err != nil {
		return err
	}

	return ErrSourceStreamingUnavailable
}

func sourceStreamingRequirement(ctx context.Context) *SourceStreamRequirement {
	r, _ := ctx.Value(sourceStreamRequirementKey{}).(*SourceStreamRequirement)

	return r
}

func markCompletedSourceStream(ctx context.Context) {
	if requirement := sourceStreamingRequirement(ctx); requirement != nil {
		requirement.completed = true
	}
}

// A source plan either inspects element start tags or grounds one selected
// subtree. The normal processor remains available for other constructors,
// including full-document validation and accumulator-dependent sources.
func planSourceStream(inst *sourceDocumentInst) *sourceStreamPlan {
	if plan := planSpecializedSourceStream(inst); plan != nil {
		return plan
	}

	if accumulatorSource(inst) {
		return &sourceStreamPlan{accumulatorSource: true}
	}

	if len(inst.UseAccumulators) == 0 {
		if plan := planDocumentSelection(inst.Body, false); plan != nil {
			if output := planStreamOutput(inst.Body); output != nil && output.defaultApply {
				return &sourceStreamPlan{selection: plan, output: output}
			}

			return &sourceStreamPlan{selection: plan}
		}

		if plan := planGroupedSourceLoop(inst.Body); plan != nil {
			return &sourceStreamPlan{selection: plan}
		}

		if output := planStreamOutput(inst.Body); output != nil {
			return &sourceStreamPlan{output: output}
		}
	}

	return nil
}

func planGroupedSourceLoop(body []instruction) *documentSelectionPlan {
	if len(body) != 1 {
		return nil
	}

	loop, ok := body[0].(*forEachInst)
	if !ok || loop.usesXSLT10() || len(loop.Sort) != 0 || loop.Select == nil || !principalRecordBody(loop.Body) {
		return nil
	}

	path, filter, ok := loop.Select.StreamingGroupedRecordFilter()
	if !ok || !boundedStreamModeXPath(filter, streamModeUse{grouped: true, withVariables: true}) {
		return nil
	}

	return &documentSelectionPlan{path: path, filter: filter, loop: loop, walkMatches: path[0].Descendants}
}

func planSpecializedSourceStream(inst *sourceDocumentInst) *sourceStreamPlan {
	if plan := planStreamResultConstructor(inst); plan != nil {
		return plan
	}

	if plan := planStreamRecordResult(inst); plan != nil {
		return plan
	}

	if plan := planStreamDocumentResult(inst); plan != nil {
		return plan
	}

	if plan := planDirectStreamOutput(inst); plan != nil {
		return plan
	}

	if plan := planSourceStreamConstructor(inst); plan != nil {
		return plan
	}

	if len(inst.Body) == 1 {
		if apply, ok := inst.Body[0].(*applyTemplatesInst); ok && streamAppliesToDocument(apply, true) {
			return &sourceStreamPlan{rootApply: apply}
		}
	}

	if len(inst.UseAccumulators) != 0 || inst.Validation == validationLax {
		return nil
	}

	if len(inst.Body) == 0 {
		return &sourceStreamPlan{path: []tree.RecordStep{{AnyLocal: true, AnyNamespace: true}}}
	}

	if motionlessSourceBody(inst.Body) {
		return &sourceStreamPlan{path: []tree.RecordStep{{AnyLocal: true, AnyNamespace: true}}, motionless: true}
	}

	if len(inst.Body) != 1 {
		if first, ok := inst.Body[0].(*copyOfInst); ok && motionlessSourceBody(inst.Body[1:]) {
			if plan := planStreamCopy(first.Select, first); plan != nil {
				plan.tail = inst.Body[1:]
				return plan
			}
		}

		return nil
	}

	switch body := inst.Body[0].(type) {
	case *applyTemplatesInst:
		return planStreamApplyTemplates(body.Select, body, false)
	case *forEachInst:
		return planStreamForEach(body)
	case *valueOfInst:
		if body.Separator == nil && len(body.Body) == 0 {
			if plan := planStreamAggregate(body.Select); plan != nil {
				plan.valueOf = body

				return plan
			}
		}
	}

	return nil
}

// Prefer direct emission when the instruction has no enclosing constructor.
func planDirectStreamOutput(inst *sourceDocumentInst) *sourceStreamPlan {
	if len(inst.Body) != 1 || len(inst.UseAccumulators) != 0 || inst.Validation == validationLax {
		return nil
	}

	switch body := inst.Body[0].(type) {
	case *copyOfInst:
		return planStreamCopy(body.Select, body)
	case *valueOfInst:
		if body.Separator == nil && len(body.Body) == 0 {
			// A type test may select the schema-aware record path. Keep that
			// plan ahead of the generic untyped constructor projection.
			if plan := planStreamAggregate(body.Select); plan != nil && plan.typeTest != nil {
				plan.valueOf = body

				return plan
			}
		}
	case *xslSequenceInst:
		if plan := planStreamAtomicProjection(body.Select); plan != nil {
			return plan
		}

		return planStreamAggregate(body.Select)
	}

	return nil
}

func planStreamForEach(loop *forEachInst) *sourceStreamPlan {
	if len(loop.Body) != 1 || len(loop.Sort) != 0 {
		return nil
	}

	switch inst := loop.Body[0].(type) {
	case *copyOfInst:
		if inst.Select != nil && inst.Select.String() == "." {
			return planStreamCopy(loop.Select, inst)
		}
	case *applyTemplatesInst:
		return planStreamApplyTemplates(loop.Select, inst, true)
	case *copyInst:
		if inst.Select == nil && len(inst.Body) == 0 && len(inst.UseAttrSets) == 0 && inst.CopyNamespacesAVT == nil && inst.InheritNamespacesAVT == nil {
			if path, ok := streamChildPath(loop.Select); ok {
				return &sourceStreamPlan{path: path, shallow: inst}
			}
		}
	}

	return nil
}

func motionlessSourceBody(body []instruction) bool {
	for _, inst := range body {
		switch value := inst.(type) {
		case *literalResultElement:
			if len(value.UseAttrSets) != 0 || !motionlessSourceBody(value.Body) {
				return false
			}

			for _, attr := range value.Attrs {
				if !motionlessSourceAVT(attr.Value) {
					return false
				}
			}
		case *literalTextInst:
			if !motionlessSourceAVT(value.TVT) {
				return false
			}
		case *textInst:
			if !motionlessSourceAVT(value.TVT) {
				return false
			}
		default:
			return false
		}
	}

	return true
}

func motionlessSourceAVT(template *avt) bool {
	if template == nil {
		return true
	}

	for _, part := range template.parts {
		if part.expr != nil && !motionlessSourceExpression(part.expr) {
			return false
		}
	}

	return true
}

func motionlessSourceExpression(expr *xpath.Expression) bool {
	switch value := expr.AST().(type) {
	case xpath.LiteralExpr, xpath.VariableExpr:
		return true
	case xpath.FunctionCall:
		name, builtin := expr.StreamingFunction(value)
		if !builtin {
			return false
		}

		switch name {
		case lexicon.FnPosition, lexicon.FnLast, lexicon.ValueTrue, lexicon.ValueFalse:
			return len(value.Args) == 0
		case "base-uri", "document-uri":
			if len(value.Args) == 1 {
				_, contextItem := value.Args[0].(xpath.ContextItemExpr)
				return contextItem
			}

			return name == "base-uri" && len(value.Args) == 0
		}
	case xpath.InstanceOfExpr:
		_, contextItem := value.Expr.(xpath.ContextItemExpr)
		documentTest, documentNode := value.Type.ItemTest.(xdm.DocumentTest)

		return contextItem && documentNode && documentTest.Inner == nil
	}

	return false
}

func planStreamCopy(selectExpr *xpath.Expression, inst *copyOfInst) *sourceStreamPlan {
	if selectExpr == nil || inst.CopyNamespacesAVT != nil || inst.CopyAccumulators {
		return nil
	}

	path, predicates, ok := selectExpr.StreamingFilteredChildPath(selectExpr.AST())
	if !ok {
		return nil
	}

	return &sourceStreamPlan{path: path, predicates: predicates, copy: inst}
}

func streamChildPath(selectExpr *xpath.Expression) ([]tree.RecordStep, bool) {
	if selectExpr == nil {
		return nil, false
	}

	return selectExpr.StreamingChildPath(selectExpr.AST())
}

func planStreamAggregate(selectExpr *xpath.Expression) *sourceStreamPlan {
	if selectExpr == nil {
		return nil
	}

	expression := selectExpr.AST()

	if instance, ok := expression.(xpath.InstanceOfExpr); ok {
		return planStreamInstanceOf(selectExpr, instance)
	}

	call, ok := expression.(xpath.FunctionCall)
	if !ok || len(call.Args) != 1 {
		return nil
	}

	name, builtin := selectExpr.StreamingFunction(call)
	if !builtin || name != sourceAggregateCount && name != sourceAggregateExists && name != sourceAggregateEmpty {
		return nil
	}

	path, ok := selectExpr.StreamingCountPath(call.Args[0])
	if ok {
		return &sourceStreamPlan{path: path, aggregate: name}
	}

	if path, ok := selectExpr.StreamingTextParentPath(call.Args[0]); ok {
		return &sourceStreamPlan{path: path, aggregate: name, textNodes: true}
	}

	if path, predicates, ok := selectExpr.StreamingFilteredCountPath(call.Args[0]); ok {
		return &sourceStreamPlan{path: path, predicates: predicates, aggregate: name}
	}

	return nil
}

func (ec *execContext) canExecuteSourceStream(ctx context.Context, inst *sourceDocumentInst, resolvedURI, fragment string) bool {
	validation := ec.effectiveValidation(inst.Validation)
	if !ec.canStartSourceStream(ctx, inst, resolvedURI, fragment, validation) {
		return false
	}

	requiresValidation := validation == validationStrict || inst.TypeName != ""

	if inst.StreamPlan.accumulatorSource {
		return sourceStreamingRequirement(ctx) != nil && !requiresValidation && !ec.nonRollbackTry && ec.canStreamAccumulatorSource(inst)
	}

	if output := inst.StreamPlan.output; output != nil {
		return ec.canExecuteSourceStreamOutput(ctx, inst, output, validation)
	}

	if inst.StreamPlan.selection != nil {
		return sourceStreamingRequirement(ctx) != nil && !requiresValidation
	}

	if inst.StreamPlan.result != nil || inst.StreamPlan.recordResult != nil || inst.StreamPlan.documentResult != nil {
		return ec.canExecuteStreamResult(ctx, inst, validation)
	}

	if inst.StreamPlan.constructor != nil {
		return !requiresValidation && ec.canExecuteStreamConstructor(inst, resolvedURI)
	}

	if inst.StreamPlan.rootApply != nil {
		return ec.canDispatchSourceStream(ctx, inst, validation)
	}

	if inst.StreamPlan.apply != nil {
		return !requiresValidation && (ec.canApplyStreamedMode(inst.StreamPlan) ||
			sourceStreamingRequirement(ctx) != nil && len(inst.UseAccumulators) == 0 && ec.streamedRootSelection(inst.StreamPlan, true) != nil)
	}

	if inst.StreamPlan.projection != "" {
		if len(ec.effectiveStripSpace()) != 0 {
			return false
		}

		if requiresValidation {
			return inst.StreamPlan.projection == xdm.TypeUntypedAtomic && ec.canValidateSourceStream(ctx, inst)
		}

		return true
	}

	if requiresValidation {
		return ec.canValidateSourceStream(ctx, inst)
	}

	return true
}

func (ec *execContext) canExecuteSourceStreamOutput(ctx context.Context, inst *sourceDocumentInst, output *streamOutputPlan, validation string) bool {
	if !output.supportsTrace(ec.traceWriter) {
		return false
	}

	return sourceStreamingRequirement(ctx) != nil && validation != validationStrict && inst.TypeName == "" &&
		!ec.nonRollbackTry && len(ec.effectiveAccumulators()) == 0 && (len(ec.stylesheet.usedPackages) == 0 || output.absorbing != nil && output.projection.whenTrue.mapRight != nil) &&
		output.streamableAttributes(ec.stylesheet)
}

func (ec *execContext) canDispatchSourceStream(ctx context.Context, inst *sourceDocumentInst, validation string) bool {
	if sourceStreamingRequirement(ctx) == nil || inst.TypeName != "" {
		return false
	}

	apply := inst.StreamPlan.rootApply
	if validation == validationStrict {
		return !ec.nonRollbackTry && len(inst.UseAccumulators) == 0 && ec.canDispatchStreamedDocument(apply, true, true)
	}

	return ec.canApplyStreamedRootMode(inst, apply) ||
		len(inst.UseAccumulators) == 0 && ec.canDispatchStreamedDocument(apply, false, true)
}

func (ec *execContext) canStartSourceStream(ctx context.Context, inst *sourceDocumentInst, uri, fragment, validation string) bool {
	plan := inst.StreamPlan
	if plan == nil || fragment != "" || validation == validationLax {
		return false
	}

	// A parse failure must not make an enclosing non-rollback try observe
	// output that the source constructor could not have produced.
	return ec.canPublishStreamedSelection(plan) &&
		(!plan.usesOutermostApply() || ec.canOpenOutermostStream(ctx, inst, uri))
}

func (ec *execContext) canOpenOutermostStream(ctx context.Context, inst *sourceDocumentInst, uri string) bool {
	if sourceStreamingRequirement(ctx) == nil || ec.docCache[ec.docCacheKey(uri)] != nil {
		return false
	}

	key := ec.accumulatorResourceKey(uri, inst.UseAccumulators, false, false)

	return ec.accumulatorResourceDocs[key] == nil
}

func (p *sourceStreamPlan) usesOutermostApply() bool {
	return p.applyOutermost || p.selection != nil && p.selection.usesOutermostApply()
}

func (ec *execContext) canPublishStreamedSelection(plan *sourceStreamPlan) bool {
	if !ec.nonRollbackTry {
		return true
	}

	return !plan.requireItems && !plan.usesOutermostApply() &&
		(plan.selection == nil || !plan.selection.requiresNonEmptySelection() && !plan.selection.guardsInputErrors())
}

func (ec *execContext) canValidateSourceStream(ctx context.Context, inst *sourceDocumentInst) bool {
	if sourceStreamingRequirement(ctx) == nil {
		return false
	}

	plan := inst.StreamPlan
	if plan.typeTest != nil {
		return plan.typeTest.attribute == nil && len(plan.path) == 1 && plan.path[0].Descendants
	}

	return len(plan.predicates) == 0 && len(plan.tail) == 0 && ec.planStreamValidation(inst) != nil
}

func (ec *execContext) executeSourceStream(ctx context.Context, inst *sourceDocumentInst, path []tree.RecordStep, original, resolved string) error {
	reader, err := ec.retrieveDocumentReader(ctx, resolved)
	if err != nil {
		if _, hostFailure := errors.AsType[*unparsedtext.ResourceAccessError](err); hostFailure {
			return err
		}

		return dynamicErrorCause(lexicon.ErrFODC0002, err, "xsl:source-document cannot load %q: %v", original, err)
	}

	options, input := ec.sourceStreamInput(ctx, reader, resolved)
	if options.AllowDTD {
		replay, hasDTD, err := options.ProbeDTD(ctx, input)
		if err != nil {
			return documentParsingError(original, errors.Join(err, reader.Close(), ctx.Err()))
		}

		if hasDTD {
			return ec.handleSourceStreamDTD(ctx, inst, options, replay, reader, original, resolved)
		}

		input = replay
	}

	invocationPlan := *inst.StreamPlan
	invocationPlan.path = path
	plan := &invocationPlan

	defer ec.withoutTemplateRule()()

	if plan.accumulatorSource {
		return ec.executeAccumulatorSource(ctx, inst, options, input, reader, original, resolved)
	}

	if plan.output != nil {
		return ec.executeStreamOutput(ctx, inst, options, input, reader, original, resolved)
	}

	if plan.selection != nil {
		return ec.executeSourceDocumentSelection(ctx, inst, options, input, reader, original, resolved)
	}

	if plan.documentResult != nil {
		return ec.executeStreamDocumentResult(ctx, plan.documentResult, options, input, reader, original, resolved)
	}

	if plan.recordResult != nil {
		return ec.executeStreamRecordResult(ctx, plan.recordResult, options, input, reader, original, resolved)
	}

	if plan.result != nil {
		return ec.executeStreamResultConstructor(ctx, plan.result, options, input, reader, original, resolved)
	}

	if plan.constructor != nil {
		return ec.executeStreamConstructor(ctx, inst, plan, options, input, reader, original, resolved)
	}

	if plan.rootApply != nil {
		validated := ec.effectiveValidation(inst.Validation) == validationStrict
		if !validated && ec.canApplyStreamedRootMode(inst, plan.rootApply) {
			return ec.executeStreamedRootMode(ctx, inst, plan.rootApply, options, input, reader, original, resolved)
		}

		return ec.executeDocumentStreamMode(ctx, plan.rootApply, nil, options, input, reader, original, resolved, validated)
	}

	if plan.apply != nil && !ec.canApplyStreamedMode(plan) {
		root := ec.streamedRootSelection(plan, true)

		return ec.executeDocumentStreamMode(ctx, plan.apply, root, options, input, reader, original, resolved, false)
	}

	if plan.typeTest != nil && (inst.TypeName != "" || ec.effectiveValidation(inst.Validation) == validationStrict) {
		return ec.executeSchemaInstanceStream(ctx, inst, options, input, reader, original)
	}

	if validation := ec.planStreamValidation(inst); validation != nil {
		return ec.executeValidatedSourceStream(ctx, plan, validation, options, input, reader, original)
	}

	return ec.executeStreamRecordPlan(ctx, inst, plan, options, input, reader, original, resolved)
}

func (ec *execContext) handleSourceStreamDTD(ctx context.Context, inst *sourceDocumentInst, options xdm.ParseOptions, input io.Reader, reader io.Closer, original, resolved string) error {
	if sourceStreamingRequirement(ctx) != nil {
		if err := errors.Join(reader.Close(), ctx.Err()); err != nil {
			return documentParsingError(original, err)
		}

		return ErrSourceStreamingUnavailable
	}

	return ec.executeStreamSourceWithDTD(ctx, inst, options, input, reader, original, resolved)
}

type streamRecordEmitter func(*tree.Document) error

func (ec *execContext) sourceRecordEmitter(ctx context.Context, plan *sourceStreamPlan, resolved string) (streamRecordEmitter, error) {
	switch {
	case plan.copy != nil:
		return func(doc *tree.Document) error {
			return ec.copyStreamedElement(ctx, plan.copy, doc)
		}, nil
	case plan.shallow != nil:
		return func(doc *tree.Document) error {
			return ec.shallowCopyStreamedElement(ctx, plan.shallow, doc)
		}, nil
	case plan.apply != nil:
		var arguments streamedModeArguments

		if len(plan.apply.Params) != 0 {
			var err error

			arguments.regular, arguments.tunnel, err = ec.evaluateTemplateArguments(ctx, plan.apply.Params)
			if err != nil {
				return nil, err
			}
		}

		position := 0
		depth := ec.streamedModeRecordDepth(plan)

		return func(doc *tree.Document) error {
			position++

			return ec.applyStreamedRecord(ctx, plan, doc, resolved, arguments, position, depth)
		}, nil
	case plan.projection != "":
		return func(doc *tree.Document) error {
			return ec.projectStreamedAtomics(ctx, plan, doc.Root())
		}, nil
	default:
		return nil, nil
	}
}

func (ec *execContext) executeStreamRecordPlan(ctx context.Context, inst *sourceDocumentInst, plan *sourceStreamPlan, options xdm.ParseOptions, input io.Reader, reader io.Closer, original, resolved string) error {
	emitter, processingErr := ec.sourceRecordEmitter(ctx, plan, resolved)
	if failure := preserveControlFailure(ctx, processingErr); failure != nil {
		return errors.Join(failure, reader.Close())
	}

	var attributes int

	if plan.typeTest != nil && plan.typeTest.attribute != nil {
		emitter = func(doc *tree.Document) error {
			list := doc.Root().Attributes()
			for _, attribute := range list {
				if streamStepMatches(*plan.typeTest.attribute, attribute.Name) {
					attributes++
				}
			}

			return xpath.Charge(ctx, len(list))
		}
	}

	var emit streamRecordEmitter

	if emitter != nil {
		emit = func(doc *tree.Document) error {
			processingErr = emitter(doc)

			return preserveControlFailure(ctx, processingErr)
		}
	}

	records := tree.RecordOptions{
		Limits: options.Limits, MaxInputBytes: int64(options.Limits.MaxBytes), ResolveXMLBase: xdm.BuildURI,
		StopSelection: func() bool { return processingErr != nil },
	}
	count, err := ec.readStreamSelection(ctx, options, input, records, plan, emit)

	err = errors.Join(err, reader.Close(), ctx.Err())
	if err != nil {
		if failure := preserveControlFailure(ctx, err); failure != nil {
			return failure
		}

		return documentParsingError(original, err)
	}

	markCompletedSourceStream(ctx)

	if err := streamSelectionError(ctx, plan.requireItems, count, processingErr); err != nil {
		return err
	}

	if err := xpath.Charge(ctx, count); err != nil {
		return err
	}

	return ec.finishStreamRecordPlan(ctx, inst, plan, count, attributes, original, resolved)
}

func streamSelectionError(ctx context.Context, requireItems bool, count int, deferred error) error {
	if deferred == nil && requireItems && count == 0 {
		return streamNonEmptyError(ctx)
	}

	return deferred
}

func (ec *execContext) finishStreamRecordPlan(ctx context.Context, inst *sourceDocumentInst, plan *sourceStreamPlan, count, attributes int, original, resolved string) error {
	if plan.motionless || len(plan.tail) != 0 {
		doc := xdm.NewDefaultDocument()
		doc.SetURL(resolved)

		if !plan.motionless {
			remainder := *inst
			remainder.Body = plan.tail

			return ec.executeSourceDocumentBody(ctx, &remainder, doc, original, "")
		}

		return ec.executeSourceDocumentBody(ctx, inst, doc, original, "")
	}

	if plan.typeTest != nil {
		if plan.typeTest.attribute != nil {
			return ec.writeStreamTypeTest(ctx, plan, attributes, true)
		}

		typ := plan.typeTest.typ
		untyped := typ.Space == xsd.Namespace && (typ.Local == "untyped" || typ.Local == lexicon.TypeAnyType)

		return ec.writeStreamTypeTest(ctx, plan, count, typ.Local == "" || untyped)
	}

	return ec.writeStreamAggregate(ctx, plan, count)
}

func (ec *execContext) readStreamSelection(ctx context.Context, options xdm.ParseOptions, input io.Reader, records tree.RecordOptions, plan *sourceStreamPlan, emit func(*tree.Document) error) (int, error) {
	if plan.textNodes {
		return options.CountSelectedText(ctx, input, records, plan.path, func(name tree.Name, preserve, whitespace bool) bool {
			return !whitespace || preserve || !ec.isExpandedNameStripped(name.Local, name.Space)
		})
	}

	shallow := plan.shallow != nil || plan.typeTest != nil && plan.typeTest.attribute != nil
	records.OmitAncestorContext = plan.projection != "" || plan.typeTest != nil && plan.typeTest.attribute != nil
	records.KeepAncestorChain = plan.apply != nil && ec.streamedModeRecordDepth(plan) > 1

	return options.ReadSelectedRecords(ctx, input, records, plan.path, shallow, emit)
}

func (ec *execContext) sourceStreamInput(ctx context.Context, reader io.Reader, resolved string) (xdm.ParseOptions, io.Reader) {
	options := xdm.ParseOptions{}
	if configured := ec.inputParseOptions(); configured != nil {
		options = *configured
	}

	options.BaseURI = resolved

	limit := resolveResourceLimit(ec.resourceLimit())
	if limit < 0 {
		limit = math.MaxInt64
	}

	options = options.WithByteLimit(limit)
	input := &streamio.Reader{Context: ctx, Source: reader, Limit: limit, LimitError: ErrResourceTooLarge}

	return options, input
}

func (ec *execContext) executeStreamSourceWithDTD(ctx context.Context, inst *sourceDocumentInst, options xdm.ParseOptions, input io.Reader, closer io.Closer, original, resolved string) error {
	doc, err := options.ParseReader(ctx, input)
	if err := errors.Join(err, closer.Close(), ctx.Err()); err != nil {
		return documentParsingError(original, err)
	}

	if err := ec.prepareSourceDocument(ctx, inst, doc); err != nil {
		return err
	}

	cacheKey := ec.accumulatorResourceKey(resolved, inst.UseAccumulators, false, false)
	if ec.effectiveStylesheet().schemaAware {
		cacheKey = cacheKey.withValidation(ec.effectiveValidation(inst.Validation), inst.TypeName)
	}

	ec.storeAccumulatorResource(cacheKey, doc, inst.UseAccumulators)

	return ec.executeSourceDocumentBody(ctx, inst, doc, original, "")
}

func (ec *execContext) copyStreamedElement(ctx context.Context, inst *copyOfInst, snapshot *tree.Document) error {
	if options := ec.inputParseOptions(); options != nil && options.BeforeWrap != nil {
		if err := options.BeforeWrap(ctx, snapshot); err != nil {
			return err
		}
	}

	doc, err := xdm.WrapDocument(ctx, snapshot)
	if err != nil {
		return err
	}

	if len(ec.effectiveStripSpace()) != 0 {
		root := doc.DocumentElement()
		preserve := childXMLSpacePreserve(root, tree.RecordParentPreservesSpace(snapshot))

		ec.stripWhitespaceWithSpace(root, preserve, nil)
	}

	return ec.copyStreamedDocument(ctx, inst, doc)
}

func (ec *execContext) shallowCopyStreamedElement(ctx context.Context, inst *copyInst, snapshot *tree.Document) error {
	doc, err := xdm.WrapDocument(ctx, snapshot)
	if err != nil {
		return err
	}
	defer ec.pushDeclarationBaseURI(inst.StaticBaseURI)()

	return ec.execCopySelectedNode(ctx, inst, doc.DocumentElement(), copyNodeOpts{
		baseURI: inst.StaticBaseURI, copyNamespaces: inst.CopyNamespaces, inheritNamespaces: inst.InheritNamespaces,
	})
}

func (ec *execContext) copyStreamedDocument(ctx context.Context, inst *copyOfInst, doc *xdm.Document) error {
	defer ec.pushDeclarationBaseURI(inst.StaticBaseURI)()

	if err := xpath.Charge(ctx, 1); err != nil {
		return err
	}

	ec.currentOutput().prevWasAtomic = false

	return ec.execCopyOfNode(ctx, inst, doc.DocumentElement(), inst.CopyNamespaces, ec.effectiveValidation(inst.Validation))
}

func (ec *execContext) writeStreamAggregate(ctx context.Context, plan *sourceStreamPlan, count int) error {
	var item xdm.AtomicValue

	switch plan.aggregate {
	case sourceAggregateCount:
		item = xdm.AtomicValue{TypeName: xdm.TypeInteger, Value: int64(count)}
	case sourceAggregateExists:
		item = xdm.AtomicValue{TypeName: xdm.TypeBoolean, Value: count != 0}
	case sourceAggregateEmpty:
		item = xdm.AtomicValue{TypeName: xdm.TypeBoolean, Value: count == 0}
	default:
		return nil
	}

	return ec.writeStreamAtomic(ctx, plan, item)
}

func (ec *execContext) writeStreamAtomic(ctx context.Context, plan *sourceStreamPlan, item xdm.AtomicValue) error {
	sequence := xdm.ItemSlice{item}
	if plan.valueOf != nil {
		value, err := stringifySimpleContent(ctx, sequence, " ")
		if err != nil {
			return err
		}

		return ec.writeConstructedText(value, plan.valueOf.DisableOutputEscaping && ec.temporaryOutputDepth == 0)
	}

	return ec.writeXSLSequence(sequence)
}

func (ec *execContext) executeSourceDocumentSelection(ctx context.Context, inst *sourceDocumentInst, options xdm.ParseOptions, input io.Reader, reader io.Closer, original, resolved string) error {
	doc := newStreamedDocument(resolved)

	saved := ec.selectionStream
	stream := &documentSelection{
		documentSelectionPlan: *inst.StreamPlan.selection, reader: input, bytes: int64(options.Limits.MaxBytes), label: original, owner: doc,
	}

	ec.selectionStream = stream
	defer func() { ec.selectionStream = saved }()

	err := ec.executeSourceDocumentBody(ctx, inst, doc, original, "")
	if stream.completed {
		markCompletedSourceStream(ctx)
	}

	if err = errors.Join(err, reader.Close(), ctx.Err()); err != nil {
		return err
	}

	if !stream.completed {
		return ErrSourceStreamingUnavailable
	}

	return nil
}
