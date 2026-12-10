package xslt

import (
	"context"
	"errors"
	"io"
	"math"

	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/streamio"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/transform/internal/xdm"
	"github.com/skarm/xmlsec/transform/internal/xpath"
	"github.com/skarm/xmlsec/xsd"
)

const (
	sourceAggregateCount  = "count"
	sourceAggregateEmpty  = "empty"
	sourceAggregateExists = "exists"
)

type sourceStreamPlan struct {
	path       []tree.RecordStep
	copy       *copyOfInst
	shallow    *copyInst
	apply      *applyTemplatesInst
	applyCopy  bool
	typeTest   *streamedTypeTest
	aggregate  string
	valueOf    *valueOfInst
	motionless bool
	textNodes  bool
}

// ErrSourceStreamingUnavailable reports that guarded execution could not use
// the bounded source-document reader.
var ErrSourceStreamingUnavailable = errors.New("xslt: no supported streamed source-document execution")

type sourceStreamRequirementKey struct{}

// SourceStreamRequirement records the actual source execution within this
// invocation, including nested stylesheet function calls.
type SourceStreamRequirement struct{ completed bool }

// RequireSourceStreaming attaches a streaming requirement to an invocation.
func RequireSourceStreaming(ctx context.Context) (context.Context, *SourceStreamRequirement) {
	requirement := &SourceStreamRequirement{}

	return context.WithValue(ctx, sourceStreamRequirementKey{}, requirement), requirement
}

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
		return nil
	}

	switch body := inst.Body[0].(type) {
	case *copyOfInst:
		return planStreamCopy(body.Select, body)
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
	case *xslSequenceInst:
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
	parsed, err := xpath.Parse(expr.String())
	if err != nil {
		return false
	}

	switch value := parsed.(type) {
	case xpath.LiteralExpr:
		return true
	case xpath.FunctionCall:
		name, builtin := expr.StreamingFunction(value)
		if !builtin {
			return false
		}

		switch name {
		case "position", "last", "true", "false":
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

	path, ok := streamChildPath(selectExpr)
	if !ok {
		return nil
	}

	return &sourceStreamPlan{path: path, copy: inst}
}

func streamChildPath(selectExpr *xpath.Expression) ([]tree.RecordStep, bool) {
	if selectExpr == nil {
		return nil, false
	}

	expression, err := xpath.Parse(selectExpr.String())
	if err != nil {
		return nil, false
	}

	return selectExpr.StreamingChildPath(expression)
}

func planStreamAggregate(selectExpr *xpath.Expression) *sourceStreamPlan {
	if selectExpr == nil {
		return nil
	}

	expression, err := xpath.Parse(selectExpr.String())
	if err != nil {
		return nil
	}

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

	return nil
}

func (ec *execContext) canExecuteSourceStream(ctx context.Context, inst *sourceDocumentInst, fragment string) bool {
	validation := ec.effectiveValidation(inst.Validation)
	if inst.StreamPlan == nil || fragment != "" || validation == validationLax {
		return false
	}

	if inst.StreamPlan.apply != nil {
		return validation != validationStrict && inst.TypeName == "" && ec.canApplyStreamedMode(inst.StreamPlan)
	}

	if inst.StreamPlan.typeTest != nil && (validation == validationStrict || inst.TypeName != "") {
		path := inst.StreamPlan.path

		return sourceStreamingRequirement(ctx) != nil && len(path) == 1 && path[0].Descendants
	}

	if validation == validationStrict || inst.TypeName != "" {
		return sourceStreamingRequirement(ctx) != nil && ec.planStreamValidation(inst) != nil
	}
	// Until the reader carries the ambient xml:space separately, a grounded
	// copy must use the existing document path when stripping is requested.
	return inst.StreamPlan.copy == nil || len(ec.effectiveStripSpace()) == 0
}

func (ec *execContext) executeSourceStream(ctx context.Context, inst *sourceDocumentInst, original, resolved string) error {
	reader, err := ec.retrieveDocumentReader(ctx, resolved)
	if err != nil {
		if _, hostFailure := errors.AsType[*xdm.ResourceAccessError](err); hostFailure {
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
			if sourceStreamingRequirement(ctx) != nil {
				if err := errors.Join(reader.Close(), ctx.Err()); err != nil {
					return documentParsingError(original, err)
				}

				return ErrSourceStreamingUnavailable
			}

			return ec.executeStreamSourceWithDTD(ctx, inst, options, replay, reader, original, resolved)
		}

		input = replay
	}

	plan := inst.StreamPlan

	defer ec.withoutTemplateRule()()

	if plan.typeTest != nil && (inst.TypeName != "" || ec.effectiveValidation(inst.Validation) == validationStrict) {
		return ec.executeSchemaInstanceStream(ctx, inst, options, input, reader, original)
	}

	if validation := ec.planStreamValidation(inst); validation != nil {
		return ec.executeValidatedSourceStream(ctx, plan, validation, options, input, reader, original)
	}

	var (
		processingErr error
		emit          func(*tree.Document) error
	)
	if plan.copy != nil {
		emit = func(doc *tree.Document) error {
			processingErr = ec.copyStreamedElement(ctx, plan.copy, doc)

			return processingErr
		}
	}

	if plan.shallow != nil {
		emit = func(doc *tree.Document) error {
			processingErr = ec.shallowCopyStreamedElement(ctx, plan.shallow, doc)

			return processingErr
		}
	}

	if plan.apply != nil {
		emit = func(doc *tree.Document) error {
			processingErr = ec.applyStreamedRecord(ctx, plan, doc, resolved)

			return processingErr
		}
	}

	records := tree.RecordOptions{Limits: options.Limits, MaxInputBytes: int64(options.Limits.MaxBytes)}
	count, err := ec.readStreamSelection(ctx, options, input, records, plan, emit)

	err = errors.Join(err, reader.Close(), ctx.Err())
	if processingErr != nil {
		return err
	}

	if err != nil {
		return documentParsingError(original, err)
	}

	if err := xpath.Charge(ctx, count); err != nil {
		return err
	}

	markCompletedSourceStream(ctx)

	if plan.motionless {
		doc := xdm.NewDefaultDocument()
		doc.SetURL(resolved)

		return ec.executeSourceDocumentBody(ctx, inst, doc, original, "")
	}

	if plan.typeTest != nil {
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

	return options.ReadSelectedRecords(ctx, input, records, plan.path, plan.shallow != nil, emit)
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
