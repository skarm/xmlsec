package xslt

import (
	"context"
	"errors"
	"io"
	"maps"
	"slices"
	"strconv"

	"github.com/skarm/xmlsec/internal/transform/xdm"
	"github.com/skarm/xmlsec/internal/transform/xpath"
	"github.com/skarm/xmlsec/internal/tree"
)

// sourceStreamConstructor describes output whose document-dependent values can
// be computed in a single scan or whose nested sources run once per start tag.
type sourceStreamConstructor struct {
	loop            *forEachInst
	aggregate       *sourceStreamPlan
	aggregateExpr   *xpath.Expression
	projection      *streamConstructorProjection
	accumulator     string
	accumulatorExpr *xpath.Expression
	guarded         bool
}

func planSourceStreamConstructor(inst *sourceDocumentInst) *sourceStreamPlan {
	if len(inst.Body) == 1 && len(inst.UseAccumulators) == 0 {
		if loop, ok := inst.Body[0].(*forEachInst); ok {
			if plan := planSourceStreamNestedLoop(loop); plan != nil {
				return plan
			}
		}
	}

	constructor := &sourceStreamConstructor{}
	if !constructor.planBody(inst.Body, false) {
		return nil
	}

	if constructor.accumulator != "" {
		if len(inst.UseAccumulators) != 1 || inst.UseAccumulators[0] != constructor.accumulator {
			return nil
		}

		// With the scalar accumulator, all observations use start tags.
		// Limit the companion aggregate to a single unfiltered name test.
		if a := constructor.aggregate; a != nil &&
			(len(a.path) != 1 || a.path[0].Position != 0 || len(a.predicates) != 0 || a.textNodes) {
			return nil
		}
	} else if constructor.aggregate == nil && constructor.projection == nil || len(inst.UseAccumulators) != 0 {
		return nil
	}

	return &sourceStreamPlan{constructor: constructor}
}

func planSourceStreamNestedLoop(loop *forEachInst) *sourceStreamPlan {
	if loop.usesXSLT10() || len(loop.Sort) != 0 || len(loop.Body) < 1 {
		return nil
	}

	nested, ok := loop.Body[len(loop.Body)-1].(*sourceDocumentInst)
	if !ok || !nested.Streamable || nested.StreamPlan == nil || !independentConstructorAVT(nested.Href) {
		return nil
	}

	for _, inst := range loop.Body[:len(loop.Body)-1] {
		local, ok := inst.(*variableInst)
		if !ok || len(local.Body) != 0 || !streamStartTagVariable(local.Select) {
			return nil
		}
	}

	path, ok := streamChildPath(loop.Select)
	if !ok {
		return nil
	}

	return &sourceStreamPlan{path: path, constructor: &sourceStreamConstructor{loop: loop}}
}

func streamStartTagVariable(expr *xpath.Expression) bool {
	if expr == nil {
		return false
	}

	switch ast := expr.AST().(type) {
	case xpath.LiteralExpr, xpath.VariableExpr:
		return true
	case xpath.FunctionCall:
		name, builtin := expr.StreamingFunction(ast)
		if !builtin || name != fnNameString || len(ast.Args) != 1 {
			return false
		}

		switch value := ast.Args[0].(type) {
		case xpath.LiteralExpr, xpath.VariableExpr:
			return true
		case *xpath.LocationPath:
			return streamStartTagAttribute(*value)
		case xpath.LocationPath:
			return streamStartTagAttribute(value)
		}
	}

	// A bare attribute retains the original owner and its children. The
	// shallow record can supply its string value, but cannot export the node.
	return false
}

func streamStartTagAttribute(path xpath.LocationPath) bool {
	return !path.Absolute && len(path.Steps) == 1 && path.Steps[0].Axis == xpath.AxisAttribute &&
		len(path.Steps[0].Predicates) == 0
}

func independentConstructorAVT(value *avt) bool {
	if value == nil {
		return true
	}

	for _, part := range value.parts {
		if part.expr != nil && !independentConstructorExpression(part.expr) {
			return false
		}
	}

	return true
}

func independentConstructorExpression(expr *xpath.Expression) bool {
	switch expr.AST().(type) {
	case xpath.LiteralExpr, xpath.VariableExpr:
		return true
	default:
		return false
	}
}

func (p *sourceStreamConstructor) planBody(body []instruction, copiesContent bool) bool {
	for _, inst := range body {
		if !p.planInstruction(inst, copiesContent) {
			return false
		}
	}

	return true
}

func (p *sourceStreamConstructor) planInstruction(inst instruction, copiesContent bool) bool {
	if source, ok := inst.(interface{ usesXSLT10() bool }); ok && source.usesXSLT10() {
		return false
	}

	switch value := inst.(type) {
	case *literalResultElement:
		return p.planLiteralElement(value)
	case *literalTextInst:
		return p.planAVT(value.TVT)
	case *textInst:
		return p.planAVT(value.TVT)
	case *valueOfInst:
		return p.planValueOf(value)
	case *copyOfInst:
		return p.planProjectedCopy(value)
	case *forEachInst:
		return p.planForEach(value)
	case *applyTemplatesInst:
		return p.planApplyTemplates(value)
	case *xslSequenceInst:
		return p.planSequence(value.Select, copiesContent)
	case *variableInst:
		return p.planVariable(value)
	case *elementInst:
		return len(value.UseAttrSets) == 0 && p.planAVT(value.Name) && p.planAVT(value.Namespace) && p.planBody(value.Body, true)
	case *attributeInst:
		return p.planAVT(value.Name) && p.planAVT(value.Namespace) && p.planAVT(value.Separator) &&
			p.planSimpleContent(value.Select, value.Body)
	case *documentInst:
		return p.planBody(value.Body, true)
	case *wherePopulatedInst:
		return p.planBody(value.Body, copiesContent)
	case *ifInst:
		return p.planIf(value, copiesContent)
	case *tryCatchInst:
		return p.planTry(value, copiesContent)
	case *commentInst:
		return p.planSimpleContent(value.Select, value.Body)
	case *piInst:
		return p.planAVT(value.Name) && p.planSimpleContent(value.Select, value.Body)
	case *namespaceInst:
		return p.planAVT(value.Name) && p.planSimpleContent(value.Select, value.Body)
	default:
		return false
	}
}

func (p *sourceStreamConstructor) planForEach(inst *forEachInst) bool {
	return !inst.DiscardRange && (len(inst.Sort) == 0 && p.planSetConsumer(inst, inst.Select) ||
		p.planGroundedPopulation(inst.Select, inst.Sort, nil))
}

func (p *sourceStreamConstructor) planApplyTemplates(inst *applyTemplatesInst) bool {
	return len(inst.Sort) == 0 && len(inst.Params) == 0 && p.planSetConsumer(inst, inst.Select) ||
		p.planGroundedPopulation(inst.Select, inst.Sort, inst.Params)
}

func (p *sourceStreamConstructor) planIf(inst *ifInst, copiesContent bool) bool {
	if inst.Test == nil || !streamProjectionIndependent(inst.Test) {
		return false
	}

	body := sourceStreamConstructor{guarded: true}
	if !body.planBody(inst.Body, copiesContent) {
		return false
	}

	projection := body.projection
	if projection == nil {
		return true
	}

	if p.projection != nil || p.aggregate != nil || p.accumulator != "" || projection.guard != nil {
		return false
	}

	projection.guard = inst
	p.projection = projection

	return true
}

func (p *sourceStreamConstructor) planVariable(inst *variableInst) bool {
	return inst.Select != nil && len(inst.Body) == 0 && p.planProjection(inst.Select, streamProjectionSequence)
}

func (p *sourceStreamConstructor) planTry(inst *tryCatchInst, copiesContent bool) bool {
	if !streamProjectionCatches(inst.Catches) {
		return false
	}

	if inst.Select != nil {
		return p.planSequence(inst.Select, copiesContent)
	}

	return p.planBody(inst.Try, copiesContent)
}

func (p *sourceStreamConstructor) planSequence(expr *xpath.Expression, copiesContent bool) bool {
	if expr == nil || streamProjectionIndependent(expr) {
		return expr != nil
	}

	use := streamProjectionSequence
	if copiesContent {
		use = streamProjectionConstructedContent
	}

	return p.planProjection(expr, use)
}

func (p *sourceStreamConstructor) planGroundedPopulation(expr *xpath.Expression, sort []*sortKey, params []*withParam) bool {
	return expr != nil && streamGroupSortAttributes(sort) && streamProjectionParameters(params) &&
		p.planProjection(expr, streamProjectionSequence)
}

// Apply-template arguments run in the caller's document focus, unlike the
// template itself, which receives the items produced by the projection.
func streamProjectionParameters(params []*withParam) bool {
	for _, param := range params {
		if param.Select != nil && !motionlessSourceExpression(param.Select) || !motionlessSourceBody(param.Body) {
			return false
		}
	}

	return true
}

func streamProjectionCatches(catches []*catchClause) bool {
	for _, clause := range catches {
		if clause.Select != nil && compileStreamProjectionGroundedArm(clause.Select, clause.Select.AST()) == nil ||
			!motionlessSourceBody(clause.Body) {
			return false
		}
	}

	return true
}

func (p *sourceStreamConstructor) planSimpleContent(expr *xpath.Expression, body []instruction) bool {
	if expr == nil {
		return p.planBody(body, false)
	}

	return motionlessSourceExpression(expr) || p.planProjection(expr, streamProjectionValueOf)
}

func (p *sourceStreamConstructor) planLiteralElement(inst *literalResultElement) bool {
	if inst.usesXSLT10() || len(inst.UseAttrSets) != 0 || !p.planBody(inst.Body, true) {
		return false
	}

	for _, attribute := range inst.Attrs {
		if !p.planAVT(attribute.Value) {
			return false
		}
	}

	return true
}

func (p *sourceStreamConstructor) planAVT(value *avt) bool {
	if value == nil {
		return true
	}

	for _, part := range value.parts {
		if part.expr == nil || streamProjectionIndependent(part.expr) {
			continue
		}

		if p.planAggregate(part.expr) {
			continue
		}

		if !p.guarded && p.accumulator == "" && p.projection == nil {
			if name := streamConstructorAccumulatorName(part.expr); name != "" {
				p.accumulator, p.accumulatorExpr = name, part.expr

				continue
			}
		}

		if !p.planProjection(part.expr, streamProjectionValueOf) {
			return false
		}
	}

	return true
}

func (p *sourceStreamConstructor) planAggregate(expr *xpath.Expression) bool {
	if p.guarded || p.aggregate != nil || p.projection != nil {
		return false
	}

	plan := planStreamAggregate(expr)
	if plan == nil || plan.aggregate == "" {
		return false
	}

	p.aggregate, p.aggregateExpr = plan, expr

	return true
}

func (p *sourceStreamConstructor) planValueOf(inst *valueOfInst) bool {
	if inst.usesXSLT10() || !independentConstructorAVT(inst.Separator) || len(inst.Body) != 0 || inst.Select == nil {
		return false
	}

	if streamProjectionIndependent(inst.Select) {
		return true
	}

	if inst.Separator == nil && p.planAggregate(inst.Select) {
		return true
	}

	return p.planProjection(inst.Select, streamProjectionValueOf)
}

func (p *sourceStreamConstructor) planProjectedCopy(inst *copyOfInst) bool {
	if inst.usesXSLT10() || inst.CopyAccumulators || inst.CopyNamespacesAVT != nil || inst.Select == nil {
		return false
	}

	if streamProjectionIndependent(inst.Select) {
		return true
	}

	return p.planProjection(inst.Select, streamProjectionCopyOf)
}

func (p *sourceStreamConstructor) planProjection(expr *xpath.Expression, use streamProjectionUse) bool {
	if p.aggregate != nil || p.accumulator != "" || p.projection != nil {
		return false
	}

	p.projection = planStreamConstructorProjection(expr, use)

	return p.projection != nil
}

func streamConstructorAccumulatorName(expr *xpath.Expression) string {
	call, ok := expr.AST().(xpath.FunctionCall)
	if !ok || len(call.Args) != 1 {
		return ""
	}

	name, builtin := expr.StreamingFunction(call)
	if !builtin || name != "accumulator-after" {
		return ""
	}

	arg, _ := call.Args[0].(xpath.LiteralExpr)
	value, _ := arg.Value.(string)

	if !xpath.ValidNCName(value) {
		return ""
	}

	return value
}

func (ec *execContext) canExecuteStreamConstructor(inst *sourceDocumentInst, resolvedURI string) bool {
	p := inst.StreamPlan.constructor
	if p.projection != nil && (!ec.canStreamSet(p.projection.whenTrue.set, resolvedURI) || !ec.canStreamSet(p.projection.whenFalse.set, resolvedURI)) {
		return false
	}

	if p.projection != nil && (p.projection.whenTrue.disjointSet != nil || p.projection.whenFalse.disjointSet != nil) &&
		!ec.canStreamDisjointSet(resolvedURI) {
		return false
	}

	if p.projection != nil && p.projection.copiesNodes() {
		return len(ec.effectiveAccumulators()) == 0 && len(ec.stylesheet.usedPackages) == 0
	}

	if p.accumulator == "" {
		return true
	}

	return len(streamScalarAccumulatorRules(ec.effectiveAccumulators()[p.accumulator])) != 0
}

func (ec *execContext) executeStreamConstructor(ctx context.Context, inst *sourceDocumentInst, plan *sourceStreamPlan, options xdm.ParseOptions, input io.Reader, reader io.Closer, original, resolved string) error {
	records := tree.RecordOptions{Limits: options.Limits, MaxInputBytes: int64(options.Limits.MaxBytes)}

	if plan.constructor.loop != nil {
		return ec.executeStreamNestedLoop(ctx, plan, options, input, reader, records, original)
	}

	doc := xdm.NewDefaultDocument()
	doc.SetURL(resolved)

	if projection := plan.constructor.projection; projection != nil {
		return ec.executeStreamConstructorProjection(ctx, inst.Body, projection, doc, options, input, reader, records, original)
	}

	values, err := ec.readStreamConstructor(ctx, plan, options, input, reader, records, doc, original)
	if err != nil {
		return err
	}

	defer ec.pushStreamConstructorFocus(doc)()

	markCompletedSourceStream(ctx)

	return ec.executeSequenceConstructor(ctx, bindStreamConstructorValues(inst.Body, values))
}

func (ec *execContext) pushStreamConstructorFocus(doc *xdm.Document) func() {
	savedFocus := ec.captureExecutionFocus()
	savedSource := ec.sourceDoc

	ec.sourceDoc = doc

	ec.setIterateContext(xdm.NodeItem{Node: doc}, 1)
	ec.size = 1

	return func() {
		ec.sourceDoc = savedSource
		ec.restoreExecutionFocus(savedFocus)
	}
}

func (ec *execContext) pushStreamConstructorProjection(plan *streamConstructorProjection, value streamForkValue) func() {
	saved := ec.forkOutput
	output := &streamForkOutput{expressions: make(map[*xpath.Expression]streamForkValue)}

	if saved != nil {
		maps.Copy(output.expressions, saved.expressions)
		output.instructions = saved.instructions
		output.guard = saved.guard
	}

	if plan.consumer != nil {
		instructions := make(map[instruction]streamForkValue)
		maps.Copy(instructions, output.instructions)
		instructions[plan.consumer] = value
		output.instructions = instructions
	} else {
		output.expressions[plan.expression] = value
		for expr, continuation := range plan.related {
			other := value
			other.continuation = continuation
			output.expressions[expr] = other
		}
	}

	ec.forkOutput = output

	return func() { ec.forkOutput = saved }
}

func (ec *execContext) executeStreamNestedLoop(ctx context.Context, plan *sourceStreamPlan, options xdm.ParseOptions, input io.Reader, reader io.Closer, records tree.RecordOptions, original string) error {
	count, err := ec.readStreamLoop(ctx, plan.constructor.loop, plan.path, options, input, records, true, original)
	closeErr := errors.Join(reader.Close(), ctx.Err())

	if err != nil {
		return errors.Join(err, closeErr)
	}

	if closeErr != nil {
		if failure := preserveControlFailure(ctx, closeErr); failure != nil {
			return failure
		}

		return documentParsingError(original, closeErr)
	}

	if err := xpath.Charge(ctx, count); err != nil {
		return err
	}

	markCompletedSourceStream(ctx)

	return nil
}

func (ec *execContext) readStreamLoop(ctx context.Context, loop *forEachInst, path []tree.RecordStep, options xdm.ParseOptions, input io.Reader, records tree.RecordOptions, shallow bool, original string) (int, error) {
	position := 0

	return readStreamRecords(ctx, options, input, records, path, shallow, original, func(snapshot *tree.Document) error {
		position++

		return ec.executeStreamLoopRecord(ctx, loop, options, snapshot, position)
	})
}

func readStreamRecords(ctx context.Context, options xdm.ParseOptions, input io.Reader, records tree.RecordOptions, path []tree.RecordStep, shallow bool, label string, emit streamRecordEmitter) (int, error) {
	return readStreamRecordsWithInputError(ctx, options, input, records, path, shallow, label, emit, nil)
}

func readStreamRecordsWithInputError(ctx context.Context, options xdm.ParseOptions, input io.Reader, records tree.RecordOptions, path []tree.RecordStep, shallow bool, label string, emit streamRecordEmitter, inputError func(error)) (int, error) {
	var processingErr error

	var deliver streamRecordEmitter
	if emit != nil {
		deliver = func(snapshot *tree.Document) error {
			processingErr = emit(snapshot)

			return processingErr
		}
	}

	count, err := options.ReadSelectedRecords(ctx, input, records, path, shallow, deliver)

	if err == nil || processingErr != nil {
		return count, err
	}

	if failure := preserveControlFailure(ctx, err); failure != nil {
		return 0, failure
	}

	err = documentParsingError(label, err)
	if inputError != nil {
		inputError(err)
	}

	return 0, err
}

func (ec *execContext) wrapStreamRecord(ctx context.Context, options xdm.ParseOptions, snapshot *tree.Document) (xdm.Node, error) {
	return ec.wrapStreamRecordAtDepth(ctx, options, snapshot, 1)
}

func (ec *execContext) wrapStreamRecordAtDepth(ctx context.Context, options xdm.ParseOptions, snapshot *tree.Document, depth int) (xdm.Node, error) {
	if options.BeforeWrap != nil {
		if err := options.BeforeWrap(ctx, snapshot); err != nil {
			return nil, err
		}
	}

	doc, err := xdm.WrapDocument(ctx, snapshot)
	if err != nil {
		return nil, err
	}

	node := xdm.Node(doc.DocumentElement())
	for range depth - 1 {
		if node == nil {
			return nil, tree.ErrMalformed
		}

		node = node.FirstChild()
	}

	if node == nil {
		return nil, tree.ErrMalformed
	}

	if len(ec.effectiveStripSpace()) != 0 {
		preserve := childXMLSpacePreserve(node, tree.RecordParentPreservesSpace(snapshot))

		ec.stripWhitespaceWithSpace(node, preserve, nil)
	}

	return node, nil
}

func (ec *execContext) executeStreamLoopRecord(ctx context.Context, loop *forEachInst, options xdm.ParseOptions, snapshot *tree.Document, position int) error {
	node, err := ec.wrapStreamRecord(ctx, options, snapshot)
	if err != nil {
		return err
	}

	return ec.executeStreamLoopItem(ctx, loop, node, position)
}

func (ec *execContext) executeStreamLoopItem(ctx context.Context, loop *forEachInst, node xdm.Node, position int) error {
	focus := ec.captureExecutionFocus()
	defer ec.restoreExecutionFocus(focus)

	if loop.StaticBaseURI != "" {
		defer ec.pushDeclarationBaseURI(loop.StaticBaseURI)()
	}

	if loop.HasXPathDefaultNS {
		namespace, present := ec.xpathDefaultNS, ec.hasXPathDefaultNS
		ec.xpathDefaultNS, ec.hasXPathDefaultNS = loop.XPathDefaultNS, true

		defer func() { ec.xpathDefaultNS, ec.hasXPathDefaultNS = namespace, present }()
	}

	orderCache := ec.docOrderCache
	ec.docOrderCache = xpath.NewDocOrderCache()

	defer func() { ec.docOrderCache = orderCache }()

	ec.setIterateContext(xdm.NodeItem{Node: node}, position)

	// The admitted instructions never inspect the size of the population.
	ec.size = 1

	return ec.executeSequenceConstructor(ctx, loop.Body)
}

func (ec *execContext) readStreamConstructor(ctx context.Context, plan *sourceStreamPlan, options xdm.ParseOptions, input io.Reader, reader io.Closer, records tree.RecordOptions, doc *xdm.Document, original string) (map[*xpath.Expression]avtPart, error) {
	p := plan.constructor
	if p.accumulator != "" {
		return ec.readStreamAccumulatorConstructor(ctx, p, options, input, reader, records, doc, original)
	}

	aggregate := *p.aggregate
	aggregate.path = plan.path

	count, err := ec.readStreamSelection(ctx, options, input, records, &aggregate, nil)
	if err = errors.Join(err, reader.Close(), ctx.Err()); err != nil {
		if failure := preserveControlFailure(ctx, err); failure != nil {
			return nil, failure
		}

		return nil, documentParsingError(original, err)
	}

	if err := xpath.Charge(ctx, count); err != nil {
		return nil, err
	}

	return map[*xpath.Expression]avtPart{p.aggregateExpr: {literal: streamConstructorAggregate(&aggregate, count)}}, nil
}

func streamConstructorAggregate(plan *sourceStreamPlan, count int) string {
	switch plan.aggregate {
	case sourceAggregateCount:
		return strconv.Itoa(count)
	case sourceAggregateEmpty:
		return strconv.FormatBool(count == 0)
	default:
		return strconv.FormatBool(count != 0)
	}
}

// Bind projected values into copies of the output instructions. Shared
// compiled stylesheets retain their original AVTs across invocations.
func bindStreamConstructorValues(body []instruction, values map[*xpath.Expression]avtPart) []instruction {
	bound := slices.Clone(body)

	for i, inst := range body {
		switch v := inst.(type) {
		case *literalResultElement:
			result := *v
			result.Body = bindStreamConstructorValues(v.Body, values)
			result.Attrs = slices.Clone(v.Attrs)

			for j, attr := range v.Attrs {
				boundAttr := *attr
				boundAttr.Value = bindStreamConstructorAVT(attr.Value, values)
				result.Attrs[j] = &boundAttr
			}

			bound[i] = &result
		case *literalTextInst:
			result := *v
			result.TVT = bindStreamConstructorAVT(v.TVT, values)
			bound[i] = &result
		case *textInst:
			result := *v
			result.TVT = bindStreamConstructorAVT(v.TVT, values)
			bound[i] = &result
		case *valueOfInst:
			if value, ok := values[v.Select]; ok {
				result := *v
				result.Select = nil
				result.Body = []instruction{&literalTextInst{Value: value.literal}}
				bound[i] = &result
			}
		case *elementInst:
			result := *v
			result.Name = bindStreamConstructorAVT(v.Name, values)
			result.Namespace = bindStreamConstructorAVT(v.Namespace, values)
			result.Body = bindStreamConstructorValues(v.Body, values)
			bound[i] = &result
		case *attributeInst:
			result := *v
			result.Name = bindStreamConstructorAVT(v.Name, values)
			result.Namespace = bindStreamConstructorAVT(v.Namespace, values)
			result.Separator = bindStreamConstructorAVT(v.Separator, values)
			result.Body = bindStreamConstructorValues(v.Body, values)
			bound[i] = &result
		case *documentInst:
			result := *v
			result.Body = bindStreamConstructorValues(v.Body, values)
			bound[i] = &result
		case *commentInst:
			result := *v
			result.Body = bindStreamConstructorValues(v.Body, values)
			bound[i] = &result
		case *piInst:
			result := *v
			result.Name = bindStreamConstructorAVT(v.Name, values)
			result.Body = bindStreamConstructorValues(v.Body, values)
			bound[i] = &result
		case *namespaceInst:
			result := *v
			result.Name = bindStreamConstructorAVT(v.Name, values)
			result.Body = bindStreamConstructorValues(v.Body, values)
			bound[i] = &result
		}
	}

	return bound
}

func bindStreamConstructorAVT(avtValue *avt, values map[*xpath.Expression]avtPart) *avt {
	if avtValue == nil {
		return nil
	}

	parts := slices.Clone(avtValue.parts)

	for i, part := range parts {
		if value, ok := values[part.expr]; ok {
			parts[i] = value
		}
	}

	return &avt{parts: parts}
}

type streamScalarAccumulatorRule struct {
	name tree.Name
	rule *accumulatorRule
}

func streamScalarAccumulatorRules(def *accumulatorDef) []streamScalarAccumulatorRule {
	if def == nil || !def.Streamable || def.CyclicDeps || def.Initial == nil ||
		!streamScalarAccumulatorExpression(def.Initial, false) {
		return nil
	}

	rules := make([]streamScalarAccumulatorRule, 0, len(def.Rules))

	for _, rule := range def.Rules {
		if rule.Select == nil || len(rule.Body) != 0 || !streamScalarAccumulatorExpression(rule.Select, true) {
			return nil
		}

		name, ok := streamScalarAccumulatorName(rule.Match)
		if !ok {
			return nil
		}

		rules = append(rules, streamScalarAccumulatorRule{name: name, rule: rule})
	}

	return rules
}

func streamScalarAccumulatorExpression(expression *xpath.Expression, allowValue bool) bool {
	valid := true

	xpath.WalkExpr(expression.AST(), func(expr xpath.Expr) bool {
		if !valid {
			return false
		}

		switch v := expr.(type) {
		case xpath.LiteralExpr, xpath.UnaryExpr:
		case xpath.VariableExpr:
			valid = allowValue && v.Name == accumulatorVariableValue && v.Prefix == ""
		case xpath.BinaryExpr:
			switch v.Op {
			case xpath.TokenPlus, xpath.TokenMinus, xpath.TokenStar, xpath.TokenDiv, xpath.TokenIdiv, xpath.TokenMod:
			default:
				valid = false
			}
		default:
			valid = false
		}

		return valid
	})

	return valid
}

func streamScalarAccumulatorName(p *pattern) (tree.Name, bool) {
	if p == nil || len(p.Alternatives) != 1 || p.Alternatives[0].neverMatches {
		return tree.Name{}, false
	}

	var path xpath.LocationPath

	switch v := p.Alternatives[0].expr.(type) {
	case *xpath.LocationPath:
		path = *v
	case xpath.LocationPath:
		path = v
	default:
		return tree.Name{}, false
	}

	if path.Absolute || len(path.Steps) != 1 || path.Steps[0].Axis != xpath.AxisChild || len(path.Steps[0].Predicates) != 0 {
		return tree.Name{}, false
	}

	name, ok := path.Steps[0].NodeTest.(xdm.NameTest)
	if ok && name.Local == "*" && name.Prefix == "" && !name.URIQualified {
		return tree.Name{Local: "*"}, true
	}

	if !ok || name.Local == "*" || name.Prefix == "*" {
		return tree.Name{}, false
	}

	return tree.Name{Space: resolveStaticPatternName(name, p.nsBindings, p.xpathDefaultNS, true), Local: name.Local}, true
}

type streamAccumulatorConstructorState struct {
	ctx        context.Context
	exec       *execContext
	doc        *xdm.Document
	projection *sourceStreamPlan
	def        *accumulatorDef
	rules      []streamScalarAccumulatorRule
	ancestors  []tree.Name
	deferred   error
	count      int
}

func (ec *execContext) readStreamAccumulatorConstructor(ctx context.Context, p *sourceStreamConstructor, options xdm.ParseOptions, input io.Reader, reader io.Closer, records tree.RecordOptions, doc *xdm.Document, original string) (map[*xpath.Expression]avtPart, error) {
	focus := ec.captureExecutionFocus()
	defer ec.restoreExecutionFocus(focus)
	defer ec.pushAbsentGroupingContext()()

	ec.setIterateContext(xdm.NodeItem{Node: doc}, 1)
	ec.size = 1

	locals, savedState := ec.localVars, ec.accumulatorState
	ec.localVars = nil
	ec.localVarsVer++
	ec.accumulatorState = make(map[string]xdm.Sequence, 1)

	defer func() {
		ec.localVars = locals
		ec.localVarsVer++
		ec.accumulatorState = savedState
	}()

	def := ec.effectiveAccumulators()[p.accumulator]
	state := streamAccumulatorConstructorState{
		ctx: ctx, exec: ec, doc: doc, projection: p.aggregate, def: def, rules: streamScalarAccumulatorRules(def),
	}

	value, err := ec.evaluateAccumulatorInitialValue(ctx, doc, def)
	if failure := preserveControlFailure(ctx, err); failure != nil {
		return nil, errors.Join(failure, reader.Close())
	}

	state.deferred = err
	ec.accumulatorState[def.Name] = value

	hooks := tree.NestedRecordHooks{Start: state.start, Text: func(bool) error { return nil }, End: state.end}
	err = options.ReadNestedRecords(ctx, input, records, hooks, func(*tree.Document) error { return tree.ErrMalformed })

	if err = errors.Join(err, reader.Close(), ctx.Err()); err != nil {
		if failure := preserveControlFailure(ctx, err); failure != nil {
			return nil, failure
		}

		return nil, documentParsingError(original, err)
	}

	part := avtPart{err: state.deferred}
	if part.err == nil {
		part.literal, part.err = stringifyAVTContent(ctx, ec.accumulatorState[def.Name], false)
	}

	values := map[*xpath.Expression]avtPart{p.accumulatorExpr: part}
	if p.aggregate != nil {
		values[p.aggregateExpr] = avtPart{literal: streamConstructorAggregate(p.aggregate, state.count)}
	}

	return values, nil
}

func (s *streamAccumulatorConstructorState) start(name tree.Name, _ []tree.Attribute) (bool, error) {
	if err := xpath.Charge(s.ctx, 1); err != nil {
		return false, err
	}

	if p := s.projection; p != nil {
		step := p.path[0]
		if (len(s.ancestors) == 0 || step.Descendants) && streamStepMatches(step, name) {
			s.count++
		}
	}

	s.ancestors = append(s.ancestors, name)

	return false, s.apply(name, accumulatorPhaseStart)
}

func (s *streamAccumulatorConstructorState) end() error {
	index := len(s.ancestors) - 1
	name := s.ancestors[index]
	s.ancestors = s.ancestors[:index]

	return s.apply(name, accumulatorPhaseEnd)
}

func (s *streamAccumulatorConstructorState) apply(name tree.Name, phase string) error {
	if s.deferred != nil {
		return nil
	}

	for _, selected := range slices.Backward(s.rules) {
		if selected.name.Local != "*" && selected.name != name || selected.rule.Phase != phase {
			continue
		}

		value, err := s.exec.evaluateAccumulatorRule(s.ctx, s.doc, s.def.Name, selected.rule)
		if err == nil {
			value, err = s.exec.checkAccumulatorType(s.ctx, s.def, value)
		}

		if failure := preserveControlFailure(s.ctx, err); failure != nil {
			return failure
		}

		s.deferred = err
		s.exec.accumulatorState[s.def.Name] = value

		break
	}

	return nil
}
