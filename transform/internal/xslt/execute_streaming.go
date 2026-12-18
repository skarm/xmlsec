// Derived from lestrrat-go/helium at 7362c0a70122a757780f4d0b545a9b370dead6ab.
// Copyright (c) 2015 lestrrat. MIT License; see licenses/MIT-helium.txt at the repository root.

package xslt

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/transform/unparsedtext"
	"github.com/skarm/xmlsec/internal/transform/uripath"
	"github.com/skarm/xmlsec/internal/transform/xdm"
	"github.com/skarm/xmlsec/internal/transform/xpath"
)

// Implicit accumulator $value is unqualified and shared by declaration-scope visibility and rule evaluation; xsl:catch variables and XML value attributes use separate names.
const (
	accumulatorVariableValue = "value"
)

// Accumulator rule phases shared by compilation and execution: start observes the pre-descent value, end observes the post-descent value.
const (
	accumulatorPhaseEnd   = "end"
	accumulatorPhaseStart = "start"
)

const (
	mergeAttrOrder uint8 = 1 << iota
	mergeAttrDataType
	mergeAttrCollation
	mergeAttrLang
	mergeAttrCaseOrder
)

// Sentinel errors for xsl:break and xsl:next-iteration control flow.
var (
	errBreak    = errors.New("xsl:break")
	errNextIter = errors.New("xsl:next-iteration")
)

// mergeSourceItems holds the items from one merge source along with
// their pre-extracted sort keys and the source name.
type mergeSourceItems struct {
	name            string
	items           xdm.ItemSlice
	keys            [][]mergeKeyValue // keys[i] corresponds to items[i]
	sortBeforeMerge bool              // from parent mergeSource
}

// mergeKeyOrder tracks the descending flag for each key level.
type mergeKeyOrder struct {
	desc bool
}

// mergeKeyValue holds a single merge key as an XPath atomic value for
// type-aware comparison (dates, numbers, strings, etc.).
type mergeKeyValue struct {
	comparison sortValue
	level      *resolvedLevel
	atom       xdm.AtomicValue // original value exposed by current-merge-key()
}

// Source instructions can read the same URI with different accumulator grants.
// Keep different grants separate without changing ordinary document identity.
type accumulatorResourceKey struct {
	uri        string
	scope      *Stylesheet
	names      string
	merge      bool
	ordinary   bool
	validation string
	typeName   string
}

func (ec *execContext) accumulatorResourceKey(uri string, names []string, merge, streamable bool) accumulatorResourceKey {
	scope := ec.effectiveStylesheet()
	ordinary := !streamable && len(ec.stylesheet.usedPackages) == 0 && len(accumulatorGrant(names, scope)) == len(scope.accumulators)

	names = slices.Clone(names)
	slices.Sort(names)

	return accumulatorResourceKey{
		uri: uri, scope: scope, names: strings.Join(names, "\x00"),
		merge: merge, ordinary: ordinary,
	}
}

func (k accumulatorResourceKey) withValidation(validation, typeName string) accumulatorResourceKey {
	if validation == validationStrict || validation == validationLax || typeName != "" {
		k.ordinary = false
		k.validation, k.typeName = validation, typeName
	}

	return k
}

func (ec *execContext) cachedAccumulatorResource(ctx context.Context, key accumulatorResourceKey) (*xdm.Document, error) {
	if key.ordinary {
		if doc := ec.docCache[ec.docCacheKey(key.uri)]; doc != nil {
			return ec.cachedDocumentRead(ctx, key.uri, doc)
		}

		return nil, nil
	}

	doc := ec.accumulatorResourceDocs[key]
	if doc != nil {
		if err := ec.RecordRead(ctx, key.uri); err != nil {
			return nil, &unparsedtext.ResourceAccessError{Cause: err}
		}
	}

	return doc, nil
}

func (ec *execContext) storeAccumulatorResource(key accumulatorResourceKey, doc *xdm.Document, names []string) {
	if key.ordinary {
		if ec.docCache == nil {
			ec.docCache = make(map[string]*xdm.Document)
		}

		ec.docCache[ec.docCacheKey(key.uri)] = doc

		return
	}

	if ec.accumulatorResourceDocs == nil {
		ec.accumulatorResourceDocs = make(map[accumulatorResourceKey]*xdm.Document)
	}

	ec.accumulatorResourceDocs[key] = doc
	ec.addAccumulatorGrant(doc, accumulatorGrant(names, key.scope))
}

// execSourceDocument executes xsl:source-document with a streamed or
// materialized resource as required by its sequence constructor.
func (ec *execContext) execSourceDocument(ctx context.Context, inst *sourceDocumentInst) error {
	uri, err := inst.Href.evaluate(ctx, ec.contextNode)
	if err != nil {
		return err
	}

	docURI, fragment := splitURIFragment(uri)
	if strings.ContainsRune(uri, '\\') {
		return dynamicError("FODC0005", "xsl:source-document invalid URI %q", uri)
	}

	effectiveBase := inst.BaseURI
	if effectiveBase == "" {
		effectiveBase = ec.stylesheet.baseURI
	}

	resolvedURI := resolveAgainstBaseURI(uripath.EscapeResourceReference(docURI), escapeResourceBase(effectiveBase))
	if err := ec.checkIndependentStreamSourceURI(resolvedURI); err != nil {
		return err
	}

	if err := ec.CheckRead(ctx, resolvedURI); err != nil {
		return err
	}

	if inst.Streamable {
		defer ec.withDeclaredStreamability(true)()
	}

	if projection := sourceDocumentFragmentProjection(ctx, inst, fragment); projection != nil {
		inst = projection
		fragment = ""
	}

	inst = ec.selectSourceProjection(ctx, inst, resolvedURI, fragment)
	if ec.canExecuteSourceStream(ctx, inst, resolvedURI, fragment) {
		path, err := ec.prepareSourceStreamPath(ctx, inst.StreamPlan)
		switch {
		case err == nil:
			return ec.executeSourceStream(ctx, inst, path, uri, resolvedURI)
		case !errors.Is(err, ErrSourceStreamingUnavailable):
			return err
		}
	}

	if inst.Streamable && sourceStreamingRequirement(ctx) != nil {
		return ErrSourceStreamingUnavailable
	}

	cacheKey := ec.accumulatorResourceKey(resolvedURI, inst.UseAccumulators, false, false)
	if ce := ec.effectiveStylesheet(); ce.schemaAware {
		cacheKey = cacheKey.withValidation(ec.effectiveValidation(inst.Validation), inst.TypeName)
	}

	doc, err := ec.cachedAccumulatorResource(ctx, cacheKey)
	if err != nil {
		return err
	}

	if doc == nil {
		reader, err := ec.retrieveDocumentReader(ctx, resolvedURI)
		if err != nil {
			if _, hostFailure := errors.AsType[*unparsedtext.ResourceAccessError](err); hostFailure {
				return err
			}

			return dynamicErrorCause(lexicon.ErrFODC0002, err, "xsl:source-document cannot load %q: %v", uri, err)
		}

		doc, err = parseXMLResource(ctx, ec.inputParseOptions(), reader, resolvedURI, ec.resourceLimit())
		if err != nil {
			return documentParsingError(uri, err)
		}

		if err := ec.prepareSourceDocument(ctx, inst, doc); err != nil {
			return err
		}

		ec.storeAccumulatorResource(cacheKey, doc, inst.UseAccumulators)
	}

	return ec.executeSourceDocumentBody(ctx, inst, doc, uri, fragment)
}

func sourceDocumentFragmentProjection(ctx context.Context, inst *sourceDocumentInst, fragment string) *sourceDocumentInst {
	if fragment == "" || sourceStreamingRequirement(ctx) == nil || !inst.Streamable || len(inst.UseAccumulators) != 0 || len(inst.Body) != 1 {
		return nil
	}

	copyInst, ok := inst.Body[0].(*copyOfInst)
	if !ok || !streamRecordResultCopy(copyInst) {
		return nil
	}

	if _, dot := copyInst.Select.AST().(xpath.ContextItemExpr); !dot {
		return nil
	}

	alt := *inst
	alt.StreamPlan = &sourceStreamPlan{output: &streamOutputPlan{fragment: fragment, projection: &streamConstructorProjection{expression: copyInst.Select}}}

	return &alt
}

func (ec *execContext) prepareSourceDocument(ctx context.Context, inst *sourceDocumentInst, doc *xdm.Document) error {
	return ec.prepareSourceTree(ctx, doc, inst.Validation, inst.TypeName)
}

func (ec *execContext) prepareSourceTree(ctx context.Context, doc *xdm.Document, validation, typeName string) error {
	if ec.effectiveStylesheet().schemaAware {
		validation = ec.effectiveValidation(validation)
		if err := ec.validateSchemaDocument(ctx, doc, validation, typeName); err != nil {
			return err
		}

		if typeName != "" || validation == validationStrict || validation == validationLax {
			ec.stripValidatedSourceWhitespace(doc, false)
			return nil
		}
	}

	if len(ec.effectiveStripSpace()) > 0 {
		ec.stripWhitespaceFromDoc(doc)
	}

	return nil
}

func (ec *execContext) executeSourceDocumentBody(ctx context.Context, inst *sourceDocumentInst, doc *xdm.Document, uri, fragment string) error {
	startNode := xdm.Node(doc)
	if fragment != "" {
		elem := doc.GetElementByID(fragment)
		if elem == nil {
			return dynamicError(lexicon.ErrFODC0002, "xsl:source-document fragment %q not found in %q", fragment, uri)
		}

		startNode = elem
	}

	if err := ec.ensureAccumulatorStates(ctx, doc); err != nil {
		return err
	}

	// Save and restore source document, context nodes, and context item.
	savedSource := ec.sourceDoc
	savedContext := ec.contextNode
	savedCurrent := ec.currentNode
	savedItem := ec.contextItem
	savedPos := ec.position
	savedSize := ec.size
	ec.sourceDoc = doc
	ec.contextNode = startNode
	ec.currentNode = startNode
	ec.contextItem = nil // document node is the context, not an atomic item
	ec.position = 1
	ec.size = 1

	defer func() {
		ec.sourceDoc = savedSource
		ec.contextNode = savedContext
		ec.currentNode = savedCurrent
		ec.contextItem = savedItem
		ec.position = savedPos
		ec.size = savedSize
	}()
	defer ec.withoutTemplateRule()()

	return ec.executeSequenceConstructor(ctx, inst.Body)
}

// execIterate executes xsl:iterate, processing each item in the selected
// sequence with mutable iteration parameters.
func (ec *execContext) execIterate(ctx context.Context, inst *iterateInst) error {
	if s := ec.documentStream; s != nil && s.envelope != nil && ec.contextNode == s.envelope && streamEnvelopeIteration(inst) {
		return s.iterateChildren(ctx, inst)
	}

	if stream := ec.activeDocumentSelection(); stream != nil && stream.iterate == inst {
		return ec.executeDocumentSelection(ctx, stream)
	}

	result, err := ec.evalXPath(ctx, inst.Select, ec.contextNode)
	if err != nil {
		return err
	}

	seq := result.Sequence()

	paramVals, paramTypes, err := ec.initializeIterateParams(ctx, inst.Params)
	if err != nil {
		return err
	}

	// Save and restore context.
	savedCurrent := ec.currentNode
	savedContext := ec.contextNode
	savedPos := ec.position
	savedSize := ec.size

	savedItem := ec.contextItem
	defer func() {
		ec.currentNode = savedCurrent
		ec.contextNode = savedContext
		ec.position = savedPos
		ec.size = savedSize
		ec.contextItem = savedItem
	}()

	ec.size = xdm.SequenceLen(seq)

	for i := range xdm.SequenceLen(seq) {
		if err := ctx.Err(); err != nil {
			return err
		}

		ec.setIterateContext(seq.Get(i), i+1)
		bodyErr := ec.executeIterateBody(ctx, inst.Body, paramVals)

		switch {
		case errors.Is(bodyErr, errBreak):
			return ec.outputIterateBreak()
		case errors.Is(bodyErr, errNextIter):
			if err := ec.updateIterateParams(ctx, paramVals, paramTypes); err != nil {
				return err
			}
		case bodyErr != nil:
			return bodyErr
		}
	}

	return ec.completeIterate(ctx, inst.OnCompletion, paramVals)
}

func (ec *execContext) initializeIterateParams(ctx context.Context, params []*iterateParam) (map[string]xdm.Sequence, map[string]*xdm.SequenceType, error) {
	values := make(map[string]xdm.Sequence, len(params))
	types := make(map[string]*xdm.SequenceType, len(params))

	ec.pushVarScope()
	defer ec.popVarScope()

	for _, param := range params {
		types[param.Name] = param.Type

		value, err := ec.evaluateIterateParam(ctx, param)
		if err != nil {
			return nil, nil, err
		}

		values[param.Name] = value
		// Like every local binding, an iteration parameter is visible to
		// following siblings, including later parameter initializers (§9.9).
		ec.setVar(param.Name, value)
	}

	return values, types, nil
}

func (ec *execContext) evaluateIterateParam(ctx context.Context, p *iterateParam) (xdm.Sequence, error) {
	var value xdm.Sequence

	if p.Select != nil {
		result, err := ec.evalXPath(ctx, p.Select, ec.contextNode)
		if err != nil {
			return nil, err
		}

		value = result.Sequence()
	} else {
		result, err := ec.templateParamBody(ctx, &param{As: p.As, Body: p.Body})
		if err != nil {
			return nil, err
		}

		value = result
	}

	return ec.coerceIterateParam(ctx, value, p.Type, "xsl:iterate parameter $"+p.Name)
}

func (ec *execContext) coerceIterateParam(ctx context.Context, value xdm.Sequence, asType *xdm.SequenceType, label string) (xdm.Sequence, error) {
	if asType == nil {
		return value, nil
	}

	converted, err := ec.convertSequenceType(ctx, value, *asType)
	if err != nil {
		if failure := preserveControlFailure(ctx, err); failure != nil {
			return nil, failure
		}

		return nil, dynamicError(errCodeXTTE0590, "%s: %s", label, err)
	}

	return converted, nil
}

func (ec *execContext) setIterateContext(item xdm.Item, position int) {
	ec.position = position
	if node, ok := item.(xdm.NodeItem); ok {
		ec.currentNode = node.Node
		ec.contextNode = node.Node
		ec.contextItem = nil
	} else {
		ec.contextItem = item
		ec.contextNode = nil
		ec.currentNode = nil
	}
}

func (ec *execContext) executeIterateBody(ctx context.Context, body []instruction, params map[string]xdm.Sequence) error {
	defer ec.withoutTemplateRule()()

	ec.pushVarScope()
	defer ec.popVarScope()

	for name, value := range params {
		ec.setVar(name, value)
	}

	return ec.executeSequenceConstructor(ctx, body)
}

func (ec *execContext) updateIterateParams(ctx context.Context, values map[string]xdm.Sequence, types map[string]*xdm.SequenceType) error {
	for name, value := range ec.nextIterParams {
		coerced, err := ec.coerceIterateParam(ctx, value, types[name], "xsl:next-iteration parameter $"+name)
		if err != nil {
			return err
		}

		values[name] = coerced
	}

	ec.nextIterParams = nil

	return nil
}

func (ec *execContext) outputIterateBreak() error {
	if ec.breakValue == nil {
		return nil
	}

	out := ec.currentOutput()
	if out.captureItems {
		out.pendingItems = append(out.pendingItems, xdm.Materialize(ec.breakValue)...)
	} else if err := ec.outputSequence(ec.breakValue); err != nil {
		return err
	}

	ec.breakValue = nil

	return nil
}

func (ec *execContext) completeIterate(ctx context.Context, body []instruction, params map[string]xdm.Sequence) error {
	if len(body) == 0 {
		return nil
	}

	// on-completion has no context item, position or size.
	ec.contextNode = nil
	ec.currentNode = nil
	ec.contextItem = nil
	ec.position = 0
	ec.size = 0

	return ec.executeIterateBody(ctx, body, params)
}

// execFork evaluates xsl:fork branches sequentially over materialized data and emits
// their results in branch order.
func (ec *execContext) execFork(ctx context.Context, inst *forkInst) error {
	if plan := ec.activeDocumentSelection(); plan != nil && !plan.started && plan.fork != nil && plan.fork.inst == inst {
		return ec.executeDocumentSelection(ctx, plan)
	}

	if stream := ec.documentStream; stream.owns(ec.contextNode) {
		group := streamForkGroup(inst)
		if group == nil {
			return stream.runFork(ctx, inst)
		}

		saved := stream.forkGroup

		stream.forkGroup = group
		defer func() { stream.forkGroup = saved }()
	}

	return ec.execForkBranches(ctx, inst)
}

func (ec *execContext) execForkBranches(ctx context.Context, inst *forkInst) error {
	for _, branch := range inst.Branches {
		for _, child := range branch {
			if err := ec.executeInstruction(ctx, child); err != nil {
				return err
			}
		}
	}

	return nil
}

// execBreak executes xsl:break, which terminates the enclosing xsl:iterate.
func (ec *execContext) execBreak(ctx context.Context, inst *breakInst) error {
	if inst.Select != nil {
		result, err := ec.evalXPath(ctx, inst.Select, ec.contextNode)
		if err != nil {
			return err
		}

		ec.breakValue = result.Sequence()
	} else if len(inst.Body) > 0 {
		val, err := ec.evaluateBodyAsSequence(ctx, inst.Body)
		if err != nil {
			return err
		}

		ec.breakValue = val
	}

	return errBreak
}

// execNextIteration executes xsl:next-iteration, which signals the enclosing
// xsl:iterate to advance to the next item with updated parameter values.
func (ec *execContext) execNextIteration(ctx context.Context, inst *nextIterationInst) error {
	params := make(map[string]xdm.Sequence, len(inst.Params))
	for _, wp := range inst.Params {
		val, err := ec.evaluateWithParam(ctx, wp)
		if err != nil {
			return err
		}

		params[wp.Name] = val
	}

	ec.nextIterParams = params

	return errNextIter
}

// resolveMergeDefinitions evaluates merge-key attributes in the containing focus.
// Resolve into private definitions so concurrent executions never mutate the
// compiled stylesheet or compare unevaluated AVT source text.
func (ec *execContext) resolveMergeDefinitions(ctx context.Context, definitions []*mergeSource) ([]*mergeSource, error) {
	if err := xpath.Charge(ctx, len(definitions)); err != nil {
		return nil, err
	}

	resolved := make([]*mergeSource, len(definitions))
	for i, definition := range definitions {
		if err := xpath.Charge(ctx, len(definition.Keys)); err != nil {
			return nil, err
		}

		source := *definition
		source.Keys = make([]*mergeKey, len(definition.Keys))

		for j, key := range definition.Keys {
			resolvedKey := *key
			if err := ec.resolveMergeKeyOptions(ctx, &resolvedKey); err != nil {
				return nil, err
			}

			source.Keys[j] = &resolvedKey
		}

		resolved[i] = &source
	}

	return resolved, nil
}

func (ec *execContext) resolveMergeKeyOptions(ctx context.Context, key *mergeKey) error {
	defer ec.pushDeclarationBaseURI(key.BaseURI)()

	for _, option := range []struct {
		name     string
		compiled **avt
		value    *string
	}{
		{nameOrder, &key.OrderAVT, &key.Order},
		{nameDataType, &key.DataTypeAVT, &key.DataType},
		{nameCollation, &key.CollationAVT, &key.Collation},
		{lexicon.AttrLang, &key.LangAVT, &key.Lang},
		{nameCaseOrder, &key.CaseOrderAVT, &key.CaseOrder},
	} {
		if *option.compiled == nil {
			continue
		}

		value, err := (*option.compiled).evaluate(ctx, ec.contextNode)
		if err != nil {
			return err
		}

		value = strings.Trim(value, lexicon.XMLWhitespace)
		if key.specified&mergeAttrCollation == 0 || option.name != lexicon.AttrLang && option.name != nameCaseOrder {
			if err := validateLiteralSortOption(option.name, value, key.dataTypeNamespaces); err != nil {
				return dynamicError(errCodeXTDE0030, "invalid %s value %q in xsl:merge-key", option.name, value)
			}
		}

		*option.value = value
		*option.compiled = nil
	}

	if key.specified&mergeAttrCollation != 0 {
		key.Collation = resolveAgainstBaseURI(key.Collation, key.BaseURI)
	}

	return nil
}

// execMerge loads, sorts and merges source items, executing merge-action
// for each group sharing the same key.
func (ec *execContext) execMerge(ctx context.Context, inst *mergeInst) error {
	definitions, err := ec.resolveMergeDefinitions(ctx, inst.Sources)
	if err != nil {
		return err
	}

	resolved := *inst
	resolved.Sources = definitions
	inst = &resolved

	// Effective merge-key options belong to the enclosing focus. Check their
	// compatibility before reading input documents or evaluating row keys.
	if err := validateMergeSourceCollations(inst.Sources); err != nil {
		return err
	}

	if requirement := sourceStreamingRequirement(ctx); requirement != nil && requirement.guardMerge {
		if plans := ec.planStreamMerge(inst); plans != nil {
			return ec.executeStreamMerge(ctx, inst, plans)
		}
	}

	sources, err := ec.gatherAllMergeSources(ctx, inst.Sources)
	if err != nil {
		return err
	}

	keys := inst.Sources[0].Keys
	orders := make([]mergeKeyOrder, len(keys))
	dataTypes := make([]string, len(keys))

	for i, key := range keys {
		orders[i].desc = key.Order == lexicon.OutputDescending
		dataTypes[i] = key.DataType
	}

	collations, err := ec.resolveMergeCollations(ctx, inst.Sources[0].Keys)
	if err != nil {
		return err
	}

	if err := ec.prepareMergeComparisons(ctx, sources, dataTypes, collations); err != nil {
		return err
	}

	if err := prepareMergeSourceOrder(sources, orders); err != nil {
		return err
	}

	groups, err := ec.nWayMerge(ctx, sources, orders)
	if err != nil {
		return err
	}

	return ec.executeMergeGroups(ctx, inst, groups)
}

// Merge keys use the same globally promoted ordering as xsl:sort. Keep the
// original atoms for current-merge-key(), and store comparison values separately.
func (ec *execContext) prepareMergeComparisons(ctx context.Context, sources []mergeSourceItems, types []string, collations []func(a, b string) int) error {
	for keyIndex, dataType := range types {
		mode := dataTypeAuto
		if dataType == lexicon.TypeNumber {
			mode = dataTypeNumber
		} else if dataType != "" {
			mode = dataTypeText
		}

		var entries []keyed1[*mergeKeyValue]

		for i := range sources {
			for j := range sources[i].keys {
				if err := xpath.Charge(ctx, 1); err != nil {
					return err
				}

				key := &sources[i].keys[j][keyIndex]

				value, err := mergeComparisonValue(ctx, *key, &mode, ec.currentTime.Location())
				if err != nil {
					return err
				}

				entries = append(entries, keyed1[*mergeKeyValue]{item: key, key: value})
			}
		}

		if err := validateSortKeyTypes1(entries, mode, ec.stylesheet.xpathVersion()); err != nil {
			failure := dynamicErrorCause(errCodeXTTE2230, err, "incomparable merge key values")
			failure.QualifiedCode = failure.CodeQName()

			return failure
		}

		level := resolvedLevel{compare: collations[keyIndex]}
		finalizeLevel1(&level, mode, entries)

		for _, entry := range entries {
			entry.item.comparison = entry.key
			entry.item.level = &level
		}
	}

	return nil
}

func (ec *execContext) gatherAllMergeSources(ctx context.Context, definitions []*mergeSource) ([]mergeSourceItems, error) {
	// 1. Gather items from all sources.
	var allSources []mergeSourceItems

	for _, src := range definitions {
		items, err := ec.gatherMergeSourceItems(ctx, src)
		if err != nil {
			return nil, err
		}

		// 2. Evaluate merge keys for items from this source using its own key defs.
		for i := range items {
			keys, err := ec.evaluateMergeKeys(ctx, &items[i], src.Keys)
			if err != nil {
				return nil, err
			}

			items[i].keys = keys
		}

		allSources = append(allSources, items...)
	}

	return allSources, nil
}

func (ec *execContext) resolveMergeCollations(ctx context.Context, keyDefs []*mergeKey) ([]func(a, b string) int, error) {
	var keyCollations []func(a, b string) int

	for _, mk := range keyDefs {
		collFn, collErr := ec.resolveMergeKeyCollation(ctx, mk)
		if collErr != nil {
			return nil, collErr
		}

		keyCollations = append(keyCollations, collFn)
	}

	return keyCollations, nil
}

func (ec *execContext) installMergeFunctions(ctx context.Context, sources []*mergeSource) (*mergeActionState, func()) {
	ec.xsltFunctions()
	ec.xsltFunctionsNS(ctx)
	state := &mergeActionState{ec: ec, validSourceNames: make(map[string]struct{})}

	for _, source := range sources {
		if source.Name != "" {
			state.validSourceNames[source.Name] = struct{}{}
		}
	}

	savedGroup := ec.cachedFns[lexicon.FnCurrentMergeGroup]
	savedKey := ec.cachedFns[lexicon.FnCurrentMergeKey]
	groupName := xpath.QualifiedName{URI: lexicon.NamespaceFn, Name: lexicon.FnCurrentMergeGroup}
	keyName := xpath.QualifiedName{URI: lexicon.NamespaceFn, Name: lexicon.FnCurrentMergeKey}
	savedGroupNS, savedKeyNS := ec.cachedFnsNS[groupName], ec.cachedFnsNS[keyName]
	ec.cachedFns[lexicon.FnCurrentMergeGroup] = &xsltFunc{min: 0, max: 1, fn: state.currentGroup}
	ec.cachedFns[lexicon.FnCurrentMergeKey] = &xsltFunc{min: 0, max: 0, fn: state.currentKey}
	ec.cachedFnsNS[groupName] = ec.cachedFns[lexicon.FnCurrentMergeGroup]
	ec.cachedFnsNS[keyName] = ec.cachedFns[lexicon.FnCurrentMergeKey]

	return state, func() {
		ec.cachedFnsNS[groupName], ec.cachedFnsNS[keyName] = savedGroupNS, savedKeyNS
		if savedGroup != nil {
			ec.cachedFns[lexicon.FnCurrentMergeGroup] = savedGroup
		} else {
			delete(ec.cachedFns, lexicon.FnCurrentMergeGroup)
		}

		if savedKey != nil {
			ec.cachedFns[lexicon.FnCurrentMergeKey] = savedKey
		} else {
			delete(ec.cachedFns, lexicon.FnCurrentMergeKey)
		}
	}
}

// setMergeFocus keeps node navigation and the XPath context item consistent.
func (ec *execContext) setMergeFocus(item xdm.Item) {
	ec.contextItem = item
	ec.contextNode = nil
	ec.currentNode = nil

	if node, ok := item.(xdm.NodeItem); ok {
		ec.contextNode = node.Node
		ec.currentNode = node.Node
	}
}

func (ec *execContext) executeMergeGroups(ctx context.Context, inst *mergeInst, groups []mergeGroup) error {
	const absentMergeContextSize = -1

	state, restoreFunctions := ec.installMergeFunctions(ctx, inst.Sources)
	defer restoreFunctions()
	defer ec.withoutTemplateRule()()

	// Save/restore context.
	savedCurrent := ec.currentNode
	savedContext := ec.contextNode
	savedItem := ec.contextItem
	savedPos := ec.position
	savedSize := ec.size
	savedInMerge := ec.inMergeAction

	ec.size = len(groups)

	for _, source := range inst.Sources {
		if source.StreamableAttr {
			ec.size = absentMergeContextSize // XSLT 3.0 §15.7: context size is absent.
			break
		}
	}

	defer func() {
		ec.currentNode = savedCurrent
		ec.contextNode = savedContext
		ec.contextItem = savedItem
		ec.position = savedPos
		ec.size = savedSize
		ec.inMergeAction = savedInMerge
	}()

	for i, g := range groups {
		ec.position = i + 1
		state.group = g

		// A merge group is nonempty; its first item establishes the action focus.
		ec.setMergeFocus(g.allItems[0])

		ec.inMergeAction = true
		if err := ec.executeSequenceConstructor(ctx, inst.Action); err != nil {
			return err
		}
	}

	return nil
}

// gatherMergeSourceItems evaluates for-each-source or for-each-item and select
// for a single merge-source definition, returning one mergeSourceItems per
// source document/item. If for-each-source returns multiple URIs, each becomes
// a separate mergeSourceItems entry sharing the same source name.
func (ec *execContext) gatherMergeSourceItems(ctx context.Context, src *mergeSource) ([]mergeSourceItems, error) {
	switch {
	case src.ForEachSource != nil:
		return ec.gatherMergeDocuments(ctx, src)
	case src.ForEachItem != nil:
		return ec.gatherMergeItems(ctx, src)
	case src.Select != nil:
		result, err := ec.evalXPath(ctx, src.Select, ec.contextNode)
		if err != nil {
			return nil, err
		}

		source, err := ec.snapshotMergeSelection(ctx, src, result.Sequence())
		if err != nil {
			return nil, err
		}

		return []mergeSourceItems{source}, nil
	default:
		return nil, nil
	}
}

func (ec *execContext) gatherMergeDocuments(ctx context.Context, src *mergeSource) ([]mergeSourceItems, error) {
	anchors, err := ec.evaluateMergeURIs(ctx, src)
	if err != nil {
		return nil, err
	}

	savedPos, savedSize := ec.position, ec.size
	defer func() { ec.position, ec.size = savedPos, savedSize }()

	ec.size = len(anchors)

	var sources []mergeSourceItems

	for i, item := range anchors {
		ec.position = i + 1

		source, err := ec.gatherMergeDocument(ctx, src, item)
		if err != nil {
			return nil, err
		}

		sources = append(sources, source)
	}

	return sources, nil
}

func (ec *execContext) evaluateMergeURIs(ctx context.Context, src *mergeSource) (xdm.ItemSlice, error) {
	uris, err := ec.evalXPath(ctx, src.ForEachSource, ec.contextNode)
	if err != nil {
		return nil, err
	}

	// Convert the complete URI sequence before opening any resource.
	converted, err := ec.convertSequenceType(ctx, uris.Sequence(), xdm.SequenceType{
		ItemTest:   xdm.AtomicOrUnionType{Name: lexicon.EQNamePrefix + lexicon.NamespaceXSD + "}" + lexicon.TypeString},
		Occurrence: xdm.OccurrenceZeroOrMore,
	})
	if err != nil {
		return nil, err
	}

	return xdm.Materialize(converted), nil
}

func (ec *execContext) gatherMergeDocument(ctx context.Context, src *mergeSource, uriItem xdm.Item) (mergeSourceItems, error) {
	if requirement := sourceStreamingRequirement(ctx); src.StreamableAttr && requirement != nil && requirement.guardMerge {
		return mergeSourceItems{}, ErrSourceStreamingUnavailable
	}

	atomic, ok := uriItem.(xdm.AtomicValue)
	if !ok {
		return mergeSourceItems{}, dynamicError(lexicon.ErrXPTY0004, "merge source URI must be a string")
	}

	uri := atomic.StringVal()

	doc, err := ec.loadMergeDocument(ctx, uri, src)
	if err != nil {
		return mergeSourceItems{}, err
	}

	if err := ec.ensureAccumulatorStates(ctx, doc); err != nil {
		return mergeSourceItems{}, err
	}

	selection, err := ec.evaluateMergeSelect(ctx, src, doc)
	if err != nil {
		return mergeSourceItems{}, err
	}

	return ec.snapshotMergeSelection(ctx, src, selection)
}

func (ec *execContext) gatherMergeItems(ctx context.Context, src *mergeSource) ([]mergeSourceItems, error) {
	items, err := ec.evalXPath(ctx, src.ForEachItem, ec.contextNode)
	if err != nil {
		return nil, err
	}

	anchors := xdm.Materialize(items.Sequence())

	savedPos, savedSize := ec.position, ec.size
	defer func() { ec.position, ec.size = savedPos, savedSize }()

	ec.size = len(anchors)

	var sources []mergeSourceItems

	for i, item := range anchors {
		ec.position = i + 1

		selection, err := ec.selectMergeSourceItem(ctx, src, item)
		if err != nil {
			return nil, err
		}

		source, err := ec.snapshotMergeSelection(ctx, src, selection)
		if err != nil {
			return nil, err
		}

		sources = append(sources, source)
	}

	return sources, nil
}

func (ec *execContext) selectMergeSourceItem(ctx context.Context, src *mergeSource, item xdm.Item) (xdm.Sequence, error) {
	var node xdm.Node
	if value, ok := item.(xdm.NodeItem); ok {
		node = value.Node
	}

	if node == nil {
		return ec.evaluateMergeSelectOnItem(ctx, src, item)
	}

	return ec.evaluateMergeSelectOnNode(ctx, src, node)
}

func (ec *execContext) snapshotMergeSelection(ctx context.Context, src *mergeSource, selection xdm.Sequence) (mergeSourceItems, error) {
	items, err := ec.maybeSnapshotMergeItems(ctx, src, xdm.Materialize(selection))
	if err != nil {
		return mergeSourceItems{}, err
	}

	return mergeSourceItems{name: src.Name, items: items, sortBeforeMerge: src.SortBeforeMerge}, nil
}

// maybeSnapshotMergeItems replaces each selected node item of a streamable
// merge-source with its snapshot (XSLT 3.0 §18.2). A streaming merge only
// exposes a snapshot of each merged item — a deep copy of the item plus
// shallow copies of its ancestors — so a reverse-axis step (e.g.
// ancestor::record) from a merged item reaches the snapshot's ancestor shell,
// not the wider source tree. A non-streamable source keeps the live node so
// full-tree navigation works. Atomic items pass through unchanged.
func (ec *execContext) maybeSnapshotMergeItems(ctx context.Context, src *mergeSource, items xdm.ItemSlice) (xdm.ItemSlice, error) {
	if !src.StreamableAttr || len(items) == 0 {
		return items, nil
	}

	snapped := make(xdm.ItemSlice, 0, len(items))
	for _, item := range items {
		ni, ok := item.(xdm.NodeItem)
		if !ok {
			snapped = append(snapped, item)
			continue
		}

		node, err := ec.snapshotNode(ctx, ni.Node)
		if err != nil {
			return nil, err
		}
		// snapshotNode transfers the source node's PSVI type annotation onto
		// the copy (in ec.typeAnnotations); carry it onto the NodeItem too so
		// schema-aware tests (instance of schema-element(...), etc.) see it.
		ann := ni.TypeAnnotation
		if ann == "" {
			ann = ec.typeAnnotations[node]
		}

		snapped = append(snapped, xdm.NodeItem{Node: node, TypeAnnotation: ann})
	}

	return snapped, nil
}

func (ec *execContext) storeAccumulatorSnapshot(dst map[xdm.Node]map[string]xdm.Sequence, dstErr map[xdm.Node]map[string]error, node xdm.Node, state map[string]xdm.Sequence, stateErr map[string]error) {
	if node == nil {
		return
	}
	// Merge new state into existing snapshot (preserving values from
	// other packages' accumulators that were computed earlier).
	// Use package-scoped keys to isolate same-named accumulators.
	existing := dst[node]
	if existing == nil {
		existing = make(map[string]xdm.Sequence, len(state))
		dst[node] = existing
	}

	for k, v := range state {
		existing[ec.accumulatorStateKey(k)] = cloneXPathSequence(v)
	}

	if len(stateErr) > 0 {
		existingErr := dstErr[node]
		if existingErr == nil {
			existingErr = make(map[string]error, len(stateErr))
			dstErr[node] = existingErr
		}

		for k, v := range stateErr {
			existingErr[ec.accumulatorStateKey(k)] = v
		}
	}
}

func (ec *execContext) computeAccumulatorStates(ctx context.Context, doc xdm.Node, names []string) error {
	focus := ec.captureExecutionFocus()
	defer ec.restoreExecutionFocus(focus)
	defer ec.pushAbsentGroupingContext()()

	ec.currentNode, ec.contextNode, ec.contextItem = doc, doc, nil
	ec.position, ec.size = 1, 1

	// Accumulator declarations see globals, never the caller's local bindings.
	locals := ec.localVars
	ec.localVars = nil

	ec.localVarsVer++
	defer func() {
		ec.localVars = locals
		ec.localVarsVer++
	}()

	if ec.accumulatorBeforeByNode == nil {
		ec.accumulatorBeforeByNode = make(map[xdm.Node]map[string]xdm.Sequence)
	}

	if ec.accumulatorAfterByNode == nil {
		ec.accumulatorAfterByNode = make(map[xdm.Node]map[string]xdm.Sequence)
	}

	if ec.accumulatorBeforeErrorByNode == nil {
		ec.accumulatorBeforeErrorByNode = make(map[xdm.Node]map[string]error)
	}

	if ec.accumulatorAfterErrorByNode == nil {
		ec.accumulatorAfterErrorByNode = make(map[xdm.Node]map[string]error)
	}

	state := make(map[string]xdm.Sequence, len(names))

	stateErr := make(map[string]error, len(names))
	for _, name := range names {
		def, ok := ec.effectiveAccumulators()[name]
		if !ok {
			continue
		}

		value, err := ec.evaluateAccumulatorInitialValue(ctx, doc, def)
		if failure := preserveControlFailure(ctx, err); failure != nil {
			return failure
		}

		if err != nil {
			stateErr[name] = err
			state[name] = xdm.EmptySequence()

			continue
		}

		state[name] = value
	}

	savedState := ec.accumulatorState
	savedStateErr := ec.accumulatorStateError
	savedEval := ec.accumulatorEvaluationTree
	ec.accumulatorState = state
	ec.accumulatorStateError = stateErr

	ec.accumulatorEvaluationTree = ec.accumulatorTreeKey(doc)
	defer func() {
		ec.accumulatorState = savedState
		ec.accumulatorStateError = savedStateErr
		ec.accumulatorEvaluationTree = savedEval
	}()

	return ec.walkAccumulatorTree(ctx, doc, names)
}

func (ec *execContext) evaluateAccumulatorInitialValue(ctx context.Context, doc xdm.Node, def *accumulatorDef) (xdm.Sequence, error) {
	defer ec.pushDeclarationBaseURI(def.BaseURI)()

	var seq xdm.Sequence

	switch {
	case def.Initial != nil:
		result, err := ec.evalXPath(ctx, def.Initial, doc)
		if err != nil {
			return nil, err
		}

		seq = result.Sequence()
	case len(def.InitialBody) > 0:
		var err error

		seq, err = ec.evaluateBodyAsSequence(ctx, def.InitialBody)
		if err != nil {
			return nil, err
		}
	default:
		return xdm.EmptySequence(), nil
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	checked, err := ec.checkAccumulatorType(ctx, def, seq)
	if err != nil {
		return nil, err
	}

	return cloneAccumulatorSequence(checked), nil
}

func (ec *execContext) walkAccumulatorTree(ctx context.Context, node xdm.Node, names []string) error {
	// Fire start-phase rules first, then snapshot "before" state.
	// Per XSLT 3.0 §14.1, accumulator-before() returns the value AFTER start-phase
	// rules for the current node have fired (i.e., the value "before" descending into
	// the node's children), not the value before the node's own rules run.
	if err := ec.applyAccumulatorPhase(ctx, node, names, accumulatorPhaseStart); err != nil {
		return err
	}

	ec.storeAccumulatorSnapshot(ec.accumulatorBeforeByNode, ec.accumulatorBeforeErrorByNode, node, ec.accumulatorState, ec.accumulatorStateError)

	// Only XDM nodes take part: a DOCTYPE declaration or an entity reference
	// is not a child of its parent in XDM, and neither is anything under it.
	for child := range xdm.Children(node) {
		if !xdm.IsXDMChild(child) {
			continue
		}

		if err := ec.walkAccumulatorTree(ctx, child, names); err != nil {
			return err
		}
	}

	if err := ec.applyAccumulatorPhase(ctx, node, names, accumulatorPhaseEnd); err != nil {
		return err
	}

	ec.storeAccumulatorSnapshot(ec.accumulatorAfterByNode, ec.accumulatorAfterErrorByNode, node, ec.accumulatorState, ec.accumulatorStateError)

	return nil
}

func (ec *execContext) applyAccumulatorPhase(ctx context.Context, node xdm.Node, names []string, phase string) error {
	savedCurrent := ec.currentNode
	savedContext := ec.contextNode
	savedItem := ec.contextItem
	ec.currentNode = node
	ec.contextNode = node

	ec.contextItem = nil
	defer func() {
		ec.currentNode = savedCurrent
		ec.contextNode = savedContext
		ec.contextItem = savedItem
	}()

	for _, name := range names {
		def, ok := ec.effectiveAccumulators()[name]
		if !ok {
			continue
		}

		if _, hasError := ec.accumulatorStateError[name]; hasError {
			continue
		}

		if err := ec.applyAccumulatorRules(ctx, node, name, def, phase); err != nil {
			return err
		}
	}

	return nil
}

func (ec *execContext) applyAccumulatorRules(ctx context.Context, node xdm.Node, name string, def *accumulatorDef, phase string) error {
	// Only the last matching rule in declaration order fires for this phase.
	for _, rule := range slices.Backward(def.Rules) {
		if rule.Phase != phase {
			continue
		}

		matched := rule.Match.matchPattern(ctx, ec, node)
		if err := ec.takePatternError(); err != nil {
			return err
		}

		if !matched {
			continue
		}

		// An ordinary accumulator may inspect children of a complete record,
		// but the document element is still open when its rule runs.
		if !def.Streamable && ec.documentStream.owns(node) && !accumulatorBody(rule.Body, false) {
			return ErrSourceStreamingUnavailable
		}

		if def.CyclicDeps {
			return dynamicError(errCodeXTDE3400,
				"accumulator %q has a cyclic dependency on itself or other accumulators", def.Name)
		}

		value, err := ec.evaluateAccumulatorRule(ctx, node, name, rule)
		if err == nil {
			value, err = ec.checkAccumulatorType(ctx, def, value)
		}

		if failure := preserveControlFailure(ctx, err); failure != nil {
			return failure
		}

		if err != nil {
			if ec.accumulatorStateError == nil {
				ec.accumulatorStateError = make(map[string]error)
			}

			ec.accumulatorStateError[name] = err

			return nil
		}

		ec.accumulatorState[name] = value

		return nil
	}

	return nil
}

func (ec *execContext) evaluateAccumulatorRule(ctx context.Context, node xdm.Node, name string, rule *accumulatorRule) (xdm.Sequence, error) {
	defer ec.pushDeclarationBaseURI(rule.BaseURI)()

	currentValue := ec.accumulatorState[name]
	if rule.New {
		currentValue = xdm.EmptySequence()
	}

	ec.pushVarScope()
	ec.setVar(accumulatorVariableValue, currentValue)
	ec.temporaryOutputDepth++

	defer func() {
		ec.temporaryOutputDepth--
		ec.popVarScope()
	}()

	switch {
	case rule.Select != nil:
		result, err := ec.evalXPath(ctx, rule.Select, node)
		if err != nil {
			return nil, err
		}

		return cloneAccumulatorSequence(result.Sequence()), nil
	case len(rule.Body) > 0:
		return ec.evaluateBodyAsSequence(ctx, rule.Body)
	default:
		return xdm.EmptySequence(), nil
	}
}

func (ec *execContext) checkAccumulatorType(ctx context.Context, def *accumulatorDef, seq xdm.Sequence) (xdm.Sequence, error) {
	if def == nil || def.As == "" {
		return seq, nil
	}

	if def.Type != nil {
		return ec.convertSequenceType(ctx, seq, *def.Type)
	}

	return checkSequenceType(ctx, seq, parseSequenceType(def.As), lexicon.ErrXPTY0004, "accumulator "+def.Name, ec)
}

// loadMergeDocument loads an XML document from a URI, resolving it relative
// to the given effective base URI (which accounts for xml:base).
func (ec *execContext) loadMergeDocument(ctx context.Context, uri string, src *mergeSource) (*xdm.Document, error) {
	resolvedURI := ec.resolveMergeDocumentURI(uri, src)

	mergeCacheKey := ec.accumulatorResourceKey(resolvedURI, src.UseAccumulators, true, src.StreamableAttr)
	if ec.effectiveStylesheet().schemaAware {
		mergeCacheKey = mergeCacheKey.withValidation(ec.effectiveValidation(src.Validation), src.TypeName)
	}

	if doc, err := ec.cachedAccumulatorResource(ctx, mergeCacheKey); doc != nil || err != nil {
		return doc, err
	}

	reader, err := ec.retrieveDocumentReader(ctx, resolvedURI)
	if err != nil {
		if _, hostFailure := errors.AsType[*unparsedtext.ResourceAccessError](err); hostFailure {
			return nil, err
		}

		return nil, dynamicErrorCause(lexicon.ErrFODC0002, err, "xsl:merge cannot load %q: %v", uri, err)
	}

	doc, err := parseXMLResource(ctx, ec.inputParseOptions(), reader, resolvedURI, ec.resourceLimit())
	if err != nil {
		return nil, dynamicErrorCause(lexicon.ErrFODC0002, err, "xsl:merge cannot parse %q: %v", uri, err)
	}

	if err := ec.prepareSourceTree(ctx, doc, src.Validation, src.TypeName); err != nil {
		return nil, err
	}

	ec.storeAccumulatorResource(mergeCacheKey, doc, src.UseAccumulators)

	return doc, nil
}

func (ec *execContext) resolveMergeDocumentURI(uri string, src *mergeSource) string {
	effectiveBase := src.BaseURI
	if effectiveBase == "" {
		effectiveBase = ec.stylesheet.baseURI
	}

	return resolveAgainstBaseURI(uripath.EscapeResourceReference(uri), escapeResourceBase(effectiveBase))
}

// evaluateMergeSelect evaluates the select expression of a merge source
// against a loaded document.
func (ec *execContext) evaluateMergeSelect(ctx context.Context, src *mergeSource, doc *xdm.Document) (xdm.Sequence, error) {
	if src.Select == nil {
		return xdm.ItemSlice{xdm.NodeItem{Node: doc}}, nil
	}

	savedSource := ec.sourceDoc
	savedContext := ec.contextNode
	savedCurrent := ec.currentNode
	savedItem := ec.contextItem
	ec.contextItem = nil
	ec.sourceDoc = doc
	ec.contextNode = doc

	ec.currentNode = doc
	defer func() {
		ec.sourceDoc = savedSource
		ec.contextNode = savedContext
		ec.currentNode = savedCurrent
		ec.contextItem = savedItem
	}()

	result, err := ec.evalXPath(ctx, src.Select, doc)
	if err != nil {
		return nil, err
	}

	return result.Sequence(), nil
}

// evaluateMergeSelectOnNode evaluates the select expression of a merge source
// against a specific node (used with for-each-item).
func (ec *execContext) evaluateMergeSelectOnNode(ctx context.Context, src *mergeSource, node xdm.Node) (xdm.Sequence, error) {
	if src.Select == nil {
		if node != nil {
			return xdm.ItemSlice{xdm.NodeItem{Node: node}}, nil
		}

		return xdm.EmptySequence(), nil
	}

	savedSource := ec.sourceDoc
	savedContext := ec.contextNode

	savedCurrent := ec.currentNode
	savedItem := ec.contextItem
	ec.contextItem = nil

	if doc, ok := node.(*xdm.Document); ok {
		ec.sourceDoc = doc
	}

	ec.contextNode = node
	ec.currentNode = node

	defer func() {
		ec.sourceDoc = savedSource
		ec.contextNode = savedContext
		ec.currentNode = savedCurrent
		ec.contextItem = savedItem
	}()

	result, err := ec.evalXPath(ctx, src.Select, node)
	if err != nil {
		return nil, err
	}

	return result.Sequence(), nil
}

// evaluateMergeSelectOnItem evaluates the select expression for a merge source
// with an atomic item as the context item (used with for-each-item when the
// items are not nodes).
func (ec *execContext) evaluateMergeSelectOnItem(ctx context.Context, src *mergeSource, item xdm.Item) (xdm.Sequence, error) {
	if src.Select == nil {
		return xdm.ItemSlice{item}, nil
	}

	savedItem := ec.contextItem
	savedNode, savedCurrent := ec.contextNode, ec.currentNode

	ec.setMergeFocus(item)
	defer func() {
		ec.contextItem = savedItem
		ec.contextNode, ec.currentNode = savedNode, savedCurrent
	}()

	result, err := ec.evalXPath(ctx, src.Select, nil)
	if err != nil {
		return nil, err
	}

	return result.Sequence(), nil
}

// evaluateMergeKeys evaluates the merge key expressions for all items in a source.
func (ec *execContext) evaluateMergeKeys(ctx context.Context, src *mergeSourceItems, keyDefs []*mergeKey) ([][]mergeKeyValue, error) {
	keys := make([][]mergeKeyValue, len(src.items))

	savedContext := ec.contextNode
	savedCurrent := ec.currentNode
	savedItem := ec.contextItem
	savedPos, savedSize := ec.position, ec.size
	ec.position, ec.size = 1, 1

	savedMergeKey := ec.evaluatingMergeKey
	defer func() {
		ec.contextNode = savedContext
		ec.currentNode = savedCurrent
		ec.contextItem = savedItem
		ec.evaluatingMergeKey = savedMergeKey
		ec.position, ec.size = savedPos, savedSize
	}()

	for i, item := range src.items {
		itemKeys := make([]mergeKeyValue, len(keyDefs))

		ec.setMergeFocus(item)
		node := ec.contextNode

		for k, key := range keyDefs {
			value, err := ec.evaluateSingleMergeKey(ctx, key, node)
			if err != nil {
				return nil, err
			}

			itemKeys[k] = value
		}

		keys[i] = itemKeys
	}

	return keys, nil
}

func (ec *execContext) evaluateSingleMergeKey(ctx context.Context, mk *mergeKey, node xdm.Node) (mergeKeyValue, error) {
	if mk.Select == nil && len(mk.Body) == 0 {
		return mergeKeyValue{}, nil
	}

	seq, err := ec.evaluateMergeKeySequence(ctx, mk, node)
	if err != nil {
		return mergeKeyValue{}, err
	}

	return mergeKeyFromSequence(seq)
}

func (ec *execContext) evaluateMergeKeySequence(ctx context.Context, mk *mergeKey, node xdm.Node) (xdm.Sequence, error) {
	defer ec.pushDeclarationBaseURI(mk.BaseURI)()

	var seq xdm.Sequence

	if mk.Select != nil {
		ec.evaluatingMergeKey = true
		result, err := ec.evalXPath(ctx, mk.Select, node)
		ec.evaluatingMergeKey = false

		if err != nil {
			return nil, err
		}

		seq = result.Sequence()
	} else {
		// Body evaluation: runs in temporary output state.
		ec.temporaryOutputDepth++
		bodySeq, err := ec.evaluateBodyAsSequence(ctx, mk.Body)
		ec.temporaryOutputDepth--

		if err != nil {
			return nil, err
		}

		seq = bodySeq
	}

	return seq, nil
}

// nWayMerge performs an n-way merge of pre-sorted sources, grouping items
// that share the same key values. Returns XTTE2230 if keys from different
// sources are not comparable.
func (ec *execContext) nWayMerge(ctx context.Context, sources []mergeSourceItems, orders []mergeKeyOrder) ([]mergeGroup, error) {
	cursors := make([]int, len(sources))

	var groups []mergeGroup

	for {
		if err := xpath.Charge(ctx, len(sources)); err != nil {
			return nil, err
		}

		keys, found := minimumMergeKeys(sources, cursors, orders)

		if !found {
			break
		}

		group := collectMergeGroup(sources, cursors, keys, orders)

		if len(keys) > 0 {
			group.key = mergeKeyValuesToSequence(keys)
		}

		groups = append(groups, group)
	}

	return groups, nil
}

// resolveMergeKeyCollation resolves the collation URI for a merge key
// definition at runtime. Returns nil compare function if no collation is
// specified or if the collation is the default codepoint collation.
// Raises XTDE1035 if the collation URI is not recognized.
func (ec *execContext) resolveMergeKeyCollation(ctx context.Context, mk *mergeKey) (func(a, b string) int, error) {
	cmpFn, _, err := ec.resolveMergeKeyCollationURI(ctx, mk)
	return cmpFn, err
}

// resolveMergeKeyCollationURI is like resolveMergeKeyCollation but also
// returns the resolved collation URI string for inspection.
func (ec *execContext) resolveMergeKeyCollationURI(ctx context.Context, key *mergeKey) (func(a, b string) int, string, error) {
	defer ec.pushDeclarationBaseURI(key.BaseURI)()

	collation := key.Collation
	if key.CollationAVT != nil {
		value, err := key.CollationAVT.evaluate(ctx, ec.contextNode)
		if err != nil {
			return nil, "", err
		}

		collation = resolveAgainstBaseURI(strings.Trim(value, lexicon.XMLWhitespace), key.BaseURI)
	}

	if key.specified&mergeAttrCollation == 0 {
		var parameters []string
		if key.Lang != "" {
			parameters = append(parameters, ucaLanguageParameter+key.Lang)
		}

		switch key.CaseOrder {
		case nameUpperFirst:
			parameters = append(parameters, ucaUpperFirstParameter)
		case nameLowerFirst:
			parameters = append(parameters, ucaLowerFirstParameter)
		}

		if len(parameters) > 0 {
			collation = lexicon.CollationUCA + "?" + strings.Join(parameters, ";")
		}
	}

	if collation == "" || collation == lexicon.CollationCodepoint {
		return nil, collation, nil
	}

	compare, err := xpath.ResolveCollationCompareFunc(collation)
	if err != nil {
		return nil, collation, dynamicError(errCodeXTDE1035, "unsupported merge-key collation URI %q: %v", collation, err)
	}

	return compare, collation, nil
}

func validateMergeSourceCollations(sources []*mergeSource) error {
	if len(sources) < 2 {
		return nil
	}

	for _, source := range sources[1:] {
		for i, first := range sources[0].Keys {
			other := source.Keys[i]
			if first.specified != other.specified || first.Order != other.Order || first.DataType != other.DataType ||
				first.Collation != other.Collation || first.Lang != other.Lang || first.CaseOrder != other.CaseOrder {
				return dynamicError(errCodeXTDE2210, "merge sources have differing effective attributes for merge key %d", i+1)
			}
		}
	}

	return nil
}

func mergeComparisonValue(ctx context.Context, key mergeKeyValue, mode *dataTypeMode, timezone *time.Location) (sortValue, error) {
	if *mode == dataTypeNumber {
		return explicitNumberSortValue(ctx, key.atom)
	}

	sequence := mergeKeyValueToSequence(key)
	text := stringifySequence(sequence)

	if *mode == dataTypeNumberAuto {
		value := extractNumericSortValue(sequence, text, timezone)

		return autoNumericSortValue(value, sequence, timezone), nil
	}

	return textSortValue(sequence, text, key.atom.TypeName != "", mode, timezone), nil
}

func prepareMergeSourceOrder(sources []mergeSourceItems, orders []mergeKeyOrder) error {
	for i := range sources {
		source := &sources[i]
		if len(source.items) <= 1 {
			continue
		}

		if source.sortBeforeMerge {
			sortMergeSourceItems(source, orders)
		} else if err := verifyMergeSourceKeys(source.keys, orders); err != nil {
			return err
		}
	}

	return nil
}

func sortMergeSourceItems(src *mergeSourceItems, orders []mergeKeyOrder) {
	type entry struct {
		item xdm.Item
		keys []mergeKeyValue
	}

	// sort-before-merge="yes": sort the items by merge keys.
	entries := make([]entry, len(src.items))
	for i := range src.items {
		entries[i] = entry{item: src.items[i], keys: src.keys[i]}
	}

	slices.SortStableFunc(entries, func(a, b entry) int {
		return compareMergeKeyValues(a.keys, b.keys, orders)
	})

	// The selection can borrow a caller's sequence. Rebuild items in owned
	// storage and reuse the keys already attached to the sorted entries.
	src.items = make(xdm.ItemSlice, len(entries))

	for i, e := range entries {
		src.items[i] = e.item
		src.keys[i] = e.keys
	}
}

func verifyMergeSourceKeys(verifyKeys [][]mergeKeyValue, orders []mergeKeyOrder) error {
	// Default: verify items are already sorted (XTDE2220). String
	// keys are compared under the declared collation (e.g. a UCA
	// collation with lang/case-order/alternate), so data sorted for
	// one collation but merged under another is detected as unsorted.
	for i := 1; i < len(verifyKeys); i++ {
		cmp := compareMergeKeyValues(verifyKeys[i-1], verifyKeys[i], orders)

		if cmp > 0 {
			return dynamicError(errCodeXTDE2220, "merge input is not sorted according to the declared merge key")
		}
	}

	return nil
}

func mergeKeyFromSequence(seq xdm.Sequence) (mergeKeyValue, error) {
	atoms, err := xpath.AtomizeSequence(seq)
	if err != nil {
		return mergeKeyValue{}, err
	}

	// XTTE1020: cardinality is checked after atomization, including arrays.
	if len(atoms) > 1 {
		return mergeKeyValue{}, dynamicError(errCodeXTTE1020, "xsl:merge-key select expression must return a single atomic value, got %d items", len(atoms))
	}

	if len(atoms) == 1 {
		return mergeKeyValue{atom: atoms[0]}, nil
	}

	return mergeKeyValue{}, nil
}

func minimumMergeKeys(sources []mergeSourceItems, cursors []int, orders []mergeKeyOrder) ([]mergeKeyValue, bool) {
	// Find the minimum key across all sources at their current cursor.
	var minKeys []mergeKeyValue

	minFound := false

	for si, src := range sources {
		if cursors[si] >= len(src.items) {
			continue // exhausted
		}

		curKeys := src.keys[cursors[si]]
		if !minFound {
			minKeys = curKeys
			minFound = true
		} else {
			cmp := compareMergeKeyValues(curKeys, minKeys, orders)

			if cmp < 0 {
				minKeys = curKeys
			}
		}
	}

	return minKeys, minFound
}

func collectMergeGroup(sources []mergeSourceItems, cursors []int, minKeys []mergeKeyValue, orders []mergeKeyOrder) mergeGroup {
	g := mergeGroup{
		byName: make(map[string]xdm.ItemSlice),
	}

	for si, src := range sources {
		for cursors[si] < len(src.items) {
			curKeys := src.keys[cursors[si]]

			cmp := compareMergeKeyValues(curKeys, minKeys, orders)

			if cmp != 0 {
				break
			}

			item := src.items[cursors[si]]

			g.allItems = append(g.allItems, item)
			if src.name != "" {
				g.byName[src.name] = append(g.byName[src.name], item)
			}

			cursors[si]++
		}
	}

	return g
}

// mergeKeyValuesToSequence converts the merge key tuple to the XPath sequence
// exposed by current-merge-key().
func mergeKeyValuesToSequence(keys []mergeKeyValue) xdm.Sequence {
	seq := make(xdm.ItemSlice, 0, len(keys))
	for _, mkv := range keys {
		atom := mkv.atom
		if atom.TypeName == xdm.TypeUntypedAtomic {
			atom = xdm.AtomicValue{TypeName: xdm.TypeString, Value: atom.StringVal()}
		}

		if atom.TypeName != "" {
			seq = append(seq, atom)
		}
	}

	return seq
}

func mergeKeyValueToSequence(mkv mergeKeyValue) xdm.Sequence {
	if mkv.atom.TypeName != "" {
		return xdm.SingleAtomic(mkv.atom)
	}

	return xdm.EmptySequence()
}

// compareMergeKeyValues compares two merge key value arrays using the
// specified orders. Returns -1, 0, or +1. Returns an error (XTTE2230)
// when keys from different sources have incompatible types.
func compareMergeKeyValues(a, b []mergeKeyValue, orders []mergeKeyOrder) int {
	for i, ord := range orders {
		if i >= len(a) || i >= len(b) {
			break
		}

		c := compareSortValues(a[i].comparison, b[i].comparison, *a[i].level)

		if ord.desc {
			c = -c
		}

		if c != 0 {
			return c
		}
	}

	return 0
}

func cloneAccumulatorSequence(seq xdm.Sequence) xdm.Sequence {
	if seq == nil || xdm.SequenceLen(seq) == 0 {
		return nil
	}

	return append(xdm.ItemSlice(nil), xdm.Materialize(seq)...)
}

// mergeGroup represents one group of items that share the same merge key tuple.
type mergeGroup struct {
	key      xdm.Sequence             // the merge key tuple for current-merge-key()
	allItems xdm.ItemSlice            // all items across all sources
	byName   map[string]xdm.ItemSlice // items per named source
}

type mergeActionState struct {
	ec               *execContext
	group            mergeGroup
	validSourceNames map[string]struct{}
}

func (state *mergeActionState) currentGroup(ctx context.Context, args []xdm.Sequence) (xdm.Sequence, error) {
	if !state.ec.inMergeAction || xpath.IsDynamicCall(ctx) {
		return nil, dynamicError(errCodeXTDE3480, "current-merge-group() is not available outside the body of xsl:merge-action")
	}

	if len(args) == 0 || args[0] == nil || xdm.SequenceLen(args[0]) == 0 {
		return state.group.allItems, nil
	}

	atomic, err := xpath.AtomizeItem(args[0].Get(0))
	if err != nil {
		return nil, dynamicError(errCodeXTDE3490, "current-merge-group(): cannot atomize argument: %v", err)
	}

	name, err := xpath.AtomicToString(atomic)
	if err != nil {
		return nil, dynamicError(errCodeXTDE3490, "current-merge-group(): cannot convert argument to string: %v", err)
	}

	if _, ok := state.validSourceNames[name]; !ok {
		return nil, dynamicError(errCodeXTDE3490, "current-merge-group(%q): no xsl:merge-source with this name", name)
	}

	if items, ok := state.group.byName[name]; ok {
		return items, nil
	}

	return xdm.EmptySequence(), nil
}

func (state *mergeActionState) currentKey(ctx context.Context, _ []xdm.Sequence) (xdm.Sequence, error) {
	if !state.ec.inMergeAction || xpath.IsDynamicCall(ctx) {
		return nil, dynamicError(errCodeXTDE3510, "current-merge-key() is not available outside the body of xsl:merge-action")
	}

	return state.group.key, nil
}

func cloneAccumulatorSnapshot(state map[string]xdm.Sequence) map[string]xdm.Sequence {
	if len(state) == 0 {
		return nil
	}

	snapshot := make(map[string]xdm.Sequence, len(state))
	for name, value := range state {
		snapshot[name] = cloneAccumulatorSequence(value)
	}

	return snapshot
}
