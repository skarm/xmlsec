// Derived from lestrrat-go/helium at 7362c0a70122a757780f4d0b545a9b370dead6ab.
// Copyright (c) 2015 lestrrat. MIT License; see licenses/MIT-helium.txt at the repository root.

package xslt

import (
	"context"
	"errors"
	"math"
	"strconv"
	"strings"

	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/transform/xdm"
	"github.com/skarm/xmlsec/internal/transform/xpath"
)

// executionFocus is the population focus restored after a loop or key evaluation.
// Group state and the current template rule have their own instruction scopes.
type executionFocus struct {
	currentNode xdm.Node
	contextNode xdm.Node
	contextItem xdm.Item
	position    int
	size        int
}

func (ec *execContext) execIf(ctx context.Context, inst *ifInst) error {
	b, err := ec.evalIfTest(ctx, inst)
	if err != nil {
		return err
	}

	if !b {
		return nil
	}

	if err := ec.executeSequenceConstructor(ctx, inst.Body); err != nil {
		return err
	}

	return nil
}

func (ec *execContext) evalIfTest(ctx context.Context, inst *ifInst) (bool, error) {
	if ec.forkOutput != nil {
		guard := ec.forkOutput.guard
		if guard.inst == inst {
			return guard.keep, guard.err
		}
	}

	return ec.evalXPathEBV(ctx, inst.Test, ec.contextNode)
}

func (ec *execContext) execChoose(ctx context.Context, inst *chooseInst) error {
	// Apply default-collation from xsl:choose
	savedCollation := ec.defaultCollation
	if inst.DefaultCollation != "" {
		ec.defaultCollation = inst.DefaultCollation
	}
	defer func() { ec.defaultCollation = savedCollation }()

	for _, when := range inst.When {
		// Apply per-when xpath-default-namespace and default-collation
		savedNS := ec.xpathDefaultNS
		savedHas := ec.hasXPathDefaultNS

		savedWhenCollation := ec.defaultCollation
		if when.HasXPathDefaultNS {
			ec.xpathDefaultNS = when.XPathDefaultNS
			ec.hasXPathDefaultNS = true
		}

		if when.DefaultCollation != "" {
			ec.defaultCollation = when.DefaultCollation
		}

		var (
			b   bool
			err error
		)
		// Override namespace bindings with per-clause bindings when present
		if when.Namespaces != nil && !ec.hasForkExpression(when.Test) {
			eval := ec.withCompat(ec.xpathEvaluator(ctx).Namespaces(when.Namespaces).StrictPrefixes(), when.Test)
			b, err = eval.EvaluateEBV(ec.xpathContext(ctx), when.Test, ec.contextNode)
		} else {
			b, err = ec.evalXPathEBV(ctx, when.Test, ec.contextNode)
		}

		if err != nil {
			ec.xpathDefaultNS = savedNS
			ec.hasXPathDefaultNS = savedHas
			ec.defaultCollation = savedWhenCollation

			return err
		}

		if b {
			if err := ec.executeSequenceConstructor(ctx, when.Body); err != nil {
				ec.xpathDefaultNS = savedNS
				ec.hasXPathDefaultNS = savedHas
				ec.defaultCollation = savedWhenCollation

				return err
			}

			ec.xpathDefaultNS = savedNS
			ec.hasXPathDefaultNS = savedHas
			ec.defaultCollation = savedWhenCollation

			return nil
		}

		ec.xpathDefaultNS = savedNS
		ec.hasXPathDefaultNS = savedHas
		ec.defaultCollation = savedWhenCollation
	}
	// otherwise
	savedNS := ec.xpathDefaultNS

	savedHas := ec.hasXPathDefaultNS
	if inst.HasOtherwiseXPNS {
		ec.xpathDefaultNS = inst.OtherwiseXPNS
		ec.hasXPathDefaultNS = true
	}

	if err := ec.executeSequenceConstructor(ctx, inst.Otherwise); err != nil {
		ec.xpathDefaultNS = savedNS
		ec.hasXPathDefaultNS = savedHas

		return err
	}

	ec.xpathDefaultNS = savedNS
	ec.hasXPathDefaultNS = savedHas

	return nil
}

func (ec *execContext) captureExecutionFocus() executionFocus {
	return executionFocus{
		currentNode: ec.currentNode,
		contextNode: ec.contextNode,
		contextItem: ec.contextItem,
		position:    ec.position,
		size:        ec.size,
	}
}

func (ec *execContext) restoreExecutionFocus(focus executionFocus) {
	ec.currentNode = focus.currentNode
	ec.contextNode = focus.contextNode
	ec.contextItem = focus.contextItem
	ec.position = focus.position
	ec.size = focus.size
}

func (ec *execContext) tryEnvelopeForEach(ctx context.Context, inst *forEachInst) (bool, error) {
	stream := ec.documentStream
	if stream == nil || stream.envelope == nil || ec.contextNode != stream.envelope {
		return false, nil
	}

	if path := planUntypedEnvelopeCopyLoop(inst); path != nil {
		if stream.validation != nil || ec.temporaryOutputDepth == 0 || !ec.currentOutput().sequenceMode || !ec.canConstructUntypedEnvelope() {
			return true, ErrSourceStreamingUnavailable
		}

		return true, stream.executeEnvelopeLoop(ctx, inst, path)
	}

	if path := planUntypedEnvelopeConstructLoop(inst); path != nil {
		if stream.validation != nil || !ec.canConstructUntypedEnvelope() {
			return true, ErrSourceStreamingUnavailable
		}

		return true, stream.executeEnvelopeLoop(ctx, inst, path)
	}

	return false, nil
}

func (ec *execContext) execForEach(ctx context.Context, inst *forEachInst) error {
	if s := ec.documentStream; s != nil && s.envelope != nil && ec.contextNode == s.envelope && streamChildLoop(inst) {
		return ec.execForEachStreamEnvelope(ctx, inst, s)
	}

	if stream := ec.activeDocumentSelection(); stream != nil && stream.loop == inst {
		return ec.executeDocumentSelection(ctx, stream)
	}

	if stream := ec.documentStream; stream.owns(ec.contextNode) && stream.accum != nil && len(stream.accum.names) > 0 {
		if handled, err := ec.execForEachAccumulator(ctx, inst, stream); handled {
			return err
		}
	}

	if handled, err := ec.tryEnvelopeForEach(ctx, inst); handled {
		return err
	}

	if inst.DiscardRange {
		eval := ec.withFocus(ec.scopedXPathEvaluator(ctx, ec.isCompatExpr(inst.Select)))
		return eval.EvaluateRangeOperands(ec.xpathContext(ctx), inst.Select, ec.contextNode)
	}

	result, err := ec.evalXPath(ctx, inst.Select, ec.contextNode)
	if err != nil {
		return err
	}

	seq := result.Sequence()
	nodes, isNodes := xdm.NodesFrom(seq)

	if !isNodes && ec.stylesheet.processorLanguage() == processorXSLT10 {
		return dynamicError(lexicon.ErrXPTY0004, "XSLT 1.0 for-each requires a node-set")
	}

	if len(inst.Sort) > 0 {
		if isNodes {
			nodes, err = sortNodes(ctx, ec, nodes, inst.Sort)
		} else {
			seq, err = ec.sortForEachItems(ctx, seq, inst.Sort)
		}

		if err != nil {
			return err
		}
	}

	savedFocus := ec.captureExecutionFocus()
	defer ec.restoreExecutionFocus(savedFocus)
	defer ec.withoutTemplateRule()()

	ec.size = xdm.SequenceLen(seq)
	if isNodes {
		ec.size = len(nodes)
	}

	for i := range ec.size {
		if err := ctx.Err(); err != nil {
			return err
		}

		var item xdm.Item
		if isNodes {
			item = xdm.NodeItem{Node: nodes[i]}
		} else {
			item = seq.Get(i)
		}

		ec.setIterateContext(item, i+1)

		if err := ec.executeScopedSequenceConstructor(ctx, inst.Body); err != nil {
			return err
		}
	}

	return nil
}

func (ec *execContext) execForEachStreamEnvelope(ctx context.Context, inst *forEachInst, stream *documentStreamDispatch) error {
	if err := consumeDocumentEvents(&stream.envelopeConsumed); err != nil {
		return err
	}

	pos := 0

	return stream.visitEnvelopeMatches(ctx, inst.Select, func(node xdm.Node) error {
		pos++
		return ec.executeStreamLoopItem(ctx, inst, node, pos)
	})
}

func (ec *execContext) execForEachAccumulator(ctx context.Context, inst *forEachInst, stream *documentStreamDispatch) (bool, error) {
	path, ok := streamChildPath(inst.Select)
	if !ok {
		return false, nil
	}

	if ec.contextNode == stream.document && len(path) == 2 {
		position := 0

		return true, stream.visitAccumulatorRecords(path, func(node xdm.Node) error {
			position++
			return ec.executeStreamLoopItem(ctx, inst, node, position)
		})
	}

	if ec.contextNode == stream.envelope && len(path) == 1 {
		return true, ec.execForEachStreamEnvelope(ctx, inst, stream)
	}

	return true, ErrSourceStreamingUnavailable
}

func (ec *execContext) sortForEachItems(ctx context.Context, seq xdm.Sequence, keys []*sortKey) (xdm.Sequence, error) {
	// sortNodes validates these internally; sortItems needs validation even
	// when the selected population is empty (XTDE0030).
	for _, key := range keys {
		if err := validateSortKeyAttrs(ctx, ec, key); err != nil {
			return nil, err
		}
	}

	return sortItems(ctx, ec, seq, keys)
}

func (ec *execContext) executeScopedSequenceConstructor(ctx context.Context, body []instruction) error {
	return ec.executeSequenceConstructor(ctx, body)
}

func (ec *execContext) selectGroupPopulation(ctx context.Context, inst *forEachGroupInst) (xdm.Sequence, error) {
	const (
		errCodeXTTE1120 = "XTTE1120"
	)

	result, err := ec.evalXPath(ctx, inst.Select, ec.contextNode)
	if err != nil {
		return nil, err
	}

	seq := result.Sequence()
	if ec.stylesheet.processorLanguage() == processorXSLT20 && (inst.GroupStartingWith != nil || inst.GroupEndingWith != nil) {
		for i := range xdm.SequenceLen(seq) {
			if _, ok := seq.Get(i).(xdm.NodeItem); !ok {
				return nil, dynamicError(errCodeXTTE1120, "XSLT 2.0 pattern grouping requires a population of nodes")
			}
		}
	}

	return seq, nil
}

func (ec *execContext) execForEachGroup(ctx context.Context, inst *forEachGroupInst) error {
	if plan := ec.activeDocumentSelection(); plan != nil && plan.group == inst {
		return ec.executeDocumentSelection(ctx, plan)
	}

	if stream := ec.documentStream; stream != nil && stream.functionGroup != nil && stream.functionGroup.group == inst {
		return stream.functionGrouping(ctx)
	}

	if stream := ec.documentStream; stream.owns(ec.contextNode) && !ec.hasForkExpression(inst.Select) {
		return stream.group(ctx, inst)
	}

	seq, err := ec.selectGroupPopulation(ctx, inst)
	if err != nil {
		return err
	}

	collationKeyFn, err := ec.resolveGroupingCollation(ctx, inst)
	if err != nil {
		return err
	}

	return ec.executeGroupPopulation(ctx, inst, seq, collationKeyFn)
}

func (ec *execContext) executeGroupPopulation(ctx context.Context, inst *forEachGroupInst, seq xdm.Sequence, collationKeyFn func(string) string) error {
	// Build groups based on the grouping mode
	var (
		groups []fegGroup
		err    error
	)

	switch {
	case inst.GroupBy != nil:
		groups, err = ec.groupBy(ctx, seq, inst.GroupBy, inst.Composite, collationKeyFn)
	case inst.GroupAdjacent != nil:
		groups, err = ec.groupAdjacent(ctx, seq, inst.GroupAdjacent, inst.Composite, collationKeyFn)
	case inst.GroupStartingWith != nil:
		groups, err = ec.groupStartingWith(ctx, seq, inst.GroupStartingWith)
	case inst.GroupEndingWith != nil:
		groups, err = ec.groupEndingWith(ctx, seq, inst.GroupEndingWith)
	default:
		// No grouping attribute — treat entire sequence as one group
		groups = []fegGroup{{items: xdm.Materialize(seq)}}
	}

	if err != nil {
		return err
	}

	if len(inst.Sort) > 0 {
		groups, err = sortGroups(ctx, ec, groups, inst.Sort, inst.GroupBy != nil || inst.GroupAdjacent != nil)
		if err != nil {
			return err
		}
	}

	defer ec.withoutTemplateRule()()

	hasKey := inst.GroupBy != nil || inst.GroupAdjacent != nil
	for i, group := range groups {
		if err := ec.executeGroupBody(ctx, inst.Body, group, i+1, len(groups), hasKey); err != nil {
			return err
		}
	}

	return nil
}

func (ec *execContext) resolveGroupingCollation(ctx context.Context, inst *forEachGroupInst) (func(string) string, error) {
	uri := inst.DefaultCollation
	if inst.Collation != nil {
		value, err := inst.Collation.evaluate(ctx, ec.contextNode)
		if err != nil {
			return nil, err
		}

		uri = resolveAgainstBaseURI(value, ec.effectiveStaticBaseURI())
	} else if uri == "" {
		return nil, nil
	}

	key, err := xpath.ResolveCollationKeyFunc(uri)
	if err != nil {
		return nil, dynamicErrorCause(errCodeXTDE1110, err, "unsupported grouping collation %q", uri)
	}

	return key, nil
}

func (ec *execContext) executeGroupBody(ctx context.Context, body []instruction, group fegGroup, position, size int, hasKey bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	defer ec.restoreExecutionFocus(ec.captureExecutionFocus())

	savedGroup, savedKey := ec.currentGroup, ec.currentGroupKey
	savedInGroup, savedHasKey := ec.inGroupContext, ec.groupHasKey

	defer func() {
		ec.currentGroup, ec.currentGroupKey = savedGroup, savedKey
		ec.inGroupContext, ec.groupHasKey = savedInGroup, savedHasKey
	}()

	ec.size = size
	ec.currentGroup, ec.currentGroupKey = group.items, group.key
	ec.inGroupContext, ec.groupHasKey = true, hasKey

	if len(group.items) > 0 {
		ec.setIterateContext(group.items[0], position)
	} else {
		ec.position = position
	}

	ec.pushVarScope()
	defer ec.popVarScope()

	return ec.executeSequenceConstructor(ctx, body)
}

func (ec *execContext) withSortGroupContext(groups []fegGroup, hasKey bool, fn func(i int, node xdm.Node) error) error {
	savedCurrent := ec.currentNode
	savedContext := ec.contextNode
	savedItem := ec.contextItem
	savedPos := ec.position
	savedSize := ec.size
	savedGroup := ec.currentGroup
	savedGroupKey := ec.currentGroupKey
	savedInGroupCtx := ec.inGroupContext

	savedGroupHasKey := ec.groupHasKey
	defer func() {
		ec.currentNode = savedCurrent
		ec.contextNode = savedContext
		ec.contextItem = savedItem
		ec.position = savedPos
		ec.size = savedSize
		ec.currentGroup = savedGroup
		ec.currentGroupKey = savedGroupKey
		ec.inGroupContext = savedInGroupCtx
		ec.groupHasKey = savedGroupHasKey
	}()

	ec.size = len(groups)
	ec.inGroupContext = true
	ec.groupHasKey = hasKey

	for i, g := range groups {
		ec.position = i + 1
		ec.currentGroup = g.items
		ec.currentGroupKey = g.key
		ec.currentNode = nil
		ec.contextNode = nil
		ec.contextItem = nil

		var node xdm.Node

		if len(g.items) > 0 {
			switch v := g.items[0].(type) {
			case xdm.NodeItem:
				node = v.Node
				ec.currentNode = v.Node
				ec.contextNode = v.Node
			default:
				ec.contextItem = g.items[0]
			}
		}

		if err := fn(i, node); err != nil {
			return err
		}
	}

	return nil
}

// groupBy compares atomized keys using deep-equal's atomic comparison rules.
// Collations affect string-like values only, not numeric, QName or temporal keys.
func (ec *execContext) groupBy(ctx context.Context, seq xdm.Sequence, groupByExpr *xpath.Expression, composite bool, collationKeyFn func(string) string) ([]fegGroup, error) {
	groups := groupByAccumulator{byKey: make(map[string][]*groupByEntry), collationKey: collationKeyFn, limit: xpath.NodeLimit(ctx, xdm.DefaultMaxNodeSetLength), int64Prefix: !composite}
	groups.equal = func(a, b xdm.Sequence) (bool, error) {
		return ec.groupingKeysEqual(ctx, a, b, collationKeyFn)
	}

	defer ec.restoreExecutionFocus(ec.captureExecutionFocus())

	ec.size = xdm.SequenceLen(seq)
	for i := range xdm.SequenceLen(seq) {
		item := seq.Get(i)
		ec.setIterateContext(item, i+1)

		result, err := ec.evalXPath(ctx, groupByExpr, ec.contextNode)
		if err != nil {
			return nil, err
		}

		atoms, err := xpath.FnAtomize(ctx, result.Sequence())
		if err != nil {
			return nil, err
		}

		keys := atomicGroupingSequence(atoms)
		if composite {
			err = groups.addComposite(ctx, item, keys)
		} else {
			err = groups.addKeys(ctx, item, keys)
		}

		if err != nil {
			return nil, err
		}
	}

	return groups.result(), nil
}

// groupAdjacent compares with the preceding population item's key, while the
// exposed current-grouping-key remains the initial item's key.
func (ec *execContext) groupAdjacent(ctx context.Context, seq xdm.Sequence, adjExpr *xpath.Expression, composite bool, collationKeyFn func(string) string) ([]fegGroup, error) {
	var (
		groups                  []fegGroup
		initialKey, previousKey xdm.Sequence
		currentItems            xdm.ItemSlice
	)

	retainedKeys := 0
	limit := xpath.NodeLimit(ctx, xdm.DefaultMaxNodeSetLength)

	defer ec.restoreExecutionFocus(ec.captureExecutionFocus())

	ec.size = xdm.SequenceLen(seq)
	for i := range xdm.SequenceLen(seq) {
		item := seq.Get(i)
		ec.setIterateContext(item, i+1)

		keys, err := ec.evalAdjacentGroupingKey(ctx, adjExpr, composite)
		if err != nil {
			return nil, err
		}

		equal, err := ec.groupingKeysEqual(ctx, keys, previousKey, collationKeyFn)
		if err != nil {
			return nil, err
		}

		previousKey = keys

		if equal && len(currentItems) > 0 {
			currentItems = append(currentItems, item)
			continue
		}

		if xdm.SequenceLen(keys) > limit-retainedKeys {
			return nil, xpath.ErrBudget
		}

		retainedKeys += xdm.SequenceLen(keys)
		groups = appendAdjacentGroup(groups, initialKey, currentItems)
		initialKey = keys
		currentItems = xdm.ItemSlice{item}
	}

	return appendAdjacentGroup(groups, initialKey, currentItems), nil
}

func (ec *execContext) evalAdjacentGroupingKey(ctx context.Context, expr *xpath.Expression, composite bool) (xdm.Sequence, error) {
	result, err := ec.evalXPath(ctx, expr, ec.contextNode)
	if err != nil {
		return nil, err
	}

	atoms, err := xpath.FnAtomize(ctx, result.Sequence())
	if err != nil {
		return nil, err
	}

	if !composite && len(atoms) != 1 {
		return nil, dynamicError(errCodeXTTE1100, "group-adjacent key must atomize to exactly one value")
	}

	return atomicGroupingSequence(atoms), nil
}

func (ec *execContext) groupingKeysEqual(ctx context.Context, a, b xdm.Sequence, collationKey func(string) string) (bool, error) {
	if err := xpath.Charge(ctx, 1); err != nil {
		return false, err
	}

	if xdm.SequenceLen(a) != xdm.SequenceLen(b) {
		return false, nil
	}

	for i := range xdm.SequenceLen(a) {
		if err := xpath.Charge(ctx, 1); err != nil {
			return false, err
		}

		first, firstOK := a.Get(i).(xdm.AtomicValue)

		second, secondOK := b.Get(i).(xdm.AtomicValue)
		if !firstOK || !secondOK || !ec.groupingAtomicEqual(first, second, collationKey) {
			return false, nil
		}
	}

	return true, nil
}

func (ec *execContext) groupingAtomicEqual(a, b xdm.AtomicValue, collationKey func(string) string) bool {
	a, b = xdm.PromoteSchemaType(a), xdm.PromoteSchemaType(b)
	first, firstString := groupingString(a)

	second, secondString := groupingString(b)
	if firstString && secondString {
		if collationKey != nil {
			return collationKey(first) == collationKey(second)
		}

		return first == second
	}

	if a.IsNumeric() && b.IsNumeric() && math.IsNaN(a.ToFloat64()) && math.IsNaN(b.ToFloat64()) {
		return true
	}

	equal, err := xpath.ValueCompareWithImplicitTimezone(xpath.TokenEq, a, b, ec.dynamicProperties.Timezone)

	return err == nil && equal // Incomparable atomic types belong to different groups.
}

// groupStartingWith implements group-starting-with: a new group starts
// whenever an item matches the pattern.
func (ec *execContext) groupStartingWith(ctx context.Context, seq xdm.Sequence, pat *pattern) ([]fegGroup, error) {
	pop := xdm.Materialize(seq)

	defer ec.useSingletonPatternFocus()()

	var groups []fegGroup

	currentItems := make(xdm.ItemSlice, 0, len(pop))

	for _, item := range pop {
		matched := pat.matchPatternItem(ctx, ec, item)
		if err := ec.takePatternError(); err != nil {
			return nil, err
		}

		if matched && len(currentItems) > 0 {
			groups = append(groups, fegGroup{items: currentItems})
			currentItems = nil
		}

		currentItems = append(currentItems, item)
	}

	if len(currentItems) > 0 {
		groups = append(groups, fegGroup{items: currentItems})
	}

	return groups, nil
}

// groupEndingWith implements group-ending-with: a group ends whenever
// an item matches the pattern.
func (ec *execContext) groupEndingWith(ctx context.Context, seq xdm.Sequence, pat *pattern) ([]fegGroup, error) {
	pop := xdm.Materialize(seq)

	defer ec.useSingletonPatternFocus()()

	var groups []fegGroup

	currentItems := make(xdm.ItemSlice, 0, len(pop))

	for _, item := range pop {
		currentItems = append(currentItems, item)

		matched := pat.matchPatternItem(ctx, ec, item)
		if err := ec.takePatternError(); err != nil {
			return nil, err
		}

		if matched {
			groups = append(groups, fegGroup{items: currentItems})
			currentItems = nil
		}
	}

	if len(currentItems) > 0 {
		groups = append(groups, fegGroup{items: currentItems})
	}

	return groups, nil
}

// Predicate patterns on grouping boundaries see one item at a time
// (XSLT 3.0 §5.5.3). Positional predicates on steps in selection patterns
// still establish their own focus.
func (ec *execContext) useSingletonPatternFocus() func() {
	position, size := ec.position, ec.size
	ec.position, ec.size = 1, 1

	return func() { ec.position, ec.size = position, size }
}

func (ec *execContext) execVariable(ctx context.Context, inst *variableInst) error {
	val, err := ec.evaluateVariableValue(ctx, inst)
	if err != nil {
		// Circular dependencies fail only if the variable is used (XSLT §9.5).
		if errors.Is(err, ErrCircularRef) {
			ec.setVarDeferred(inst.Name, err)
			return nil
		}

		return err
	}

	if inst.As != "" {
		if inst.TypeNamespaces != nil {
			savedNS, savedDefault, savedHas := ec.nsOverride, ec.xpathDefaultNS, ec.hasXPathDefaultNS

			ec.nsOverride, ec.xpathDefaultNS, ec.hasXPathDefaultNS = inst.TypeNamespaces, inst.XPathDefaultNS, inst.HasXPathDefaultNS
			defer func() { ec.nsOverride, ec.xpathDefaultNS, ec.hasXPathDefaultNS = savedNS, savedDefault, savedHas }()
		}

		val, err = checkSequenceType(ctx, val, parseSequenceType(inst.As), errCodeXTTE0570, "variable $"+inst.Name, ec)
		if err != nil {
			return err
		}
	}

	if err := ec.registerIndependentStreamTunnel(inst, val); err != nil {
		return err
	}

	ec.setVar(inst.Name, val)

	return nil
}

func (ec *execContext) evaluateVariableValue(ctx context.Context, inst *variableInst) (xdm.Sequence, error) {
	if inst.Select != nil {
		result, err := ec.evalXPath(ctx, inst.Select, ec.contextNode)
		if err != nil {
			return nil, err
		}

		return result.Sequence(), nil
	}

	if len(inst.Body) > 0 {
		return ec.evaluateVariableBody(ctx, inst)
	}

	// An explicit type retains the empty constructor; the type check decides
	// whether that empty sequence is permitted (XSLT 3.0 section 9.3).
	if inst.As != "" {
		return nil, nil
	}

	return xdm.SingleString(""), nil
}

func (ec *execContext) evaluateVariableBody(ctx context.Context, inst *variableInst) (xdm.Sequence, error) {
	ec.temporaryOutputDepth++
	defer func() { ec.temporaryOutputDepth-- }()

	if inst.As == "" {
		// An untyped body constructs a document node (temporary tree).
		if tracked := ec.streamRecordCopy; tracked != nil && tracked.binding == inst {
			return ec.evaluateTrackedBodyAsDocument(ctx, inst.Body, &tracked.doc)
		}

		return ec.evaluateBodyAsDocument(ctx, inst.Body)
	}

	return ec.evaluateBodyAsSequence(ctx, inst.Body)
}

func (ec *execContext) execParam(ctx context.Context, inst *paramInst) error {
	if _, ok := ec.localVars.lookup(inst.Name); ok {
		return nil
	}
	// Use default
	return ec.execVariable(ctx, &variableInst{
		Name:   inst.Name,
		Select: inst.Select,
		Body:   inst.Body,
		As:     inst.As,
	})
}

func atomicGroupingSequence(atoms []xdm.AtomicValue) xdm.Sequence {
	keys := make(xdm.ItemSlice, len(atoms))
	for i, atom := range atoms {
		// XSLT grouping normalizes untypedAtomic keys to xs:string,
		// including the value exposed by current-grouping-key().
		if atom.TypeName == xdm.TypeUntypedAtomic {
			atom.TypeName = xdm.TypeString
		}

		keys[i] = atom
	}

	return keys
}

func groupingString(value xdm.AtomicValue) (string, bool) {
	value = xdm.PromoteSchemaType(value)
	if xdm.IsStringDerived(value.TypeName) || value.TypeName == xdm.TypeUntypedAtomic || value.TypeName == xdm.TypeAnyURI {
		return value.StringVal(), true
	}

	return "", false
}

func appendAdjacentGroup(groups []fegGroup, keySeq xdm.Sequence, items xdm.ItemSlice) []fegGroup {
	if len(items) == 0 {
		return groups
	}

	return append(groups, fegGroup{key: keySeq, items: items})
}

type fegGroup struct {
	key   xdm.Sequence
	items xdm.ItemSlice
}

type groupByEntry struct {
	keySeq   xdm.Sequence
	items    xdm.ItemSlice
	orderIdx int
}

// Typed buckets retain first-appearance order. Numeric/date/QName equality is
// refined by value comparison; a collation key is only a string lookup key.
type groupByAccumulator struct {
	order        []*groupByEntry
	byKey        map[string][]*groupByEntry
	collationKey func(string) string
	equal        func(xdm.Sequence, xdm.Sequence) (bool, error)
	limit        int
	members      int
	retainedKeys int
	int64Prefix  bool
	byInt64      map[int64]*groupByEntry
}

func (groups *groupByAccumulator) addComposite(ctx context.Context, item xdm.Item, keys xdm.Sequence) error {
	entry, err := groups.entryForKeys(ctx, keys)
	if err != nil {
		return err
	}

	return groups.addMember(ctx, entry, item)
}

func (groups *groupByAccumulator) addKeys(ctx context.Context, item xdm.Item, keys xdm.Sequence) error {
	if groups.int64Prefix && xdm.SequenceLen(keys) != 1 {
		groups.disableInt64Prefix()
	}

	added := make(map[int]struct{})

	for key := range xdm.SequenceItems(keys) {
		entry, err := groups.entryForKeys(ctx, xdm.ItemSlice{key})
		if err != nil {
			return err
		}

		if _, already := added[entry.orderIdx]; already {
			continue
		}

		if err := groups.addMember(ctx, entry, item); err != nil {
			return err
		}

		added[entry.orderIdx] = struct{}{}
	}

	return nil
}

func (groups *groupByAccumulator) addMember(ctx context.Context, entry *groupByEntry, item xdm.Item) error {
	if groups.members >= groups.limit {
		return xpath.ErrBudget
	}

	if err := xpath.Charge(ctx, 1); err != nil {
		return err
	}

	entry.items = append(entry.items, item)
	groups.members++

	return nil
}

func (groups *groupByAccumulator) entryForKeys(ctx context.Context, keys xdm.Sequence) (*groupByEntry, error) {
	bucket, err := groupingBucket(ctx, keys, groups.collationKey)
	if err != nil {
		return nil, err
	}

	integerKey, useInt64, err := groups.int64Key(ctx, keys)
	if err != nil {
		return nil, err
	}

	if useInt64 {
		if entry := groups.byInt64[integerKey]; entry != nil {
			equal, err := groups.equal(keys, entry.keySeq)
			if err != nil {
				return nil, err
			}

			if equal {
				return entry, nil
			}

			groups.disableInt64Prefix()

			useInt64 = false
		}
	}

	if !useInt64 {
		for _, entry := range groups.byKey[bucket] {
			equal, err := groups.equal(keys, entry.keySeq)
			if err != nil {
				return nil, err
			}

			if equal {
				return entry, nil
			}
		}
	}

	length := xdm.SequenceLen(keys)
	if length > groups.limit-groups.retainedKeys {
		return nil, xpath.ErrBudget
	}

	entry := &groupByEntry{keySeq: keys, orderIdx: len(groups.order)}
	groups.retainedKeys += length
	groups.byKey[bucket] = append(groups.byKey[bucket], entry)

	groups.order = append(groups.order, entry)

	if useInt64 {
		if groups.byInt64 == nil {
			groups.byInt64 = make(map[int64]*groupByEntry)
		}

		groups.byInt64[integerKey] = entry
	}

	return entry, nil
}

func (groups *groupByAccumulator) disableInt64Prefix() {
	groups.int64Prefix = false
	groups.byInt64 = nil
}

func (groups *groupByAccumulator) int64Key(ctx context.Context, keys xdm.Sequence) (int64, bool, error) {
	if !groups.int64Prefix {
		return 0, false, nil
	}

	if xdm.SequenceLen(keys) == 1 {
		if value, ok := keys.Get(0).(xdm.AtomicValue); ok {
			if key, eligible := indexInt64(value); eligible {
				if err := xpath.Charge(ctx, 1); err != nil {
					return 0, false, err
				}

				return key, true, nil
			}
		}
	}

	groups.disableInt64Prefix()

	return 0, false, nil
}

func (groups *groupByAccumulator) result() []fegGroup {
	result := make([]fegGroup, len(groups.order))
	for i, entry := range groups.order {
		result[i] = fegGroup{key: entry.keySeq, items: entry.items}
	}

	return result
}

func groupingBucket(ctx context.Context, keys xdm.Sequence, collationKey func(string) string) (string, error) {
	const (
		groupingNumericBucket = "N"
		groupingStringPrefix  = "S:"
	)

	var bucket strings.Builder

	for item := range xdm.SequenceItems(keys) {
		value, ok := item.(xdm.AtomicValue)
		if !ok {
			return "", dynamicError(lexicon.ErrXPTY0004, "grouping key must be atomic")
		}

		value = xdm.PromoteSchemaType(value)

		part := value.TypeName
		if text, stringLike := groupingString(value); stringLike {
			if err := xpath.Charge(ctx, max(len(text), 1)); err != nil {
				return "", err
			}

			if collationKey != nil {
				text = collationKey(text)
			}

			part = groupingStringPrefix + text
		} else if value.IsNumeric() {
			part = groupingNumericBucket
		} else {
			switch value.TypeName {
			case xdm.TypeDateTimeStamp:
				part = xdm.TypeDateTime
			case xdm.TypeYearMonthDuration, xdm.TypeDayTimeDuration:
				part = xdm.TypeDuration
			}
		}

		bucket.WriteString(strconv.Itoa(len(part)))
		bucket.WriteByte(':')
		bucket.WriteString(part)
	}

	if err := xpath.ChargeString(ctx, bucket.Len()); err != nil {
		return "", err
	}

	return bucket.String(), nil
}
