package xslt

import (
	"context"
	"errors"
	"io"
	"iter"

	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/transform/unparsedtext"
	"github.com/skarm/xmlsec/internal/transform/xdm"
	"github.com/skarm/xmlsec/internal/transform/xpath"
	"github.com/skarm/xmlsec/internal/tree"
)

type streamMergeSource struct {
	definition   *mergeSource
	path         []tree.RecordStep
	accumulators bool
}

func (ec *execContext) planStreamMerge(inst *mergeInst) []streamMergeSource {
	if len(ec.stylesheet.usedPackages) != 0 {
		return nil
	}

	if len(ec.effectiveAccumulators()) != 0 && !streamMergeAccumulatorAction(inst.Action) {
		return nil
	}

	for _, fn := range ec.effectiveStylesheet().functions {
		if fn.NewEachTime == lexicon.ValueNo || fn.NewEachTime == nameMaybe && fn.Cache {
			// A memoized result can keep an arbitrary number of snapshots
			// alive through function arguments or return values.
			return nil
		}
	}

	plans := make([]streamMergeSource, 0, len(inst.Sources))
	streamed := make([]*mergeSource, 0, len(inst.Sources))

	for _, source := range inst.Sources {
		if !source.StreamableAttr {
			plans = append(plans, streamMergeSource{definition: source})

			continue
		}

		if source.ForEachSource == nil || source.SortBeforeMerge || source.Select == nil || source.TypeName != "" {
			return nil
		}

		validation := ec.effectiveValidation(source.Validation)
		if validation == validationStrict || validation == validationLax {
			return nil
		}

		path, ok := source.Select.StreamingChildPath(source.Select.AST())
		if !ok {
			return nil
		}

		accumulators, supported := ec.planStreamMergeAccumulators(source, path)
		if !supported {
			return nil
		}

		plans = append(plans, streamMergeSource{definition: source, path: path, accumulators: accumulators})
		streamed = append(streamed, source)
	}

	if len(streamed) == 0 || !ec.compatibleStreamMergeKeys(streamed) {
		return nil
	}

	return plans
}

type streamMergeRow struct {
	item xdm.NodeItem
	size int
}

type streamMergeCursor struct {
	source   *mergeSource
	read     func() (streamMergeRow, error, bool)
	stop     func()
	grounded *mergeSourceItems
	position int
	item     xdm.Item
	keys     []mergeKeyValue
	size     int
}

type streamMergeState struct {
	cursors       []streamMergeCursor
	levels        []streamMergeLevel
	orders        []mergeKeyOrder
	bufferedNodes int
	nodeLimit     int
	orderErr      error
	documents     map[uint64]*xdm.Document
}

func (ec *execContext) executeStreamMerge(ctx context.Context, inst *mergeInst, plans []streamMergeSource) error {
	state := streamMergeState{nodeLimit: ec.streamMergeNodeLimit(), documents: make(map[uint64]*xdm.Document)}

	var typedKeys []*mergeKey

	for _, plan := range plans {
		if len(plan.path) != 0 {
			typedKeys = plan.definition.Keys

			break
		}
	}

	levels, orders, err := ec.streamMergeLevels(ctx, inst.Sources[0].Keys, typedKeys)
	if err != nil {
		return err
	}

	state.levels, state.orders = levels, orders

	defer state.close()
	defer ec.discardStreamMergeDocuments(state.documents)

	if err := ec.openStreamMergeCursors(ctx, &state, plans); err != nil {
		return err
	}

	if err := ec.prepareStreamMergeGroundedCursors(ctx, &state, inst.Sources[0].Keys); err != nil {
		return err
	}

	position := 0

	var actionErr error

	for {
		if err := xpath.Charge(ctx, len(state.cursors)); err != nil {
			return err
		}

		keys := state.minimum()
		if keys == nil {
			break
		}

		group, err := ec.collectStreamMergeGroup(ctx, &state, keys, actionErr == nil && state.orderErr == nil)
		if err != nil {
			return err
		}

		if actionErr == nil && state.orderErr == nil {
			position++

			actionErr = ec.executeStreamMergeAction(ctx, inst, group, position)
			if failure := preserveControlFailure(ctx, actionErr); failure != nil {
				return failure
			}
		}

		ec.releaseStreamMergeItems(&state, group.allItems)
	}

	// An action runs only while all keys seen so far are ordered. Draining
	// the remaining inputs must not mask its error with a later inversion.
	if actionErr != nil {
		return actionErr
	}

	return state.orderErr
}

func (s *streamMergeState) close() {
	for _, cursor := range s.cursors {
		if cursor.stop != nil {
			cursor.stop()
		}
	}
}

func (s *streamMergeState) minimum() []mergeKeyValue {
	var keys []mergeKeyValue

	for i := range s.cursors {
		cursor := &s.cursors[i]
		if cursor.item != nil && (keys == nil || compareMergeKeyValues(cursor.keys, keys, s.orders) < 0) {
			keys = cursor.keys
		}
	}

	return keys
}

func (ec *execContext) openStreamMergeCursors(ctx context.Context, state *streamMergeState, plans []streamMergeSource) error {
	for _, plan := range plans {
		if len(plan.path) == 0 {
			if err := ec.openGroundedMergeCursors(ctx, state, plan.definition); err != nil {
				return ec.preferEarlierStreamMergeError(ctx, state, err)
			}

			continue
		}

		uris, err := ec.evaluateMergeURIs(ctx, plan.definition)
		if err != nil {
			return ec.preferEarlierStreamMergeError(ctx, state, err)
		}

		if err := xpath.Charge(ctx, len(uris)); err != nil {
			return err
		}

		for _, uri := range uris {
			value, itemIsString := uri.(xdm.AtomicValue)
			if !itemIsString {
				return dynamicError(lexicon.ErrXPTY0004, "merge source URI must be a string")
			}

			uri := value.StringVal()

			resolved := ec.resolveMergeDocumentURI(uri, plan.definition)
			read, stop := iter.Pull2(ec.streamMergeRows(ctx, plan, uri, resolved))
			state.cursors = append(state.cursors, streamMergeCursor{source: plan.definition, read: read, stop: stop})
		}
	}

	for i := range state.cursors {
		cursor := &state.cursors[i]
		if cursor.grounded != nil {
			continue
		}

		if err := ec.advanceStreamMergeCursor(ctx, state, cursor, 0); err != nil {
			return err
		}
	}

	return nil
}

func (ec *execContext) preferEarlierStreamMergeError(ctx context.Context, state *streamMergeState, later error) error {
	if failure := preserveControlFailure(ctx, later); failure != nil {
		return failure
	}

	for i := range state.cursors {
		cursor := &state.cursors[i]
		if cursor.read == nil {
			continue
		}

		for {
			if err := ec.advanceStreamMergeCursor(ctx, state, cursor, 0); err != nil {
				return err
			}

			if cursor.item == nil {
				break
			}

			ec.releaseStreamMergeItems(state, xdm.ItemSlice{cursor.item})
		}
	}

	return later
}

func (ec *execContext) streamMergeRows(ctx context.Context, plan streamMergeSource, uri, resolved string) iter.Seq2[streamMergeRow, error] {
	return func(yield func(streamMergeRow, error) bool) {
		reader, err := ec.retrieveDocumentReader(ctx, resolved)
		if err != nil {
			if _, hostFailure := errors.AsType[*unparsedtext.ResourceAccessError](err); !hostFailure {
				err = dynamicErrorCause(lexicon.ErrFODC0002, err, "xsl:merge cannot load %q: %v", uri, err)
			}

			yield(streamMergeRow{}, err)

			return
		}

		options, input := ec.sourceStreamInput(ctx, reader, resolved)
		if options.AllowDTD {
			replay, hasDTD, err := options.ProbeDTD(ctx, input)
			if err != nil {
				yield(streamMergeRow{}, documentParsingError(uri, errors.Join(err, reader.Close(), ctx.Err())))

				return
			}

			if hasDTD {
				if err := errors.Join(reader.Close(), ctx.Err()); err != nil {
					yield(streamMergeRow{}, documentParsingError(uri, err))
				} else {
					yield(streamMergeRow{}, ErrSourceStreamingUnavailable)
				}

				return
			}

			input = replay
		}

		more := true
		emit := func(row streamMergeRow) error {
			more = yield(row, nil)
			if more {
				return nil
			}

			return errStopDocumentStream
		}

		err, processingErr := ec.readStreamMergeRows(ctx, plan, options, input, emit)
		if err := errors.Join(err, reader.Close(), ctx.Err()); more && err != nil {
			if failure := preserveControlFailure(ctx, err); failure != nil {
				yield(streamMergeRow{}, failure)
			} else if processingErr != nil {
				yield(streamMergeRow{}, processingErr)
			} else {
				yield(streamMergeRow{}, documentParsingError(uri, err))
			}
		}
	}
}

func (ec *execContext) readStreamMergeRows(ctx context.Context, plan streamMergeSource, options xdm.ParseOptions, input io.Reader, emit func(streamMergeRow) error) (parseErr, processingErr error) {
	records := tree.RecordOptions{
		Limits: options.Limits, MaxInputBytes: int64(options.Limits.MaxBytes), KeepAncestorChain: true,
	}
	if plan.accumulators {
		return ec.readStreamMergeAccumulators(ctx, plan, options, input, records, emit)
	}

	_, parseErr = options.ReadSelectedRecords(ctx, input, records, plan.path, false, func(snapshot *tree.Document) error {
		var row streamMergeRow

		row, processingErr = ec.wrapStreamMergeRow(ctx, snapshot, len(plan.path))
		if processingErr != nil {
			return processingErr
		}

		return emit(row)
	})

	return parseErr, processingErr
}

func (ec *execContext) advanceStreamMergeCursor(ctx context.Context, state *streamMergeState, cursor *streamMergeCursor, retained int) error {
	if cursor.grounded != nil {
		cursor.advanceGrounded()

		return nil
	}

	previous := cursor.keys
	state.bufferedNodes -= cursor.size
	cursor.item, cursor.keys, cursor.size = nil, nil, 0

	row, err, ok := cursor.read()
	if err != nil {
		return err
	}

	if !ok {
		markCompletedSourceStream(ctx)

		return nil
	}

	item, size := row.item, row.size

	doc := item.Node.OwnerDocument()
	state.documents[xdm.NodeIdentity(doc)] = doc

	if len(ec.effectiveAccumulators()) != 0 && !ec.isStreamMergeAccumulatorTree(doc) {
		ec.registerStreamMergeAccumulatorTree(doc, nil)
	}

	keys, err := ec.streamMergeKeys(ctx, cursor.source.Keys, item, state.levels)
	if err != nil {
		if failure := preserveControlFailure(ctx, err); failure != nil {
			return failure
		}

		return ec.preferStreamMergeParseError(ctx, cursor, err)
	}

	if state.orderErr == nil && previous != nil && compareMergeKeyValues(previous, keys, state.orders) > 0 {
		state.orderErr = dynamicError(errCodeXTDE2220, "merge input is not sorted according to the declared merge key")
	}

	if size > state.nodeLimit-state.bufferedNodes-retained {
		return xpath.ErrNodeSetLimit
	}

	cursor.item, cursor.keys, cursor.size = item, keys, size
	state.bufferedNodes += size

	return nil
}

func (ec *execContext) preferStreamMergeParseError(ctx context.Context, cursor *streamMergeCursor, keyErr error) error {
	// The ordinary merge verifies well-formedness before inspecting keys.
	for {
		row, parseErr, ok := cursor.read()
		if parseErr != nil {
			return parseErr
		}

		if !ok {
			markCompletedSourceStream(ctx)

			return keyErr
		}

		ec.releaseStreamMergeAccumulatorTree(row.item.Node.OwnerDocument())
	}
}

func (ec *execContext) wrapStreamMergeRow(ctx context.Context, snapshot *tree.Document, depth int) (streamMergeRow, error) {
	if options := ec.inputParseOptions(); options != nil && options.BeforeWrap != nil {
		if err := options.BeforeWrap(ctx, snapshot); err != nil {
			return streamMergeRow{}, err
		}
	}

	doc, err := xdm.WrapDocument(ctx, snapshot)
	if err != nil {
		return streamMergeRow{}, err
	}

	uri := tree.BaseURI(snapshot)
	xdm.SetNodeBaseURI(doc, uri)

	node := xdm.Node(doc.DocumentElement())
	for range depth - 1 {
		if node == nil {
			return streamMergeRow{}, tree.ErrMalformed
		}

		node = node.FirstChild()
	}

	if node == nil {
		return streamMergeRow{}, tree.ErrMalformed
	}

	if len(ec.effectiveStripSpace()) != 0 {
		preserve := childXMLSpacePreserve(node, tree.RecordParentPreservesSpace(snapshot))
		ec.stripWhitespaceWithSpace(node, preserve, nil)
	}

	return streamMergeRow{item: xdm.NodeItem{Node: node}, size: streamGroupNodeCount(doc)}, nil
}

func (ec *execContext) collectStreamMergeGroup(ctx context.Context, state *streamMergeState, keys []mergeKeyValue, keep bool) (mergeGroup, error) {
	group := mergeGroup{byName: make(map[string]xdm.ItemSlice), key: mergeKeyValuesToSequence(keys)}
	nodes := 0

	for i := range state.cursors {
		cursor := &state.cursors[i]
		for cursor.item != nil && compareMergeKeyValues(cursor.keys, keys, state.orders) == 0 {
			if keep {
				if len(group.allItems) == state.nodeLimit {
					return mergeGroup{}, xpath.ErrNodeSetLimit
				}

				nodes += cursor.size
				group.allItems = append(group.allItems, cursor.item)

				if name := cursor.source.Name; name != "" {
					group.byName[name] = append(group.byName[name], cursor.item)
				}
			} else {
				ec.releaseStreamMergeItems(state, xdm.ItemSlice{cursor.item})
			}

			if err := ec.advanceStreamMergeCursor(ctx, state, cursor, nodes); err != nil {
				return mergeGroup{}, err
			}
		}
	}

	return group, nil
}

func (ec *execContext) releaseStreamMergeItems(state *streamMergeState, items xdm.ItemSlice) {
	if len(items) == 0 {
		return
	}

	var released map[uint64]struct{}
	if len(ec.keyTables) != 0 {
		released = make(map[uint64]struct{}, len(items))
	}

	for _, item := range items {
		member, ok := item.(xdm.NodeItem)
		if !ok {
			continue
		}

		root := xdm.NodeIdentity(xdm.DocumentRoot(member.Node))

		doc, temporary := state.documents[root]
		if !temporary {
			continue
		}

		delete(state.documents, root)
		ec.releaseStreamMergeAccumulatorTree(doc)

		if released != nil {
			released[root] = struct{}{}
		}
	}

	ec.discardStreamMergeKeyTables(released)
}

func (ec *execContext) discardStreamMergeDocuments(documents map[uint64]*xdm.Document) {
	released := make(map[uint64]struct{}, len(documents))
	for id, doc := range documents {
		released[id] = struct{}{}

		ec.releaseStreamMergeAccumulatorTree(doc)
	}

	ec.discardStreamMergeKeyTables(released)
}

func (ec *execContext) discardStreamMergeKeyTables(documents map[uint64]struct{}) {
	if len(documents) == 0 {
		return
	}

	for name, table := range ec.keyTables {
		if _, temporary := documents[table.documentID]; temporary {
			delete(ec.keyTables, name)
		}
	}
}

func (ec *execContext) streamMergeNodeLimit() int {
	if options := ec.inputParseOptions(); options != nil && options.Limits.MaxNodes > 0 {
		return options.Limits.MaxNodes
	}

	return tree.DefaultLimits().MaxNodes
}

func (ec *execContext) executeStreamMergeAction(ctx context.Context, inst *mergeInst, group mergeGroup, position int) error {
	state, restoreFunctions := ec.installMergeFunctions(ctx, inst.Sources)
	defer restoreFunctions()
	defer ec.withoutTemplateRule()()
	defer ec.restoreExecutionFocus(ec.captureExecutionFocus())
	defer ec.forkRecordOrder()()

	savedInMerge := ec.inMergeAction
	defer func() { ec.inMergeAction = savedInMerge }()

	state.group = group
	ec.position, ec.size = position, -1
	ec.setMergeFocus(group.allItems[0])
	ec.inMergeAction = true

	return ec.executeSequenceConstructor(ctx, inst.Action)
}
