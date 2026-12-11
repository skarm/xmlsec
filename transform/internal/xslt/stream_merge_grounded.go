package xslt

import (
	"context"

	"github.com/skarm/xmlsec/internal/transform/xdm"
	"github.com/skarm/xmlsec/internal/transform/xpath"
)

func (ec *execContext) openGroundedMergeCursors(ctx context.Context, state *streamMergeState, source *mergeSource) error {
	selections, err := ec.gatherMergeSourceItems(ctx, source)
	if err != nil {
		return err
	}

	for i := range selections {
		selected := &selections[i]

		keys, err := ec.evaluateMergeKeys(ctx, selected, source.Keys)
		if err != nil {
			return err
		}

		selected.keys = keys

		state.cursors = append(state.cursors, streamMergeCursor{source: source, grounded: selected})
	}

	return nil
}

func (ec *execContext) prepareStreamMergeGroundedCursors(ctx context.Context, state *streamMergeState, definitions []*mergeKey) error {
	var (
		grounded  []mergeSourceItems
		live      []*streamMergeCursor
		hasStream bool
	)

	for i := range state.cursors {
		cursor := &state.cursors[i]
		if cursor.grounded != nil {
			grounded = append(grounded, *cursor.grounded)
			live = append(live, cursor)

			continue
		}

		hasStream = hasStream || cursor.item != nil
	}

	if len(grounded) == 0 {
		return nil
	}

	if hasStream {
		widenStreamMergeNumericLevels(grounded, state)
	}

	if err := ec.resolveStreamMergeGroundedComparisons(ctx, grounded, state.levels, definitions, hasStream); err != nil {
		return err
	}

	if err := prepareMergeSourceOrder(grounded, state.orders); err != nil && state.orderErr == nil {
		state.orderErr = err
	}

	for i, cursor := range live {
		cursor.grounded = &grounded[i]
		cursor.advanceGrounded()
	}

	return nil
}

func widenStreamMergeNumericLevels(grounded []mergeSourceItems, state *streamMergeState) {
	for i := range state.levels {
		level := &state.levels[i]
		if !xdm.IsSubtypeOf(level.kind, xdm.TypeNumeric) {
			continue
		}

		// Global comparison may promote values. Admit a mixed numeric
		// column only when an observed key establishes the highest rank.
		observedRank := -1

		for _, selection := range grounded {
			for _, row := range selection.keys {
				atom := row[i].atom
				if atom.IsNumeric() {
					observedRank = max(observedRank, sortFloatRank(atom))
				}
			}
		}

		for _, cursor := range state.cursors {
			if cursor.read != nil && cursor.item != nil && cursor.keys[i].atom.IsNumeric() {
				observedRank = max(observedRank, sortFloatRank(cursor.keys[i].atom))
			}
		}

		if observedRank >= level.level.floatRank {
			level.level.floatRank = observedRank
			level.kind = xdm.TypeNumeric

			for j := range state.cursors {
				cursor := &state.cursors[j]
				if cursor.read != nil && cursor.item != nil {
					roundStreamMergeKey(&cursor.keys[i])
				}
			}
		}
	}
}

func (ec *execContext) resolveStreamMergeGroundedComparisons(ctx context.Context, grounded []mergeSourceItems, levels []streamMergeLevel, definitions []*mergeKey, hasStream bool) error {
	if !hasStream {
		types := make([]string, len(definitions))
		collations := make([]func(a, b string) int, len(definitions))

		for i, definition := range definitions {
			types[i], collations[i] = definition.DataType, levels[i].level.compare
		}

		return ec.prepareMergeComparisons(ctx, grounded, types, collations)
	}

	for _, selection := range grounded {
		if err := ec.prepareGroundedStreamMergeKeys(ctx, selection.keys, levels); err != nil {
			return err
		}
	}

	return nil
}

func (ec *execContext) prepareGroundedStreamMergeKeys(ctx context.Context, keys [][]mergeKeyValue, levels []streamMergeLevel) error {
	for _, row := range keys {
		for i := range row {
			if err := xpath.Charge(ctx, 1); err != nil {
				return err
			}

			level, key := &levels[i], &row[i]
			if !streamGroundedMergeKeyCompatible(key.atom, level.kind) {
				return ErrSourceStreamingUnavailable
			}

			if err := ec.prepareStreamMergeKey(ctx, key, level); err != nil {
				return err
			}
		}
	}

	return nil
}

func streamGroundedMergeKeyCompatible(atom xdm.AtomicValue, kind string) bool {
	if kind == "" || atom.TypeName == "" {
		return true
	}

	if kind == xdm.TypeDecimal && xdm.IsAtomicSubtypeOf(atom, xdm.TypeDecimal) ||
		kind == xdm.TypeNumeric && atom.IsNumeric() {
		return true
	}

	if kind == xdm.TypeString && xdm.IsAtomicSubtypeOf(atom, xdm.TypeString) {
		return true
	}

	primitive := xdm.PromoteSchemaType(atom).TypeName
	switch primitive {
	case xdm.TypeUntypedAtomic, xdm.TypeAnyURI:
		return kind == xdm.TypeString
	case xdm.TypeBoolean:
		return kind == xdm.TypeBoolean
	default:
		return kind == streamMergeAtomicType(primitive)
	}
}

func (cursor *streamMergeCursor) advanceGrounded() {
	if cursor.position == len(cursor.grounded.items) {
		cursor.item, cursor.keys = nil, nil

		return
	}

	cursor.item, cursor.keys = cursor.grounded.items[cursor.position], cursor.grounded.keys[cursor.position]
	cursor.position++
}
