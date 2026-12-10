// Derived from lestrrat-go/helium at 7362c0a70122a757780f4d0b545a9b370dead6ab.
// Copyright (c) 2015 lestrrat. MIT License; see licenses/MIT-helium.txt at the repository root.

package xpath

import (
	"context"
	"fmt"

	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/transform/internal/xdm"
)

func lookupFunctionsMap(name string) (*builtinFunc, bool) {
	// Local dispatch names belong to the map namespace, independently of fn: and array:.
	const (
		fnNameMapMerge    = "merge"
		fnNameMapSize     = "size"
		fnNameMapKeys     = "keys"
		fnNameMapGet      = "get"
		fnNameMapPut      = "put"
		fnNameMapEntry    = "entry"
		fnNameMapFind     = "find"
		fnNameMapContains = "contains"
	)

	switch name {
	case fnNameMapMerge:
		return &builtinFunc{name: name, min: builtinArityOne, max: builtinArityTwo, fn: fnMapMerge}, true
	case fnNameMapSize:
		return &builtinFunc{name: name, min: builtinArityOne, max: builtinArityOne, fn: fnMapSize}, true
	case fnNameMapKeys:
		return &builtinFunc{name: name, min: builtinArityOne, max: builtinArityOne, fn: fnMapKeys}, true
	case fnNameMapContains:
		return &builtinFunc{name: name, min: builtinArityTwo, max: builtinArityTwo, fn: fnMapContains}, true
	case fnNameMapGet:
		return &builtinFunc{name: name, min: builtinArityTwo, max: builtinArityTwo, fn: fnMapGet}, true
	case fnNameMapPut:
		return &builtinFunc{name: name, min: builtinArityThree, max: builtinArityThree, fn: fnMapPut}, true
	case fnNameMapEntry:
		return &builtinFunc{name: name, min: builtinArityTwo, max: builtinArityTwo, fn: fnMapEntry}, true
	case nameRemove:
		return &builtinFunc{name: name, min: builtinArityTwo, max: builtinArityTwo, fn: fnMapRemove}, true
	case nameForEach:
		return &builtinFunc{name: name, min: builtinArityTwo, max: builtinArityTwo, fn: fnMapForEach}, true
	case fnNameMapFind:
		return &builtinFunc{name: name, min: builtinArityTwo, max: builtinArityTwo, fn: fnMapFind}, true
	}

	return nil, false
}

func extractMap(seq xdm.Sequence) (xdm.MapItem, error) {
	if xdm.SequenceLen(seq) != singletonFunctionArgument {
		return xdm.MapItem{}, &xdm.Error{Code: lexicon.ErrXPTY0004, Message: "expected single map"}
	}

	m, ok := seq.Get(0).(xdm.MapItem)
	if !ok {
		return xdm.MapItem{}, &xdm.Error{Code: lexicon.ErrXPTY0004, Message: fmt.Sprintf("expected map, got %T", seq.Get(0))}
	}

	return m, nil
}

func fnMapMerge(ctx context.Context, args []xdm.Sequence) (xdm.Sequence, error) {
	// Additional duplicates policies supplement the existing shared options.
	const (
		mapDuplicatesUseAny  = "use-any"
		mapDuplicatesCombine = "combine"
	)

	duplicates := xdm.MergeUseFirst

	if len(args) > builtinArityOne {
		if xdm.SequenceLen(args[1]) == 0 {
			return nil, &xdm.Error{Code: lexicon.ErrXPTY0004, Message: "map:merge: options argument must be a map, got empty sequence"}
		}

		if xdm.SequenceLen(args[1]) > singletonFunctionArgument {
			return nil, &xdm.Error{Code: lexicon.ErrXPTY0004, Message: "map:merge: options argument must be a single map"}
		}
		// The options map should contain "duplicates" key
		optMap, ok := args[1].Get(0).(xdm.MapItem)
		if !ok {
			return nil, &xdm.Error{Code: lexicon.ErrXPTY0004, Message: fmt.Sprintf("map:merge: options argument must be a map, got %T", args[1].Get(0))}
		}

		key := xdm.AtomicValue{TypeName: xdm.TypeString, Value: nameDuplicates}
		if val, found := optMap.Get(key); found {
			// Per F&O 3.1 option conventions, the 'duplicates' value is type
			// xs:string and is converted with the function conversion rules.
			// So xs:string subtypes (xs:NCName, ...), xs:anyURI, xs:untypedAtomic,
			// and a single-item array all coerce to a string. An empty, multi-item,
			// or non-convertible value retains the function conversion error.
			s, convErr := coerceDuplicatesOption(ctx, val)
			if convErr != nil {
				return nil, convErr
			}

			switch s {
			case duplicatesUseFirst:
				duplicates = xdm.MergeUseFirst
			case nameUseLast:
				duplicates = xdm.MergeUseLast
			case mapDuplicatesUseAny:
				// use-any allows the implementation to pick any value;
				// reusing use-first behavior is conformant.
				duplicates = xdm.MergeUseFirst
			case duplicatesReject:
				duplicates = xdm.MergeReject
			case mapDuplicatesCombine:
				duplicates = xdm.MergeCombine
			default:
				return nil, &xdm.Error{Code: errCodeFOJS0005, Message: fmt.Sprintf("map:merge: invalid value for 'duplicates' option: %q", s)}
			}
		}
	}

	return mergeMapSequence(ctx, args[0], duplicates)
}

func mergeMapSequence(ctx context.Context, maps xdm.Sequence, duplicates xdm.MergePolicy) (xdm.Sequence, error) {
	ec := getFnContext(ctx)

	var combinedLengths map[xdm.MapKey]int
	if duplicates == xdm.MergeCombine {
		combinedLengths = make(map[xdm.MapKey]int)
	}

	builder := xdm.NewMapBuilder(duplicates, xdm.SequenceLen(maps))
	for item := range xdm.SequenceItems(maps) {
		if err := fnCountOp(ctx, ec); err != nil {
			return nil, err
		}

		m, ok := item.(xdm.MapItem)
		if !ok {
			return nil, &xdm.Error{Code: lexicon.ErrXPTY0004, Message: "map:merge requires sequence of maps"}
		}

		mergeErr := m.ForEachView(func(key xdm.AtomicValue, value xdm.Sequence) error {
			if err := fnCountOp(ctx, ec); err != nil {
				return err
			}

			if err := prepareMergedValue(ctx, ec, combinedLengths, key, value); err != nil {
				return err
			}

			if err := builder.Add(key, value); err != nil {
				return err
			}

			if builder.Size() > fnMaxNodes(ec) {
				return ErrBudget
			}

			return nil
		})
		if mergeErr != nil {
			return nil, mergeErr
		}
	}

	return xdm.ItemSlice{builder.Build()}, nil
}

// Combining duplicate values uses a builder-owned buffer with amortized append.
// Bound the accumulated size and charge incoming items before copying them.
func prepareMergedValue(ctx context.Context, ec *evalContext, lengths map[xdm.MapKey]int, key xdm.AtomicValue, value xdm.Sequence) error {
	if lengths == nil {
		return nil
	}

	normalized := xdm.NormalizeMapKey(key)
	previous := lengths[normalized]

	incoming := xdm.SequenceLen(value)
	if incoming > fnMaxNodes(ec)-previous {
		return ErrBudget
	}

	total := previous + incoming
	if err := fnCountOps(ctx, ec, max(minimumMapValueWork, incoming)); err != nil {
		return err
	}

	lengths[normalized] = total

	return nil
}

// coerceDuplicatesOption applies the required xs:string option type before
// validating its permitted values (F&O 3.1 sections 1.5 and 17.1.2).
func coerceDuplicatesOption(ctx context.Context, val xdm.Sequence) (string, error) {
	converted, err := coerceFuncallArg(ctx, val, stAtomic(xdm.TypeString, xdm.OccurrenceExactlyOne), "map:merge duplicates option", 0, getFnContext(ctx))
	if err != nil {
		return "", err
	}

	atom, ok := converted.Get(0).(xdm.AtomicValue)
	if !ok {
		return "", &xdm.Error{Code: lexicon.ErrXPTY0004, Message: "map:merge duplicates option did not yield an atomic value"}
	}

	return atomicToString(atom)
}

func fnMapSize(_ context.Context, args []xdm.Sequence) (xdm.Sequence, error) {
	m, err := extractMap(args[0])
	if err != nil {
		return nil, err
	}

	return xdm.SingleInteger(int64(m.Size())), nil
}

func fnMapKeys(ctx context.Context, args []xdm.Sequence) (xdm.Sequence, error) {
	const mapKeyCancellationInterval = 256

	m, err := extractMap(args[0])
	if err != nil {
		return nil, err
	}

	ec := getFnContext(ctx)
	if m.Size() > fnMaxNodes(ec) {
		return nil, ErrNodeSetLimit
	}

	if err := fnCountOps(ctx, ec, m.Size()); err != nil {
		return nil, err
	}

	result := make(xdm.ItemSlice, 0, m.Size())

	err = m.ForEachView(func(key xdm.AtomicValue, _ xdm.Sequence) error {
		if len(result)%mapKeyCancellationInterval == 0 {
			if err := ctx.Err(); err != nil {
				return err
			}
		}

		result = append(result, xdm.CloneMapKey(key))

		return nil
	})
	if err != nil {
		return nil, err
	}

	return result, nil
}

func fnMapContains(_ context.Context, args []xdm.Sequence) (xdm.Sequence, error) {
	m, err := extractMap(args[0])
	if err != nil {
		return nil, err
	}

	ka, err := extractSingleAtomicArg(args[1], "map:contains")
	if err != nil {
		return nil, err
	}

	return xdm.SingleBoolean(m.Contains(ka)), nil
}

func fnMapGet(ctx context.Context, args []xdm.Sequence) (xdm.Sequence, error) {
	m, err := extractMap(args[0])
	if err != nil {
		return nil, err
	}

	if xdm.SequenceLen(args[1]) == 0 {
		return nil, &xdm.Error{Code: lexicon.ErrXPTY0004, Message: "map:get requires a key argument"}
	}

	if xdm.SequenceLen(args[1]) > singletonFunctionArgument {
		return nil, &xdm.Error{Code: lexicon.ErrXPTY0004, Message: "map:get key must be a single atomic value"}
	}

	ka, err := AtomizeItem(args[1].Get(0))
	if err != nil {
		return nil, err
	}
	// Borrow the stored value WITHOUT cloning (get0), then drain it through
	// appendBoundedClonedSeq so maxNodes / OpLimit / cancellation fire BEFORE the
	// value is materialized. Public Get deep-clones by materializing eagerly,
	// which would defeat the bound for a borrowed lazy value (and panic if its
	// Materialize panics). Cloning each appended item keeps value semantics, so
	// mutating the result cannot reach the source map.
	val, ok := m.GetView(ka)
	if !ok {
		return nil, nil
	}

	ec := getFnContext(ctx)

	return appendBoundedClonedSeq(ctx, ec, nil, val, fnMaxNodes(ec))
}

func fnMapPut(ctx context.Context, args []xdm.Sequence) (xdm.Sequence, error) {
	m, err := extractMap(args[0])
	if err != nil {
		return nil, err
	}

	ka, err := extractSingleAtomicArg(args[1], "map:put key")
	if err != nil {
		return nil, err
	}

	ec := getFnContext(ctx)
	if m.Size() >= fnMaxNodes(ec) && !m.Contains(ka) {
		return nil, ErrNodeSetLimit
	}

	if err := fnCountOps(ctx, ec, max(minimumMapValueWork, xdm.SequenceLen(args[2]))); err != nil {
		return nil, err
	}

	return xdm.ItemSlice{m.Put(ka, args[2])}, nil
}

func fnMapEntry(_ context.Context, args []xdm.Sequence) (xdm.Sequence, error) {
	ka, err := extractSingleAtomicArg(args[0], "map:entry key")
	if err != nil {
		return nil, err
	}

	return xdm.ItemSlice{xdm.SingleEntryMap(ka, args[1])}, nil
}

func fnMapRemove(ctx context.Context, args []xdm.Sequence) (xdm.Sequence, error) {
	m, err := extractMap(args[0])
	if err != nil {
		return nil, err
	}

	ec := getFnContext(ctx)
	for i := range xdm.SequenceLen(args[1]) {
		if err := fnCountOp(ctx, ec); err != nil {
			return nil, err
		}

		ka, err := AtomizeItem(args[1].Get(i))
		if err != nil {
			return nil, err
		}

		if size := m.Size(); size > 1 {
			if !m.Contains(ka) {
				continue
			}
			// Removing an existing key rebuilds the entries and index.
			if err := fnCountOps(ctx, ec, size); err != nil {
				return nil, err
			}
		}

		m = m.Remove(ka)
	}

	return xdm.ItemSlice{m}, nil
}

func fnMapForEach(ctx context.Context, args []xdm.Sequence) (xdm.Sequence, error) {
	m, err := extractMap(args[0])
	if err != nil {
		return nil, err
	}

	fi, err := extractFunctionItem(args[1])
	if err != nil {
		return nil, err
	}

	ec := getFnContext(ctx)
	maxNodes := fnMaxNodes(ec)

	var result xdm.ItemSlice
	// Iterate without cloning (forEach0) so a borrowed lazy value is never
	// materialized by ForEach's clone before the bound/op guards run. For each
	// entry: bound the value length against maxNodes and charge the value's
	// length (min 1) of ops BEFORE cloning the key/value into the callback, so a
	// pathological lazy value is rejected, and never eagerly materialized.
	mapErr := m.ForEachView(func(k xdm.AtomicValue, v xdm.Sequence) error {
		vLen := xdm.SequenceLen(v)
		if maxNodes > 0 && vLen > maxNodes {
			return ErrNodeSetLimit
		}

		if err := fnCountOps(ctx, ec, max(vLen, minimumMapValueWork)); err != nil {
			return err
		}

		r, err := fi.Invoke(ctx, []xdm.Sequence{xdm.ItemSlice{xdm.CloneMapKey(k)}, xdm.CloneSequence(v)})
		if err != nil {
			return err
		}

		result, err = appendBoundedSeq(ctx, ec, result, r, maxNodes)
		if err != nil {
			return err
		}

		return nil
	})
	if mapErr != nil {
		return nil, mapErr
	}

	return result, nil
}

func fnMapFind(ctx context.Context, args []xdm.Sequence) (xdm.Sequence, error) {
	ka, err := extractSingleAtomicArg(args[1], "map:find key")
	if err != nil {
		return nil, err
	}

	ec := getFnContext(ctx)
	maxNodes := fnMaxNodes(ec)

	results, err := mapFindIter(ctx, ec, maxNodes, args[0], ka)
	if err != nil {
		return nil, err
	}

	return xdm.ItemSlice{xdm.NewArray(results)}, nil
}

// mapFindIter searches for a key in maps within items. Per XPath 3.1, map:find
// searches recursively through maps and arrays, in document order. The walk is
// performed iteratively with an explicit work stack, and never recursively, so
// a pathologically nested input cannot exhaust the goroutine stack when no op
// limit is set. The traversal charges an op per item and bounds the accumulated
// result item count so a deeply or widely nested input cannot exhaust resources.
//
// Each frame is a one-item-at-a-time cursor over a list of sequences: the root
// input, an array's members, or — for maps — the map's own entries accessed in
// place (so a wide map is never copied into a temporary []Sequence). Items are
// consumed via Sequence.Get so a lazy value/member sequence is never expanded
// into a temporary slice. A matched value is looked up without cloning (get0)
// and its length bound-checked before it is cloned, so a borrowed lazy value is
// rejected, and never materialized. The stack is LIFO, so on descending into a
// nested map/array the parent frame is left in place beneath the child frame,
// yielding document order.
func mapFindIter(ctx context.Context, ec *evalContext, maxNodes int, root xdm.Sequence, key xdm.AtomicValue) ([]xdm.Sequence, error) {
	var results []xdm.Sequence
	// total counts items already accumulated across all matched value sequences,
	// so a single huge (possibly lazy) matched value is bounded the same as many
	// small matches.
	total := 0

	stack := []seqCursor{{members: []xdm.Sequence{root}}}
	for len(stack) > 0 {
		top := &stack[len(stack)-1]
		item, ok, skippedEmpty := top.next()
		// Charge one op per empty value the cursor stepped past, so scanning N
		// empty map values costs ~N ops and trips OpLimit. Without this a map
		// with thousands of empty values is searched for free even when no key
		// matches.
		if skippedEmpty > 0 {
			if err := fnCountOps(ctx, ec, skippedEmpty); err != nil {
				return nil, err
			}
		}

		if !ok {
			stack = stack[:len(stack)-1]
			continue
		}

		if err := fnCountOp(ctx, ec); err != nil {
			return nil, err
		}

		switch v := item.(type) {
		case xdm.MapItem:
			// The map's own match comes before its descendants in document order.
			// Look the value up WITHOUT cloning (get0) and bound-check its length
			// before materializing: a borrowed lazy value (e.g. a huge integer
			// range stored via map:entry, which does not clone) must be rejected
			// with ErrNodeSetLimit, and never materialized by the clone in Get.
			if val, found := v.GetView(key); found {
				// Each matched value becomes one member of the result array.
				// appendArrayMember bounds both the member count (many empty
				// matches must not exceed maxNodes members) and the item count (a
				// borrowed lazy value must be rejected before NewArray clones it),
				// and charges max(valLen, 1) ops so empty matches still cost an op.
				// The borrowed (uncloned) value is appended; the single defensive
				// clone happens once in NewArray(results) at the call site.
				var aerr error

				results, total, aerr = appendArrayMember(ctx, ec, maxNodes, results, total, val)
				if aerr != nil {
					return nil, aerr
				}
			}
			// Then descend into the map's values, in insertion order, iterating
			// the entries in place so a wide map is not duplicated into a
			// temporary []Sequence before traversal.
			stack = append(stack, seqCursor{mapEntries: v.EntriesView()})
		case xdm.ArrayItem:
			stack = append(stack, seqCursor{members: v.MembersView()})
		}
	}

	return results, nil
}
