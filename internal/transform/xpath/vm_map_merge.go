package xpath

import (
	"context"
	"strings"

	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/transform/xdm"
)

// Build a map directly from a for expression whose return is a single
// map:entry call. Neither a temporary map for each binding nor a sequence of
// those maps is needed. The domain, entry arguments and final map retain their
// ordinary evaluation order and resource limits.
func (v *vm) callMapMergeFor(ctx context.Context, ec *evalContext, call FunctionCall) (xdm.Sequence, bool, error) {
	const (
		mapMerge = "merge"
		mapEntry = "entry"
	)

	if len(call.Args) != builtinArityOne || !isBuiltinMapCall(ec, call, mapMerge) {
		return nil, false, nil
	}

	forExpr, ok := instructionExpr[FLWORExpr](v, call.Args[0])
	if !ok || len(forExpr.Clauses) != 1 {
		return nil, false, nil
	}

	if _, ok := forExpr.Clauses[0].(ForClause); !ok {
		return nil, false, nil
	}

	entry, ok := instructionExpr[FunctionCall](v, forExpr.Return)
	if !ok || len(entry.Args) != builtinArityTwo || !isBuiltinMapCall(ec, entry, mapEntry) {
		return nil, false, nil
	}

	for _, arg := range entry.Args {
		if _, placeholder := arg.(PlaceholderExpr); placeholder {
			return nil, false, nil
		}
	}

	entryTypes := lookupFunctionSignature(ec.version, NSMap, mapEntry, builtinArityTwo)
	if entryTypes == nil {
		return nil, false, nil
	}

	// The merge's argument still occupies the ordinary FLWOR frame.
	inner := *ec
	inner.depth++

	if inner.maxRecursionDepth > disabledLocalRecursionLimit && inner.depth > inner.maxRecursionDepth {
		return nil, true, ErrRecursionLimit
	}

	builder := xdm.NewMapBuilder(xdm.MergeUseFirst, 0)
	emitted := 0

	consume := tupleConsumerFunc(func(scope *variableScope) error {
		oldScope := inner.pushScope(scope)
		emitted++

		err := v.addMapEntry(ctx, &inner, builder, entry, entryTypes.ParamTypes, emitted)
		inner.restoreScope(oldScope)

		return err
	})
	if err := iterateFLWORClauses(v.evalExpr, ctx, &inner, forExpr.Clauses, 0, inner.vars, consume); err != nil {
		return nil, true, err
	}

	return xdm.ItemSlice{builder.Build()}, true, ctx.Err()
}

func isBuiltinMapCall(ec *evalContext, call FunctionCall, name string) bool {
	if call.Prefix == "" {
		local, ok := strings.CutPrefix(call.Name, lexicon.EQNamePrefix+NSMap+"}")
		if !ok || local != name {
			return false
		}
	} else {
		if call.Name != name {
			return false
		}

		namespace, err := resolvePrefix(ec, call.Prefix)
		if err != nil || namespace != NSMap {
			return false
		}
	}

	return functionVisible(ec.version, NSMap, name, len(call.Args)) && ec.fnsNS[QualifiedName{URI: NSMap, Name: name}] == nil
}

func (v *vm) addMapEntry(ctx context.Context, ec *evalContext, builder *xdm.MapBuilder, entry FunctionCall, params []xdm.SequenceType, emitted int) error {
	ec.depth++
	defer func() { ec.depth-- }()

	if ec.maxRecursionDepth > disabledLocalRecursionLimit && ec.depth > ec.maxRecursionDepth {
		return ErrRecursionLimit
	}

	var args [builtinArityTwo]xdm.Sequence

	for i, arg := range entry.Args {
		value, err := v.evalExpr(ctx, ec, arg)
		if err != nil {
			return err
		}

		args[i] = enrichNodeItems(ctx, ec, value)
	}

	for i, arg := range args {
		value, err := coerceFuncallArg(ctx, arg, params[i], "entry", i, ec)
		if err != nil {
			return err
		}

		args[i] = value
	}

	key, err := extractSingleAtomicArg(args[0], "map:entry key")
	if err != nil {
		return err
	}

	if err := fnCountOp(ctx, ec); err != nil {
		return err
	}

	// Each tuple contributes one entry to the conceptual merge input, even
	// when its key is a duplicate. Preserve the ordinary sequence cap.
	if ec.maxNodes > disabledSequenceLimit && emitted > ec.maxNodes {
		return ErrNodeSetLimit
	}

	if err := builder.Add(key, args[1]); err != nil {
		return err
	}

	if builder.Size() > fnMaxNodes(ec) {
		return ErrBudget
	}

	return nil
}
