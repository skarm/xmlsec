package xslt

import (
	"context"
	"math/big"

	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/transform/xdm"
	"github.com/skarm/xmlsec/internal/transform/xpath"
)

const streamMergeConcat = "concat"

type streamMergeLevel struct {
	level resolvedLevel
	mode  dataTypeMode
	kind  string
}

func (ec *execContext) compatibleStreamMergeKeys(sources []*mergeSource) bool {
	for i, first := range sources[0].Keys {
		if first.DataType != "" {
			continue
		}

		kind := ec.streamMergeKeyType(first.Select)
		if kind == "" {
			return false
		}

		for _, source := range sources[1:] {
			if ec.streamMergeKeyType(source.Keys[i].Select) != kind {
				return false
			}
		}
	}

	return true
}

// Auto comparison mode is inferred over the entire key column in the
// ordinary path. Streaming is possible when each definition guarantees
// the same comparison class for every nonempty key.
func (ec *execContext) streamMergeKeyType(expr *xpath.Expression) string {
	if expr == nil {
		return ""
	}

	if call, ok := forkFunctionCall(expr.AST()); ok && len(call.Args) == 1 {
		if name, builtin := expr.StreamingFunction(call); builtin && name == lexicon.FnAccumulatorBefore {
			return ec.streamMergeAccumulatorKeyType(call.Args[0])
		}
	}

	return streamMergeKeyExprType(expr, expr.AST())
}

// Use only the statically bound type of a named accumulator. An initial
// integer alone cannot guarantee the comparison class of later values.
func (ec *execContext) streamMergeAccumulatorKeyType(arg xpath.Expr) string {
	literal, ok := arg.(xpath.LiteralExpr)
	if !ok {
		return ""
	}

	name, ok := literal.Value.(string)
	if !ok || !xpath.ValidNCName(name) {
		return ""
	}

	def := ec.effectiveStylesheet().accumulators[name]
	if def == nil || !def.Streamable || def.Type == nil || def.Type.Occurrence != xdm.OccurrenceExactlyOne {
		return ""
	}

	atomic, ok := def.Type.ItemTest.(xdm.AtomicOrUnionType)
	if !ok {
		return ""
	}

	const schema = lexicon.EQNamePrefix + lexicon.NamespaceXSD + "}"
	switch atomic.Name {
	case schema + "integer", schema + "decimal":
		return xdm.TypeDecimal
	default:
		return ""
	}
}

func streamMergeKeyExprType(expr *xpath.Expression, syntax xpath.Expr) string {
	switch literal := syntax.(type) {
	case xpath.ContextItemExpr, *xpath.ContextItemExpr, xpath.LocationPath, *xpath.LocationPath:
		return xdm.TypeString
	case xpath.PathExpr:
		return streamMergeLocalPathType(literal.Filter)
	case *xpath.PathExpr:
		return streamMergeLocalPathType(literal.Filter)
	case xpath.FilterExpr:
		return streamMergeKeyExprType(expr, literal.Expr)
	case *xpath.FilterExpr:
		return streamMergeKeyExprType(expr, literal.Expr)
	case xpath.SequenceExpr:
		return streamMergeSequenceKeyType(expr, literal.Items)
	case xpath.LiteralExpr:
		switch literal.Value.(type) {
		case string:
			return xdm.TypeString
		case *big.Int, *big.Rat:
			return xdm.TypeDecimal
		case float64:
			return xdm.TypeDouble
		}
	}

	call, ok := forkFunctionCall(syntax)
	if !ok {
		return ""
	}

	name := expr.StreamingFunctionName(call)
	if name.URI == lexicon.NamespaceXSD {
		return streamMergeAtomicType(lexicon.PrefixXS + ":" + name.Name)
	}

	if _, builtin := expr.StreamingFunction(call); !builtin {
		return ""
	}

	switch name.Name {
	case fnNameString, streamMergeConcat, "translate", "normalize-space", "upper-case", "lower-case", streamFnLocalName, lexicon.FnName:
		return xdm.TypeString
	case "dateTime":
		return xdm.TypeDateTime
	case lexicon.TypeNumber:
		return xdm.TypeDouble
	case lexicon.ValueTrue, lexicon.ValueFalse:
		return xdm.TypeBoolean
	default:
		return ""
	}
}

func streamMergeSequenceKeyType(expr *xpath.Expression, items []xpath.Expr) string {
	if len(items) == 0 {
		return ""
	}

	kind := streamMergeKeyExprType(expr, items[0])
	for _, item := range items[1:] {
		if kind == "" || streamMergeKeyExprType(expr, item) != kind {
			return ""
		}
	}

	return kind
}

func streamMergeLocalPathType(start xpath.Expr) string {
	switch start.(type) {
	case xpath.ContextItemExpr, *xpath.ContextItemExpr:
		return xdm.TypeString
	default:
		return ""
	}
}

func streamMergeAtomicType(name string) string {
	switch name {
	case xdm.TypeDateTimeStamp:
		return xdm.TypeDateTime
	case xdm.TypeInteger, xdm.TypeDecimal:
		return xdm.TypeDecimal
	case xdm.TypeString, xdm.TypeDateTime, xdm.TypeDate, xdm.TypeTime, xdm.TypeFloat, xdm.TypeDouble:
		return name
	default:
		return ""
	}
}

func (ec *execContext) streamMergeLevels(ctx context.Context, keys, streamed []*mergeKey) ([]streamMergeLevel, []mergeKeyOrder, error) {
	collations, err := ec.resolveMergeCollations(ctx, keys)
	if err != nil {
		return nil, nil, err
	}

	levels := make([]streamMergeLevel, len(keys))
	orders := make([]mergeKeyOrder, len(keys))

	for i, key := range keys {
		level := streamMergeLevel{level: resolvedLevel{compare: collations[i]}, mode: dataTypeAuto}

		switch key.DataType {
		case lexicon.TypeNumber:
			level.mode, level.level.mode = dataTypeNumber, sortModeNumber
		case "":
			kind := ec.streamMergeKeyType(streamed[i].Select)

			level.kind = kind

			if kind != xdm.TypeString && kind != xdm.TypeBoolean {
				level.mode, level.level.mode, level.level.exact = dataTypeNumberAuto, sortModeNumber, true
				level.level.floatRank = sortFloatRank(xdm.AtomicValue{TypeName: kind})
			}
		default:
			level.mode = dataTypeText
		}

		levels[i] = level
		orders[i].desc = key.Order == lexicon.OutputDescending
	}

	return levels, orders, nil
}

func (ec *execContext) streamMergeKeys(ctx context.Context, definitions []*mergeKey, item xdm.Item, levels []streamMergeLevel) ([]mergeKeyValue, error) {
	defer ec.restoreExecutionFocus(ec.captureExecutionFocus())
	defer ec.forkRecordOrder()()

	saved := ec.evaluatingMergeKey
	defer func() { ec.evaluatingMergeKey = saved }()

	ec.position, ec.size = 1, 1
	ec.setMergeFocus(item)

	keys := make([]mergeKeyValue, len(definitions))
	for i, key := range definitions {
		if err := xpath.Charge(ctx, 1); err != nil {
			return nil, err
		}

		value, err := ec.evaluateSingleMergeKey(ctx, key, ec.contextNode)
		if err != nil {
			return nil, err
		}

		if err := ec.prepareStreamMergeKey(ctx, &value, &levels[i]); err != nil {
			return nil, err
		}

		keys[i] = value
	}

	return keys, nil
}

func (ec *execContext) prepareStreamMergeKey(ctx context.Context, key *mergeKeyValue, level *streamMergeLevel) error {
	mode := level.mode

	comparison, err := mergeComparisonValue(ctx, *key, &mode, ec.currentTime.Location())
	if err != nil {
		return err
	}

	key.comparison, key.level = comparison, &level.level
	roundStreamMergeKey(key)

	return nil
}

func roundStreamMergeKey(key *mergeKeyValue) {
	if key.level.exact && key.level.floatRank == sortNumericFloat {
		key.comparison.num = sortFloat32(key.comparison)
	}
}
