//nolint:testpackage // Tests private evaluator work accounting.
package xpath

import (
	"math/big"
	"testing"

	"github.com/skarm/xmlsec/internal/transform/xdm"
)

func TestSequencePredicateIndexesExactInteger(t *testing.T) {
	t.Parallel()

	const sequenceSize = 10000
	tests := []struct {
		name, source string
		index        xdm.Sequence
		size         int
		want         int64
	}{
		{name: "bound integer", source: "$items[$index]", index: xdm.SingleInteger(sequenceSize - 1), size: 1, want: sequenceSize - 1},
		{name: "integer literal", source: "$items[128]", size: 1, want: 128},
		{name: "negative", source: "$items[$index]", index: xdm.SingleInteger(-1)},
		{name: "integer above position limits", source: "$items[$index]", index: xdm.SingleIntegerBig(new(big.Int).Lsh(big.NewInt(1), 100))},
		{name: "empty input leaves predicate unevaluated", source: "()[$notBound]"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			compiled, err := NewCompiler().Language(31, nil).Compile(tt.source)
			if err != nil {
				t.Fatal(err)
			}

			ctx := WithBudget(t.Context(), 40, sequenceSize, 2000, 32)
			eval := NewEvaluator(DefaultEvaluatorOptions).Variables(map[string]xdm.Sequence{
				"items": xdm.NewRangeSequence(1, sequenceSize),
				"index": tt.index,
			})
			result, err := eval.Evaluate(ctx, compiled, nil)
			if err != nil || xdm.SequenceLen(result.Sequence()) != tt.size {
				t.Fatalf("result %v error %v, want %d items", result, err, tt.size)
			}

			if tt.size == 1 {
				item, ok := result.Sequence().Get(0).(xdm.AtomicValue)
				if !ok || !item.BigInt().IsInt64() || item.BigInt().Int64() != tt.want {
					t.Fatalf("index selected %v, want %d", item, tt.want)
				}
			}
		})
	}
}

func TestSequencePredicateRetainsNonintegerRules(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		expression string
		size       int
	}{
		{expression: "let $p := 1.000000000000000000000000000001 return (1, 2, 3)[$p]"},
		{expression: "let $p := true() return (1, 2, 3)[$p]", size: 3},
		{expression: "let $p := 3e0 return (1, 2, 3)[$p]", size: 1},
	} {
		t.Run(tt.expression, func(t *testing.T) {
			t.Parallel()

			compiled, err := NewCompiler().Language(31, nil).Compile(tt.expression)
			if err != nil {
				t.Fatal(err)
			}

			result, err := NewEvaluator(DefaultEvaluatorOptions).Evaluate(t.Context(), compiled, nil)
			if err != nil || xdm.SequenceLen(result.Sequence()) != tt.size {
				t.Fatalf("result %v error %v, want %d items", result, err, tt.size)
			}
		})
	}
}
