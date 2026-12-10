package xpath

import (
	"context"

	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/transform/internal/xdm"
)

// JSONNull is the serialized value of an empty XDM sequence.
const JSONNull = jsonKindNull

// JSONSequenceItem implements the Serialization 3.1 cardinality rule for
// top-level values and container members. Empty sequences represent null.
func JSONSequenceItem(seq xdm.Sequence) (item xdm.Item, empty, valid bool) {
	switch xdm.SequenceLen(seq) {
	case 0:
		return nil, true, true
	case 1:
		return seq.Get(0), false, true
	default:
		return nil, false, false
	}
}

// ChargeJSONItem checks depth and charges one item visit. Callers account for
// their buffered or streaming output separately.
func ChargeJSONItem(ctx context.Context, depth int) error {
	if depth > DepthLimit(ctx, defaultSerializedValueDepth) {
		return ErrBudget
	}

	return Charge(ctx, serializedContainerVisitWork)
}

// JSONNames tracks the string values of member names before escaping or
// character mapping. Distinct XDM keys can have the same JSON name.
type JSONNames map[string]struct{}

// Add records a member name and reports whether it already occurred.
func (names JSONNames) Add(name string) (duplicate bool) {
	_, duplicate = names[name]
	names[name] = struct{}{}

	return duplicate
}

// JSONAtomicText returns the lexical value of an atom and whether it needs
// quoting. Numeric validity and output remain the caller's responsibility.
func JSONAtomicText(value xdm.AtomicValue) (text string, quoted bool, err error) {
	text, err = atomicToString(value)

	return text, !value.IsNumeric() && value.TypeName != xdm.TypeBoolean, err
}

// IsNonFiniteJSONNumber recognizes the non-finite lexical forms produced by
// XPath's atomic formatter. JSON numbers must be finite.
func IsNonFiniteJSONNumber(text string) bool {
	return text == lexicon.FloatNaN || text == lexicon.FloatINF || text == lexicon.FloatNegINF
}
