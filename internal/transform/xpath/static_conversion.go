package xpath

import (
	"github.com/skarm/xmlsec/internal/transform/xdm"
)

// IncompatibleAtomicResult returns the type of a mandatory result item
// that cannot undergo function conversion to the bound target. Only
// unconditional sequence members and standard signatures are inspected.
// An empty result means that runtime checking is still necessary.
func (e *Expression) IncompatibleAtomicResult(target xdm.SequenceType) string {
	want, ok := target.ItemTest.(xdm.AtomicOrUnionType)
	if !ok || e == nil || e.deferred != nil {
		return ""
	}

	required := resolveAtomicTypeName(AtomicTypeName(want), nil)
	if !xdm.IsKnownXSDType(required) || required == xdm.TypeAnyAtomicType {
		return ""
	}

	return e.incompatibleMember(e.astExpr(), required)
}

func (e *Expression) incompatibleMember(expr Expr, required string) string {
	switch item := derefExpr(expr).(type) {
	case SequenceExpr:
		for _, member := range item.Items {
			if actual := e.incompatibleMember(member, required); actual != "" {
				return actual
			}
		}
	case FunctionCall:
		name, builtin := e.StreamingFunction(item)
		if !builtin {
			return ""
		}

		for _, arg := range item.Args {
			if _, placeholder := arg.(PlaceholderExpr); placeholder {
				return ""
			}
		}

		sig := lookupFunctionSignature(e.version, NSFn, name, len(item.Args))
		if sig != nil && sig.ReturnType != nil {
			return incompatibleAtomicType(*sig.ReturnType, required)
		}
	}

	return ""
}

func incompatibleAtomicType(result xdm.SequenceType, required string) string {
	t, ok := result.ItemTest.(xdm.AtomicOrUnionType)
	if !ok || result.Occurrence != xdm.OccurrenceExactlyOne && result.Occurrence != xdm.OccurrenceOneOrMore {
		return ""
	}

	actual := resolveAtomicTypeName(AtomicTypeName(t), nil)
	if !xdm.IsKnownXSDType(actual) || actual == xdm.TypeAnyAtomicType || actual == xdm.TypeUntypedAtomic ||
		xdm.IsSubtypeOf(actual, required) || xdm.IsSubtypeOf(required, actual) {
		return ""
	}

	// Numeric promotion and anyURI-to-string are permitted by function conversion.
	if xdm.IsSubtypeOf(actual, xdm.TypeNumeric) && xdm.IsSubtypeOf(required, xdm.TypeNumeric) ||
		actual == xdm.TypeAnyURI && required == xdm.TypeString {
		return ""
	}

	return actual
}
