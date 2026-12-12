package xslt

import (
	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/transform/xpath"
)

// Constructor expressions evaluated on the source shell may refer to
// grounded values. They must not navigate from the shell or invoke code
// that can inspect its missing children.
func streamProjectionIndependent(expr *xpath.Expression) bool {
	if motionlessSourceExpression(expr) {
		return true
	}

	valid := true

	xpath.WalkExpr(expr.AST(), func(node xpath.Expr) bool {
		switch value := node.(type) {
		case xpath.ContextItemExpr, xpath.RootExpr, xpath.LocationPath, xpath.PathExpr, xpath.PathStepExpr,
			xpath.UnaryLookupExpr, xpath.DynamicFunctionCall, xpath.NamedFunctionRef, xpath.InlineFunctionExpr, xpath.PlaceholderExpr:
			valid = false
		case xpath.FunctionCall:
			valid = valid && streamProjectionIndependentFunction(expr, value)
		}

		return valid
	})

	return valid
}

func streamProjectionIndependentFunction(expr *xpath.Expression, call xpath.FunctionCall) bool {
	if len(call.Args) == 0 {
		name, builtin := expr.StreamingFunction(call)

		return builtin && (name == lexicon.ValueTrue || name == lexicon.ValueFalse)
	}

	if name, builtin := expr.StreamingFunction(call); builtin {
		return name != lexicon.FnCurrent && boundedStreamModeFunction(name, streamModeUse{})
	}

	ref := expr.StreamingFunctionName(call)

	return ref.URI == lexicon.NamespaceXSD
}
