package xslt

import (
	"math/big"

	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/transform/xpath"
)

// An iteration has a positive position. A sole conditional whose test can
// never hold needs no population, even if the body contains side effects.
func unreachableForEachBody(body []instruction) bool {
	bound, known := positionGuardUpperBound(body)
	return len(body) != 0 && known && bound == 0
}

// positionGuardUpperBound reports the last positive focus position at which
// the body could execute work. Only a sole conditional with a pure,
// statically bounded test may exclude all later positions.
func positionGuardUpperBound(body []instruction) (int, bool) {
	if len(body) == 0 {
		return 0, true
	}

	if len(body) != 1 {
		return 0, false
	}

	conditional, ok := body[0].(*ifInst)
	if !ok {
		return 0, false
	}

	test, ok := conditional.Test.AST().(xpath.BinaryExpr)
	if !ok {
		return 0, false
	}

	if isPositionCall(test.Left) {
		switch test.Op {
		case xpath.TokenEquals, xpath.TokenEq, xpath.TokenLessEq, xpath.TokenLe:
			return positionGuardLiteral(test.Right, false)
		case xpath.TokenLess, xpath.TokenLt:
			return positionGuardLiteral(test.Right, true)
		}
	}

	if isPositionCall(test.Right) {
		switch test.Op {
		case xpath.TokenEquals, xpath.TokenEq, xpath.TokenGreaterEq, xpath.TokenGe:
			return positionGuardLiteral(test.Left, false)
		case xpath.TokenGreater, xpath.TokenGt:
			return positionGuardLiteral(test.Left, true)
		}
	}

	return 0, false
}

func isPositionCall(expr xpath.Expr) bool {
	call, ok := expr.(xpath.FunctionCall)

	return ok && call.Prefix == "" && call.Name == lexicon.FnPosition && len(call.Args) == 0
}

// Restrict the proof to small exact integers, for which backwards compatible
// numeric comparisons and ordinary XPath comparisons agree.
func positionGuardLiteral(expr xpath.Expr, exclusive bool) (int, bool) {
	negative := false

	if unary, ok := expr.(xpath.UnaryExpr); ok {
		negative = unary.Negate
		expr = unary.Operand
	}

	literal, ok := expr.(xpath.LiteralExpr)
	if !ok {
		return 0, false
	}

	integer, ok := literal.Value.(*big.Int)
	if !ok || integer.BitLen() > 31 {
		return 0, false
	}

	bound := int(integer.Int64())
	if negative {
		bound = -bound
	}

	if exclusive && bound > 0 {
		bound--
	}

	return max(bound, 0), true
}
