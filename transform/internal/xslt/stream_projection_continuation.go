package xslt

import (
	"slices"

	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/transform/xpath"
)

// An internal binding whose name cannot occur in a stylesheet.
const streamProjectionInput = "stream projection input"

const (
	streamFnHead        = "head"
	streamFnTail        = "tail"
	streamFnRemove      = "remove"
	streamFnSubsequence = "subsequence"
	streamFnOneOrMore   = "one-or-more"
)

func planStreamProjectionContinuation(expr *xpath.Expression) *streamConstructorProjection {
	branch := streamProjectionBranch{}

	wrapped, ok := branch.planContinuation(expr, expr.AST())
	if !ok {
		return nil
	}

	continuation, err := expr.CompileFragment(wrapped)
	if err != nil {
		return nil
	}

	return &streamConstructorProjection{expression: expr, whenTrue: branch, continuation: continuation}
}

func (p *streamProjectionBranch) planContinuation(expr *xpath.Expression, syntax xpath.Expr) (xpath.Expr, bool) {
	switch ast := syntax.(type) {
	case xpath.SequenceExpr:
		members := p.planContinuationMembers(expr, ast.Items)
		return xpath.SequenceExpr{Items: members}, members != nil
	case xpath.ArrayConstructorExpr:
		if !ast.SquareBracket {
			return nil, false
		}

		members := p.planContinuationMembers(expr, ast.Items)

		return xpath.ArrayConstructorExpr{Items: members, SquareBracket: true}, members != nil
	case xpath.FunctionCall:
		if !streamContinuationFunction(expr, ast) {
			return p.planContinuationSeed(expr, syntax)
		}

		operand, ok := p.planContinuation(expr, ast.Args[0])
		if !ok {
			return p.planContinuationSeed(expr, syntax)
		}

		ast.Args = slices.Clone(ast.Args)
		ast.Args[0] = operand

		return ast, true
	case xpath.LookupExpr:
		if !ast.All && compileStreamProjectionGroundedArm(expr, ast.Key) == nil {
			return nil, false
		}

		operand, ok := p.planContinuation(expr, ast.Expr)
		ast.Expr = operand

		return ast, ok
	case xpath.FilterExpr:
		for _, predicate := range ast.Predicates {
			if !streamContinuationLocal(expr, predicate) {
				return nil, false
			}
		}

		operand, ok := p.planContinuation(expr, ast.Expr)
		ast.Expr = operand

		return ast, ok
	case xpath.SimpleMapExpr:
		if !streamContinuationLocal(expr, ast.Right) {
			return nil, false
		}

		operand, ok := p.planContinuation(expr, ast.Left)
		ast.Left = operand

		return ast, ok
	case xpath.InstanceOfExpr:
		operand, ok := p.planContinuation(expr, ast.Expr)
		if !ok {
			return p.planContinuationSeed(expr, syntax)
		}

		ast.Expr = operand

		return ast, true
	case xpath.TreatAsExpr:
		operand, ok := p.planContinuation(expr, ast.Expr)
		ast.Expr = operand

		return ast, ok
	case xpath.CastExpr:
		operand, ok := p.planContinuation(expr, ast.Expr)
		ast.Expr = operand

		return ast, ok
	case xpath.CastableExpr:
		operand, ok := p.planContinuation(expr, ast.Expr)
		ast.Expr = operand

		return ast, ok
	default:
		return p.planContinuationSeed(expr, syntax)
	}
}

func (p *streamProjectionBranch) planContinuationSeed(expr *xpath.Expression, syntax xpath.Expr) (xpath.Expr, bool) {
	var branch streamProjectionBranch
	if !branch.plan(expr, syntax, "", streamProjectionSequence) || len(branch.path) == 0 {
		return nil, false
	}

	*p = branch

	return xpath.VariableExpr{Name: streamProjectionInput}, true
}

func streamContinuationLocal(expr *xpath.Expression, syntax xpath.Expr) bool {
	local, err := expr.CompileFragment(syntax)

	return err == nil && boundedStreamProjectionExpression(local, streamModeUse{position: true, knownSize: true, withVariables: true})
}

func streamContinuationFunction(expr *xpath.Expression, call xpath.FunctionCall) bool {
	if len(call.Args) == 0 {
		return false
	}

	if streamProjectionAggregate(expr, call) != "" {
		return true
	}

	if len(call.Args) > 1 && compileStreamProjectionGroundedArm(expr, xpath.SequenceExpr{Items: call.Args[1:]}) == nil {
		return false
	}

	if name, builtin := expr.StreamingFunction(call); builtin {
		switch name {
		case fnNameRound, "abs", "floor", "ceiling", lexicon.FnFormatNumber,
			"insert-before", streamFnRemove, streamFnSubsequence, streamFnHead, streamFnTail, "reverse",
			"deep-equal", streamFnOneOrMore, "zero-or-one", "exactly-one":
			return true
		}
	}

	ref := expr.StreamingFunctionName(call)

	return len(call.Args) == 1 && (ref.URI == xpath.NSArray && ref.Name == "size" ||
		ref.URI == lexicon.NamespaceXSD && ref.Name == lexicon.TypeInteger)
}

func (p *streamProjectionBranch) planContinuationMembers(expr *xpath.Expression, operands []xpath.Expr) []xpath.Expr {
	for i, operand := range operands {
		var branch streamProjectionBranch

		// Sequence mode admits only atomic projections and explicit copies,
		// so the continuation receives real values without source tree shells.
		if binding, ok := branch.planContinuation(expr, operand); ok {
			tail := operands[i+1:]
			if len(tail) != 0 && compileStreamProjectionGroundedArm(expr, xpath.SequenceExpr{Items: tail}) == nil {
				return nil
			}

			parts := slices.Clone(operands)
			parts[i] = binding
			*p = branch

			return parts
		}

		// Before the input hole, admit only literals so that a deferred
		// dynamic error in the read cannot bypass an earlier XPath error.
		if _, literal := operand.(xpath.LiteralExpr); !literal {
			return nil
		}
	}

	return nil
}
