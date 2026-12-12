package xslt

import (
	"context"
	"maps"
	"slices"

	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/transform/xdm"
	"github.com/skarm/xmlsec/internal/transform/xpath"
)

// An internal binding whose name cannot occur in a stylesheet.
const streamProjectionInput = "stream projection input"

const (
	streamFnHead         = "head"
	streamFnTail         = "tail"
	streamFnRemove       = "remove"
	streamFnSubsequence  = "subsequence"
	streamFnOneOrMore    = "one-or-more"
	streamFnInsertBefore = "insert-before"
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
		return p.planContinuationCall(expr, ast)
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

func (p *streamProjectionBranch) planContinuationCall(expr *xpath.Expression, call xpath.FunctionCall) (xpath.Expr, bool) {
	if name, builtin := expr.StreamingFunction(call); builtin && name == streamFnInsertBefore && len(call.Args) == 3 &&
		compileStreamProjectionGroundedArm(expr, xpath.SequenceExpr{Items: call.Args[:2]}) != nil {
		if operand, ok := p.planContinuation(expr, call.Args[2]); ok {
			call.Args = slices.Clone(call.Args)
			call.Args[2] = operand

			return call, true
		}
	}

	if streamContinuationFunction(expr, call) {
		if operand, ok := p.planContinuation(expr, call.Args[0]); ok {
			call.Args = slices.Clone(call.Args)
			call.Args[0] = operand

			return call, true
		}
	}

	return p.planContinuationSeed(expr, call)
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
			streamFnInsertBefore, streamFnRemove, streamFnSubsequence, streamFnHead, streamFnTail, "reverse",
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

		// Members independent of the source still run at their original
		// positions, including when reading produced a deferred XPath error.
		if compileStreamProjectionGroundedArm(expr, operand) == nil {
			return nil
		}
	}

	return nil
}

func (ec *execContext) evalStreamProjection(ctx context.Context, value streamForkValue, node xdm.Node) (*xpath.Result, error) {
	if value.continuation == nil {
		return xpath.SequenceResult(value.sequence), value.err
	}

	if value.err != nil {
		// Raise evaluation errors at the use of the internal value, so earlier
		// arguments or sequence members retain their ordinary error priority.
		resolver := streamProjectionErrorResolver{fallback: ec, err: value.err}
		eval := ec.withFocus(ec.scopedXPathEvaluator(ctx, false)).VariableResolver(resolver)

		if _, bound := ec.localVars.lookup(streamProjectionInput); bound {
			// An outer continuation can already have a value for this name.
			// Reuse the snapshot just collected by scopedXPathEvaluator.
			vars := maps.Clone(ec.cachedVarsMap)
			delete(vars, streamProjectionInput)
			eval = eval.Variables(vars)
		}

		return eval.Evaluate(ec.xpathContext(ctx), value.continuation, node)
	}

	ec.pushVarScope()
	defer ec.popVarScope()

	ec.setVar(streamProjectionInput, value.sequence)

	return ec.evalXPath(ctx, value.continuation, node)
}

type streamProjectionErrorResolver struct {
	fallback xpath.VariableResolver
	err      error
}

func (r streamProjectionErrorResolver) ResolveVariable(ctx context.Context, name string) (xdm.Sequence, bool, error) {
	if name == streamProjectionInput {
		return nil, false, r.err
	}

	return r.fallback.ResolveVariable(ctx, name)
}
