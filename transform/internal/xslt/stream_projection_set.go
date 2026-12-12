package xslt

import (
	"context"
	"io"
	"slices"

	"github.com/skarm/xmlsec/internal/transform/xdm"
	"github.com/skarm/xmlsec/internal/transform/xpath"
	"github.com/skarm/xmlsec/internal/tree"
)

type streamProjectionSet struct {
	left, right  []tree.RecordStep
	intersection bool
	difference   bool
}

func (p *streamProjectionBranch) planSet(expr *xpath.Expression, selection xpath.Expr, aggregate string, copyNodes bool) bool {
	var left, right xpath.Expr

	set := &streamProjectionSet{}

	switch op := selection.(type) {
	case xpath.UnionExpr:
		left, right = op.Left, op.Right
	case xpath.IntersectExceptExpr:
		left, right = op.Left, op.Right
		set.intersection = op.Op == xpath.TokenIntersect
		set.difference = op.Op == xpath.TokenExcept
	default:
		return false
	}

	path, ok := streamSetPath(expr, left)
	if !ok {
		return false
	}

	other, ok := streamSetPath(expr, right)
	if !ok {
		return false
	}

	set.left, set.right = path, other
	p.set, p.aggregate, p.copyNodes = set, aggregate, copyNodes

	return true
}

func streamSetPath(expr *xpath.Expression, selection xpath.Expr) ([]tree.RecordStep, bool) {
	path, ok := expr.StreamingCountPath(selection)
	return path, ok && !slices.ContainsFunc(path, func(step tree.RecordStep) bool { return step.Position != 0 })
}

func (s *streamProjectionSet) contains(path []tree.Name) bool {
	left, right := forkPathMatches(s.left, path), forkPathMatches(s.right, path)
	switch {
	case s.intersection:
		return left && right
	case s.difference:
		return left && !right
	default:
		return left || right
	}
}

type streamSetReader struct {
	branch  streamProjectionBranch
	state   streamProjectionOutput
	path    []tree.Name
	cost    int
	headers bool
}

func (ec *execContext) readStreamSet(ctx context.Context, options xdm.ParseOptions, input io.Reader, records tree.RecordOptions, branch streamProjectionBranch, result *streamForkValue, original string) error {
	reader := streamSetReader{
		branch: branch, state: streamProjectionOutput{aggregate: newStreamAggregate(branch.aggregate)},
		cost: len(branch.set.left) + len(branch.set.right), headers: streamHeaderAggregate(branch.aggregate),
	}

	hooks := tree.NestedRecordHooks{
		Start: func(name tree.Name, _ []tree.Attribute) (bool, error) { return reader.start(ctx, name) },
		Text:  func(bool) error { return nil },
		End:   reader.end,
	}

	err := options.ReadNestedRecords(ctx, input, records, hooks, func(snapshot *tree.Document) error {
		node, err := ec.wrapStreamProjectionRecord(ctx, options, snapshot, 1)
		if err != nil {
			return err
		}

		path := reader.path
		reader.path = path[:len(path)-1]

		return reader.walk(ctx, ec, node, path)
	})
	if err != nil {
		if failure := preserveControlFailure(ctx, err); failure != nil {
			return failure
		}

		return documentParsingError(original, err)
	}

	result.sequence, result.err = reader.state.result(), reader.state.err

	return nil
}

func (r *streamSetReader) start(ctx context.Context, name tree.Name) (bool, error) {
	r.path = append(r.path, name)
	if r.state.settled() {
		return false, nil
	}

	if err := xpath.Charge(ctx, r.cost); err != nil {
		return false, err
	}

	if !r.branch.set.contains(r.path) {
		return false, nil
	}

	if !r.headers {
		return true, nil
	}

	r.state.aggregate.count++
	r.state.matched = r.branch.aggregate != sourceAggregateCount

	return false, nil
}

func (r *streamSetReader) end() error {
	r.path = r.path[:len(r.path)-1]

	return nil
}

func (r *streamSetReader) walk(ctx context.Context, ec *execContext, node xdm.Node, path []tree.Name) error {
	if r.branch.set.contains(path) {
		if err := ec.collectStreamProjection(ctx, r.branch, &r.state, node); err != nil {
			return err
		}
	}

	if r.state.settled() || !r.branch.set.mayMatchBelow(path) {
		return nil
	}

	for child := node.FirstChild(); child != nil && !r.state.settled(); child = child.NextSibling() {
		element, ok := child.(*xdm.Element)
		if !ok {
			continue
		}

		if err := xpath.Charge(ctx, r.cost); err != nil {
			return err
		}

		name := tree.Name{Local: element.LocalName(), Space: element.URI()}
		if err := r.walk(ctx, ec, child, append(path, name)); err != nil {
			return err
		}
	}

	return nil
}

func (s *streamProjectionSet) mayMatchBelow(path []tree.Name) bool {
	return s.left[0].Descendants || s.right[0].Descendants || len(path) < max(len(s.left), len(s.right))
}
