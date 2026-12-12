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
	left, right  []xpath.StreamSetStep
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

	path, ok := expr.StreamingSetOperandPath(left)
	if !ok {
		return false
	}

	other, ok := expr.StreamingSetOperandPath(right)
	if !ok {
		return false
	}

	set.left, set.right = path, other
	p.set, p.aggregate, p.copyNodes = set, aggregate, copyNodes

	return true
}

type streamSetFrame struct {
	hits     []bool
	children []int
}

type streamSetReader struct {
	branch  streamProjectionBranch
	state   streamProjectionOutput
	steps   []xpath.StreamSetStep
	frames  []streamSetFrame
	depth   int
	headers bool
	attrs   bool
}

func (ec *execContext) readStreamSet(ctx context.Context, options xdm.ParseOptions, input io.Reader, records tree.RecordOptions, branch streamProjectionBranch, result *streamForkValue, original string) error {
	reader := streamSetReader{
		branch: branch, state: streamProjectionOutput{aggregate: newStreamAggregate(branch.aggregate)},
		steps:   append(slices.Clone(branch.set.left), branch.set.right...),
		headers: streamHeaderAggregate(branch.aggregate),
	}

	reader.attrs = slices.ContainsFunc(reader.steps, func(step xpath.StreamSetStep) bool { return step.MatchAttributes != nil })

	hooks := tree.NestedRecordHooks{
		Start: func(name tree.Name, attrs []tree.Attribute) (bool, error) { return reader.start(ctx, name, attrs) },
		Text:  func(bool) error { return nil },
		End:   reader.end,
	}

	err := options.ReadNestedRecords(ctx, input, records, hooks, func(snapshot *tree.Document) error {
		node, err := ec.wrapStreamProjectionRecord(ctx, options, snapshot, 1)
		if err != nil {
			return err
		}

		defer reader.leave()

		return reader.walk(ctx, ec, node)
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

func (r *streamSetReader) start(ctx context.Context, name tree.Name, attrs []tree.Attribute) (bool, error) {
	if err := r.enter(ctx, name, attrs); err != nil {
		return false, err
	}

	if r.state.settled() || !r.contains() {
		return false, nil
	}

	if !r.headers {
		return true, nil
	}

	r.state.aggregate.count++
	r.state.matched = r.branch.aggregate != sourceAggregateCount

	return false, nil
}

func (r *streamSetReader) enter(ctx context.Context, name tree.Name, attrs []tree.Attribute) error {
	index := r.depth
	r.depth++

	if r.state.settled() {
		return nil
	}

	if index == len(r.frames) {
		r.frames = append(r.frames, streamSetFrame{
			hits: make([]bool, len(r.steps)), children: make([]int, len(r.steps)),
		})
	}

	frame := &r.frames[index]
	clear(frame.children)

	if err := xpath.Charge(ctx, len(r.steps)); err != nil {
		return err
	}

	for i, step := range r.steps {
		hit, err := r.matchStep(ctx, index, i, step, name, attrs)
		if err != nil {
			return err
		}

		frame.hits[i] = hit
	}

	return nil
}

func (r *streamSetReader) matchStep(ctx context.Context, index, stepIndex int, step xpath.StreamSetStep, name tree.Name, attrs []tree.Attribute) (bool, error) {
	if !streamStepMatches(step.RecordStep, name) {
		return false, nil
	}

	if step.MatchAttributes != nil {
		if err := xpath.Charge(ctx, len(attrs)); err != nil {
			return false, err
		}

		return step.MatchAttributes(attrs)
	}

	if step.Position == 0 && step.MatchPosition == nil {
		return true, nil
	}

	position := 1

	if index != 0 {
		siblings := r.frames[index-1].children
		siblings[stepIndex]++
		position = siblings[stepIndex]
	}

	if step.MatchPosition != nil {
		return step.MatchPosition(position), nil
	}

	return position == step.Position, nil
}

func (r *streamSetReader) contains() bool {
	set := r.branch.set
	left := r.pathMatches(set.left, 0)
	right := r.pathMatches(set.right, len(set.left))

	switch {
	case set.intersection:
		return left && right
	case set.difference:
		return left && !right
	default:
		return left || right
	}
}

func (r *streamSetReader) pathMatches(steps []xpath.StreamSetStep, offset int) bool {
	extra := r.depth - len(steps)
	if extra < 0 {
		return false
	}

	index := 0

	for i, step := range steps {
		if step.Descendants {
			index += extra
		}

		if !r.frames[index].hits[offset+i] {
			return false
		}

		index++
	}

	return index == r.depth
}

func (r *streamSetReader) leave() {
	r.depth--
}

func (r *streamSetReader) end() error {
	r.leave()

	return nil
}

func (r *streamSetReader) walk(ctx context.Context, ec *execContext, node xdm.Node) error {
	if r.contains() {
		if err := ec.collectStreamProjection(ctx, r.branch, &r.state, node); err != nil {
			return err
		}
	}

	if r.state.settled() || !r.branch.set.mayMatchBelow(r.depth) {
		return nil
	}

	for child := node.FirstChild(); child != nil && !r.state.settled(); child = child.NextSibling() {
		element, ok := child.(*xdm.Element)
		if !ok {
			continue
		}

		if err := r.walkChild(ctx, ec, element); err != nil {
			return err
		}
	}

	return nil
}

func (r *streamSetReader) walkChild(ctx context.Context, ec *execContext, element *xdm.Element) error {
	var attrs []tree.Attribute
	if r.attrs {
		attrs = make([]tree.Attribute, 0, element.AttributeCount())
		element.ForEachAttributeValue(func(local, uri, value string) bool {
			attrs = append(attrs, tree.Attribute{Name: tree.Name{Local: local, Space: uri}, Value: value})

			return true
		})
	}

	if err := r.enter(ctx, tree.Name{Local: element.LocalName(), Space: element.URI()}, attrs); err != nil {
		return err
	}

	defer r.leave()

	return r.walk(ctx, ec, element)
}

func (s *streamProjectionSet) mayMatchBelow(depth int) bool {
	hasDescendants := func(step xpath.StreamSetStep) bool { return step.Descendants }

	return depth < max(len(s.left), len(s.right)) || slices.ContainsFunc(s.left, hasDescendants) ||
		slices.ContainsFunc(s.right, hasDescendants)
}
