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
	consumer                 instruction
	outermost                bool
	left, right              xpath.StreamSetPath
	intersection, difference bool
	grounded                 *xpath.Expression
	splice                   *streamSplice
}

func (s *streamProjectionSet) climbing() bool {
	return s.left.Ancestors != nil || s.right.Ancestors != nil
}

func (p *streamProjectionBranch) planSet(expr *xpath.Expression, selection xpath.Expr, aggregate string, copyNodes bool) bool {
	return p.planSetProjection(expr, selection, aggregate, copyNodes, nil)
}

func (p *streamProjectionBranch) planSetProjection(expr *xpath.Expression, selection xpath.Expr, aggregate string, copyNodes bool, mapping *xpath.Expression) bool {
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
		if !set.planSplice(expr, selection, !copyNodes && mapping == nil && aggregate == "") {
			return false
		}
	}

	if set.splice == nil && !set.planOperands(expr, selection, left, right) {
		return false
	}

	if set.climbing() {
		if mapping != nil {
			if !streamAncestorNameMap(mapping) {
				return false
			}
		} else if copyNodes || aggregate != "" || set.left.Ancestors != nil && !set.left.Attribute || set.right.Ancestors != nil && !set.right.Attribute {
			return false
		}
	}

	p.set, p.aggregate, p.copyNodes, p.mapRight = set, aggregate, copyNodes, mapping

	return true
}

func (s *streamProjectionSet) planOperands(expr *xpath.Expression, selection, left, right xpath.Expr) bool {
	a, okA := expr.StreamingSetPath(left)

	b, okB := expr.StreamingSetPath(right)
	if !okA && !okB {
		return false
	}

	if okA != okB {
		other := left
		if okA {
			other = right
		}

		if _, ok := other.(xpath.VariableExpr); !ok {
			return false
		}

		// Evaluate the grounded half against an empty stream to enforce
		// node type, document order and duplicate removal in the XPath VM.
		var empty xpath.SequenceExpr

		if op, ok := selection.(xpath.IntersectExceptExpr); ok {
			if okA {
				op.Left = empty
			} else {
				op.Right = empty
			}

			other = op
		} else {
			other = xpath.UnionExpr{Left: other, Right: empty}
		}

		var err error

		s.grounded, err = expr.CompileFragment(other)
		if err != nil {
			return false
		}
	} else if a.Text != b.Text || (a.Ancestors == nil) != (b.Ancestors == nil) {
		return false
	}

	s.left, s.right = a, b

	return true
}

type streamSetFrame struct {
	leftText, rightText bool
	hits                []bool
	children            []int
}

type streamSetReader struct {
	pending            xdm.Sequence
	next, beforeInsert int
	consumer           *streamForkBranch
	branch             streamProjectionBranch
	state              streamProjectionOutput
	steps              []xpath.StreamSetStep
	frames             []streamSetFrame
	depth              int
	headers            bool
	attrs              bool
	ancestors          [2]map[xdm.StreamedNodeKey]xdm.Item
}

func (ec *execContext) readStreamSet(ctx context.Context, options xdm.ParseOptions, input io.Reader, records tree.RecordOptions, branch streamProjectionBranch, result *streamForkValue, original string) error {
	reader := streamSetReader{
		branch: branch, state: streamProjectionOutput{aggregate: newStreamAggregate(branch.aggregate)},
		steps:   append(slices.Clone(branch.set.left.Steps), branch.set.right.Steps...),
		headers: streamHeaderAggregate(branch.aggregate),
	}

	set := branch.set
	if set.consumer != nil {
		output, err := ec.newSequenceOutput()
		if err != nil {
			return err
		}

		reader.consumer = &streamForkBranch{plan: streamForkInput{inst: set.consumer, checkedMode: true}, output: output}
		records.KeepAncestorChain = true
	}

	if set.climbing() {
		records.KeepAncestorChain, records.TrackElementOrder = true, true
		reader.ancestors = [2]map[xdm.StreamedNodeKey]xdm.Item{{}, {}}
	}

	if set.splice != nil {
		if err := reader.loadGrounded(ctx, ec, options.BaseURI); err != nil {
			return err
		}
	}

	reader.attrs = slices.ContainsFunc(reader.steps, func(step xpath.StreamSetStep) bool { return step.MatchAttributes != nil })

	hooks := tree.NestedRecordHooks{
		Shallow: set.climbing(),
		Start:   func(name tree.Name, attrs []tree.Attribute) (bool, error) { return reader.start(ctx, name, attrs) },
		Text:    func(bool) error { return nil },
		End:     reader.end,
	}

	err := options.ReadNestedRecords(ctx, input, records, hooks, func(snapshot *tree.Document) error {
		node, err := ec.wrapStreamProjectionRecord(ctx, options, snapshot, max(1, tree.RecordDepth(snapshot)))
		if err != nil {
			return err
		}

		if set.climbing() {
			return reader.collectAncestors(ctx, ec, node)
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

	if set.climbing() {
		if err := reader.finishAncestors(ctx, ec); err != nil {
			return err
		}
	}

	if set.grounded != nil && set.splice == nil {
		if err := reader.loadGrounded(ctx, ec, options.BaseURI); err != nil {
			return err
		}
	}

	if err := reader.emitPending(ctx, ec, xdm.SequenceLen(reader.pending)); err != nil {
		return err
	}

	result.sequence, result.err = reader.state.result(), reader.state.err
	if reader.consumer != nil {
		result.sequence = reader.consumer.output.pendingItems
	}

	return nil
}

func (r *streamSetReader) start(ctx context.Context, name tree.Name, attrs []tree.Attribute) (bool, error) {
	if err := r.enter(ctx, name, attrs); err != nil {
		return false, err
	}

	if r.state.settled() {
		return false, nil
	}

	set := r.branch.set
	if set.climbing() || set.left.Text || set.right.Text {
		left, right := r.anchors()
		return left || right, nil
	}

	if !r.contains() {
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
	frame.leftText, frame.rightText = false, false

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

func (r *streamSetReader) anchors() (bool, bool) {
	set := r.branch.set
	return r.pathMatches(set.left.Steps, 0), r.pathMatches(set.right.Steps, len(set.left.Steps))
}

func (r *streamSetReader) contains() bool { return r.branch.set.includes(r.anchors()) }

func (s *streamProjectionSet) includes(left, right bool) bool {
	switch {
	case s.intersection:
		return left && right
	case s.difference:
		return left && !right
	default:
		return left || right
	}
}

func (r *streamSetReader) pathMatches(steps []xpath.StreamSetStep, offset int) bool {
	extra := r.depth - len(steps)
	if len(steps) == 0 || extra < 0 {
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
	set := r.branch.set

	text := set.left.Text || set.right.Text
	if !text && r.contains() {
		if err := r.collectStreamed(ctx, ec, node); err != nil {
			return err
		}
	}

	if set.outermost || r.state.settled() || !text && !set.mayMatchBelow(r.depth) {
		return nil
	}

	var left, right bool
	if text {
		left, right = r.anchors()

		frame := &r.frames[r.depth-1]
		if r.depth > 1 {
			parent := r.frames[r.depth-2]
			left = left || set.left.DescendantText && parent.leftText
			right = right || set.right.DescendantText && parent.rightText
		}

		frame.leftText, frame.rightText = left, right
	}

	for child := node.FirstChild(); child != nil && !r.state.settled(); child = child.NextSibling() {
		if text && (child.Type() == xdm.TextNode || child.Type() == xdm.CDATASectionNode) && set.includes(left, right) {
			if err := r.collectStreamed(ctx, ec, child); err != nil {
				return err
			}
		}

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

	return depth < max(len(s.left.Steps), len(s.right.Steps)) || slices.ContainsFunc(s.left.Steps, hasDescendants) ||
		slices.ContainsFunc(s.right.Steps, hasDescendants)
}

// Ancestors shared by multiple records have different wrappers but the
// same source ordinal. Only retain their names or atomized attributes.
func (r *streamSetReader) collectAncestors(ctx context.Context, ec *execContext, node xdm.Node) error {
	left, right := r.anchors()
	for i, selection := range []*xpath.Expression{r.branch.set.left.Ancestors, r.branch.set.right.Ancestors} {
		if i == 0 && !left || i == 1 && !right {
			continue
		}

		branch := r.branch

		branch.ancestors = &streamAncestorProjection{selectNodes: selection, mapName: branch.mapRight}
		if err := ec.collectStreamAncestors(ctx, branch, node, r.ancestors[i]); err != nil {
			return err
		}
	}

	return nil
}

func (r *streamSetReader) finishAncestors(ctx context.Context, ec *execContext) error {
	left, right := r.ancestors[0], r.ancestors[1]
	if err := xpath.Charge(ctx, len(left)+len(right)); err != nil {
		return err
	}

	keys := make([]xdm.StreamedNodeKey, 0, len(left)+len(right))
	for key := range left {
		_, both := right[key]
		if r.branch.set.includes(true, both) {
			keys = append(keys, key)
		}
	}

	if r.branch.set.includes(false, true) {
		for key := range right {
			if _, both := left[key]; !both {
				keys = append(keys, key)
			}
		}
	}

	slices.SortFunc(keys, xdm.CompareStreamedNodeKeys)

	for _, key := range keys {
		value, ok := left[key]
		if !ok {
			value = right[key]
		}

		if value != nil {
			if err := r.beforeStreamItem(ctx, ec); err != nil {
				return err
			}

			r.state.values = append(r.state.values, value)
		}
	}

	return nil
}

func (r *streamSetReader) collectStreamed(ctx context.Context, ec *execContext, node xdm.Node) error {
	if err := r.beforeStreamItem(ctx, ec); err != nil {
		return err
	}

	return r.collect(ctx, ec, node)
}

func (r *streamSetReader) collect(ctx context.Context, ec *execContext, node xdm.Node) error {
	if r.consumer == nil {
		return ec.collectStreamProjection(ctx, r.branch, &r.state, node)
	}

	if r.state.settled() {
		return nil
	}

	defer ec.forkRecordOrder()()

	err := ec.deliverForkItem(ctx, r.consumer, node)
	r.state.err = r.consumer.err

	return err
}

func (p *streamProjectionBranch) planSetChild(expr *xpath.Expression, left, right xpath.Expr, use streamProjectionUse) bool {
	if use != streamProjectionCopyOf && use != streamProjectionValueOf || !streamRecordChildPath(right) {
		return false
	}

	child, err := expr.CompileFragment(right)
	if err != nil || !streamProjectionLocalExpression(child) {
		return false
	}

	if _, ok := child.StreamingChildPath(right); !ok {
		return false
	}

	if use == streamProjectionValueOf {
		child, err = expr.CompileFragment(xpath.FunctionCall{Name: "Q{" + xpath.NSFn + "}" + fnNameData, Args: []xpath.Expr{right}})
		if err != nil {
			return false
		}
	}

	return p.planSetProjection(expr, left, "", use == streamProjectionCopyOf, child)
}
