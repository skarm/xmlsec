package xslt

import (
	"context"
	"io"
	"slices"

	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/transform/xdm"
	"github.com/skarm/xmlsec/internal/transform/xpath"
	"github.com/skarm/xmlsec/internal/tree"
)

// Pending output may retain source nodes through sequences, maps and closures.
// Accumulator snapshots are released with their group, so only allow actions
// whose output consists of newly constructed nodes and simple content.
func streamMergeAccumulatorAction(body []instruction) bool {
	for _, inst := range body {
		var children []instruction

		switch value := inst.(type) {
		case *variableInst:
			if !streamMergeGroupBinding(value.Select) {
				return false
			}
		case *literalTextInst, *textInst:
		case *valueOfInst:
			children = value.Body
		case *copyOfInst:
			if value.CopyAccumulators {
				return false
			}
		case *literalResultElement:
			children = value.Body
		case *elementInst:
			children = value.Body
		case *forEachInst:
			children = value.Body
		case *ifInst:
			children = value.Body
		case *mergeInst:
			children = value.Action
		default:
			return false
		}

		if !streamMergeAccumulatorAction(children) {
			return false
		}
	}

	return true
}

// A local binding to the current group or a self-axis subset cannot
// retain anything beyond the group. The action scope is popped before
// releaseStreamMergeItems. Output instructions are still checked separately.
func streamMergeGroupBinding(expr *xpath.Expression) bool {
	if expr == nil {
		return false
	}

	syntax := expr.AST()
	if path, ok := syntax.(xpath.PathExpr); ok {
		if path.Path == nil || path.Path.Absolute || len(path.Path.Steps) != 1 {
			return false
		}

		step := path.Path.Steps[0]
		if step.Axis != xpath.AxisSelf || len(step.Predicates) != 0 {
			return false
		}

		syntax = path.Filter
	}

	call, ok := forkFunctionCall(syntax)
	if !ok || len(call.Args) != 0 {
		return false
	}

	name, builtin := expr.StreamingFunction(call)

	return builtin && name == lexicon.FnCurrentMergeGroup
}

func (ec *execContext) planStreamMergeAccumulators(source *mergeSource, path []tree.RecordStep) (bool, bool) {
	if source.invalidAccumulatorToken != "" {
		return false, false
	}

	sheet := ec.effectiveStylesheet()

	for _, name := range source.UseAccumulators {
		if name == lexicon.ModeAll && len(source.UseAccumulators) == 1 {
			break
		}

		if def := sheet.accumulators[name]; def == nil || !def.Streamable {
			return false, false
		}
	}

	grant := streamedAccumulatorGrant(source.UseAccumulators, sheet)
	if len(grant) == 0 {
		return false, true
	}

	// The root hook always exposes the document element as an envelope.
	if len(path) < 2 {
		return false, false
	}

	for _, step := range path {
		if step.Descendants || step.Position != 0 || step.MatchAttributes != nil {
			return false, false
		}
	}

	for def := range grant {
		if !streamMergeAccumulator(def) {
			return false, false
		}
	}

	return true, true
}

func streamMergeAccumulator(def *accumulatorDef) bool {
	if def.CyclicDeps || len(def.InitialBody) != 0 || !streamMergeAccumulatorExpression(def.Initial, 0) {
		return false
	}

	if def.Type == nil {
		if !streamMergeSingletonExpression(def.Initial) {
			return false
		}
	} else {
		_, atomic := def.Type.ItemTest.(xdm.AtomicOrUnionType)
		if !def.Type.Void && (!atomic || def.Type.Occurrence > xdm.OccurrenceZeroOrOne) {
			return false
		}
	}

	for _, rule := range def.Rules {
		if !streamMergeAccumulatorPattern(rule.Match) || !streamMergeAccumulatorExpression(rule.Select, streamPatternKinds(rule.Match)) ||
			def.Type == nil && !streamMergeSingletonExpression(rule.Select) {
			return false
		}
	}

	return true
}

// Posture and item kind alone do not rule out a state that grows with every
// source node. Without an explicit sequence type, accept only expressions
// known to produce a single atomic value.
func streamMergeSingletonExpression(expr *xpath.Expression) bool {
	switch ast := expr.AST().(type) {
	case xpath.LiteralExpr:
		return true
	case xpath.FunctionCall:
		name, builtin := expr.StreamingFunction(ast)
		if builtin {
			switch name {
			case streamMergeConcat, fnNameStringJoin, fnNameString, lexicon.FnName:
				return true
			}
		}
	}

	return false
}

func streamMergeAccumulatorPattern(rule *pattern) bool {
	if !rootStreamPattern(rule, false) {
		return false
	}

	for _, alt := range rule.Alternatives {
		switch path := alt.expr.(type) {
		case xpath.LocationPath:
			if slices.ContainsFunc(path.Steps, streamMergeAccumulatorPredicate) {
				return false
			}
		case *xpath.LocationPath:
			if slices.ContainsFunc(path.Steps, streamMergeAccumulatorPredicate) {
				return false
			}
		}
	}

	return true
}

func streamMergeAccumulatorPredicate(step xpath.Step) bool {
	return len(step.Predicates) != 0
}

func streamMergeAccumulatorExpression(expr *xpath.Expression, kinds xpath.StreamKinds) bool {
	if expr == nil {
		return false
	}

	refs := expr.StaticReferences(nil)
	for _, name := range refs.FreeVariables {
		if kinds == 0 || name != accumulatorVariableValue {
			return false
		}
	}

	for _, ref := range refs.FunctionNames {
		if !streamMergeAccumulatorFunction(ref) {
			return false
		}
	}

	focus := xpath.StreamInvalid()
	if kinds != 0 {
		focus = xpath.StreamClass{Posture: xpath.StreamStriding, Kinds: kinds}
	}

	result := expr.ClassifyStream(xpath.StreamContext{Focus: focus, Current: focus})

	return !result.Unknown && result.Posture == xpath.StreamGrounded && result.Sweep == xpath.StreamMotionless &&
		result.Kinds&(xpath.StreamNodes|xpath.StreamFunction) == 0
}

func streamMergeAccumulatorFunction(ref xpath.FunctionNameRef) bool {
	if ref.URI == lexicon.NamespaceXSD {
		return true
	}

	if ref.URI == xpath.NSFn {
		switch ref.Name {
		case nameBaseURI, streamMergeConcat, fnNameStringJoin, lexicon.FnName, streamFnNamespaceURI, "root",
			fnNameString, fnNameData, lexicon.ValueTrue, lexicon.ValueFalse:
			return true
		}
	}

	return false
}

type streamMergeEnvelope struct {
	raw    *tree.Node
	within bool
	before rootStreamAccumulatorSnapshot
}

type streamMergeAccumulatorReader struct {
	ec        *execContext
	ctx       context.Context
	options   xdm.ParseOptions
	accum     rootStreamAccumulators
	path      []tree.RecordStep
	envelopes []streamMergeEnvelope
	version   string
}

func (ec *execContext) readStreamMergeAccumulators(ctx context.Context, plan streamMergeSource, options xdm.ParseOptions, input io.Reader, records tree.RecordOptions, emit func(streamMergeRow) error) (parseErr, processingErr error) {
	reader := streamMergeAccumulatorReader{
		ec: ec, ctx: ctx, options: options, path: plan.path,
		accum: newRootStreamAccumulators(ec.effectiveStylesheet(), plan.definition.UseAccumulators),
	}
	doc := xdm.NewDefaultDocument()
	doc.SetURL(options.BaseURI)

	if err := reader.accum.beginDocument(ctx, ec, doc); err != nil {
		return err, err
	}

	hooks := tree.RootRecordHooks{
		ChildEnvelope: func(name tree.Name) bool {
			return len(reader.envelopes)+1 != len(reader.path) || !reader.matches(name)
		},
		OpenEnvelope: func(snapshot *tree.Document) error {
			processingErr = reader.openEnvelope(snapshot)

			return processingErr
		},
		CloseEnvelope: func() error {
			processingErr = reader.closeEnvelope()

			return processingErr
		},
		Leaf: func(leaf *tree.Node) error {
			processingErr = reader.leaf(leaf)

			return processingErr
		},
	}
	parseErr = options.ReadRootRecords(ctx, input, records, hooks, func(snapshot *tree.Document) error {
		processingErr = reader.row(snapshot, emit)

		return processingErr
	})

	return parseErr, processingErr
}

func (r *streamMergeAccumulatorReader) matches(name tree.Name) bool {
	depth := len(r.envelopes)

	return depth < len(r.path) && (depth == 0 || r.envelopes[depth-1].within) &&
		streamStepMatches(r.path[depth], name)
}

func (r *streamMergeAccumulatorReader) openEnvelope(snapshot *tree.Document) error {
	_, raw := tree.Unwrap(snapshot.Root())
	r.version = snapshot.Version()

	node, err := r.shellNode(raw)
	if err != nil {
		return err
	}

	if err := r.phase(node, accumulatorPhaseStart); err != nil {
		return err
	}

	r.envelopes = append(r.envelopes, streamMergeEnvelope{
		raw: raw, within: r.matches(raw.Name), before: r.accum.beforeSnapshot(),
	})

	return nil
}

func (r *streamMergeAccumulatorReader) closeEnvelope() error {
	last := len(r.envelopes) - 1
	raw := r.envelopes[last].raw
	r.envelopes[last] = streamMergeEnvelope{}
	r.envelopes = r.envelopes[:last]

	node, err := r.shellNode(raw)
	if err != nil {
		return err
	}

	return r.phase(node, accumulatorPhaseEnd)
}

func (r *streamMergeAccumulatorReader) phase(node xdm.Node, phase string) error {
	defer r.ec.forkRecordOrder()()

	return r.accum.envelopePhase(r.ctx, r.ec, node, phase)
}

func (r *streamMergeAccumulatorReader) shellNode(raw *tree.Node) (xdm.Node, error) {
	copyNode := *raw
	node := &copyNode

	for _, envelope := range slices.Backward(r.envelopes) {
		parent := *envelope.raw
		parent.Parent = nil
		parent.Children = []*tree.Node{node}
		node.Parent = &parent
		node = &parent
	}

	snapshot := tree.FromNodes([]*tree.Node{node}, r.options.Limits)
	tree.SetBaseURI(snapshot, r.options.BaseURI)
	tree.SetDraftXMLVersion(snapshot, r.version)

	doc, err := xdm.WrapDocument(r.ctx, snapshot)
	if err != nil {
		return nil, err
	}

	doc.SetURL(r.options.BaseURI)
	r.ec.stripWhitespaceFromDoc(doc)

	current := doc.FirstChild()
	for range r.envelopes {
		if current == nil {
			break
		}

		current = current.FirstChild()
	}

	return current, nil
}

func (r *streamMergeAccumulatorReader) leaf(leaf *tree.Node) error {
	node, err := r.shellNode(leaf)
	if err != nil || node == nil {
		return err
	}

	if err := r.phase(node, accumulatorPhaseStart); err != nil {
		return err
	}

	return r.phase(node, accumulatorPhaseEnd)
}

func (r *streamMergeAccumulatorReader) row(snapshot *tree.Document, emit func(streamMergeRow) error) error {
	row, err := r.ec.wrapStreamMergeRow(r.ctx, snapshot, len(r.path))
	if err != nil {
		return err
	}

	if err := r.captureRow(row.item.Node); err != nil {
		r.ec.releaseStreamMergeAccumulatorTree(row.item.Node.OwnerDocument())

		return err
	}

	return emit(row)
}

func (r *streamMergeAccumulatorReader) captureRow(node xdm.Node) error {
	defer r.ec.forkRecordOrder()()

	doc := node.OwnerDocument()
	doc.SetURL(r.options.BaseURI)

	defer doc.SetURL("")

	r.ec.registerStreamMergeAccumulatorTree(doc, r.accum.allowed)
	r.installAncestorState(doc, r.accum.documentBefore)

	ancestor := xdm.Node(doc.DocumentElement())
	for _, envelope := range r.envelopes {
		r.installAncestorState(ancestor, envelope.before)
		ancestor = ancestor.FirstChild()
	}

	return r.accum.visitRecord(r.ctx, r.ec, node)
}

func (r *streamMergeAccumulatorReader) installAncestorState(node xdm.Node, before rootStreamAccumulatorSnapshot) {
	before.install(r.ec, node)

	// Post-descent values of open ancestors depend on future records. They
	// cannot be requested without materializing the document or delaying
	// an unbounded number of groups.
	errs := make(map[string]error, len(r.accum.names))
	for _, name := range r.accum.names {
		key := r.ec.accumulatorStateKey(name)
		errs[key] = ErrSourceStreamingUnavailable
	}

	r.ec.accumulatorAfterErrorByNode[node] = errs
}

func (ec *execContext) registerStreamMergeAccumulatorTree(doc *xdm.Document, grant map[*accumulatorDef]struct{}) {
	if ec.streamMergeAccumulatorTrees == nil {
		ec.streamMergeAccumulatorTrees = make(map[xdm.Node]struct{})
	}

	ec.streamMergeAccumulatorTrees[doc] = struct{}{}
	ec.addAccumulatorGrant(doc, grant)

	if len(grant) != 0 {
		initRootRecordAccumulatorMaps(ec)
	}
}

func (ec *execContext) isStreamMergeAccumulatorTree(node xdm.Node) bool {
	_, exists := ec.streamMergeAccumulatorTrees[node]

	return exists
}

func (ec *execContext) releaseStreamMergeAccumulatorTree(doc *xdm.Document) {
	delete(ec.accumulatorGrants, doc)

	if ec.isStreamMergeAccumulatorTree(doc) {
		delete(ec.streamMergeAccumulatorTrees, doc)
		delete(ec.accumulatorTreeErrors, ec.accumulatorTreeKey(doc))
		clearRootRecordAccumulatorSnapshots(ec, doc)
	}
}
