package xslt

import (
	"math"
	"math/big"

	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/transform/xdm"
	"github.com/skarm/xmlsec/internal/transform/xpath"
	"github.com/skarm/xmlsec/internal/tree"
)

const fnNameOutermost = "outermost"

func streamForkGroup(inst *forkInst) *forEachGroupInst {
	if len(inst.Branches) != 1 || len(inst.Branches[0]) != 1 {
		return nil
	}

	group, _ := inst.Branches[0][0].(*forEachGroupInst)

	return group
}

func (p *documentSelectionPlan) planGrouping(inst *forEachGroupInst, inFork bool) bool {
	if p.hasSelection() || inst.Select == nil || inst.usesXSLT10() {
		return false
	}

	if selection := streamGroupCopySelection(inst.Select); selection != nil {
		path, ok := inst.Select.StreamingCountPath(selection)
		if !ok || path[0].Descendants && len(path) != 1 {
			return false
		}

		p.group, p.path, p.groupInput.copies = inst, path, true
		if path[0].Descendants {
			p.groupInput.descendants = &path[0]
		}

		return motionlessSourceAVT(inst.Collation) && streamGroupSortAttributes(inst.Sort)
	}

	if !p.planGroupInput(inst.Select) {
		return false
	}

	p.groupInput.parent = len(p.path) == 2 && !p.path[0].Descendants && streamGroupNeedsParent(inst.Body)
	if !streamGroupSupported(inst, inFork, p.groupInput) {
		return false
	}

	if p.groupInput.shallow && !streamShallowGroup(inst) {
		return false
	}

	p.group = inst

	return true
}

type streamGroupInput struct {
	attribute          *tree.RecordStep
	descendants        *tree.RecordStep
	ancestorPopulation *tree.RecordStep
	prefix, suffix     *xpath.Expression
	textProjection     *xpath.Expression
	first              int
	last               int
	atomize            bool
	textNodes          bool
	parent             bool
	copies             bool
	shallow            bool
}

func (p *documentSelectionPlan) planGroupInput(expr *xpath.Expression) bool {
	if p.planRecordPath(expr) {
		return true
	}

	selection := expr.AST()
	input := streamGroupInput{}

	if sequence, ok := selection.(xpath.SequenceExpr); ok {
		return p.planMixedGroupInput(expr, sequence.Items)
	}

	if call, ok := selection.(xpath.FunctionCall); ok && p.planOutermostGroup(expr, call) {
		return true
	}

	if call, ok := selection.(xpath.FunctionCall); ok {
		name, builtin := expr.StreamingFunction(call)

		if builtin && name == streamFnSubsequence && len(call.Args) == 3 {
			start, length := streamPositiveInt(call.Args[1]), streamPositiveInt(call.Args[2])
			if start == 0 || length == 0 || start-1 > math.MaxInt-length {
				return false
			}

			input.first, input.last = start, start-1+length
			selection = call.Args[0]
		}
	}

	if call, ok := selection.(xpath.FunctionCall); ok && len(call.Args) == 1 {
		name, builtin := expr.StreamingFunction(call)
		if builtin && name == fnNameData {
			input.atomize = true
			selection = call.Args[0]
		}
	}

	if path, attribute, ok := expr.StreamingAttributeParentPath(selection); ok {
		input.attribute = &attribute
		p.path, p.groupInput = path, input

		return true
	}

	if path, ok := expr.StreamingTextParentPath(selection); ok && !path[0].Descendants {
		input.textNodes = true
		p.path, p.groupInput = path, input

		return true
	}

	if p.planFilteredGroupText(expr, selection, input) {
		return true
	}

	if path, ok := expr.StreamingChildPath(selection); ok {
		p.path, p.groupInput = path, input

		return true
	}

	return input == (streamGroupInput{}) &&
		(p.planGroupPositionPredicate(expr, selection) || p.planShallowGroupRange(expr, selection))
}

// A population can contain one streamed path surrounded by independent
// operands. Those operands must be evaluated on the original focus.
func (p *documentSelectionPlan) planMixedGroupInput(expr *xpath.Expression, operands []xpath.Expr) bool {
	var path []tree.RecordStep

	streamed := -1

	for i, operand := range operands {
		if selected, ok := expr.StreamingChildPath(operand); ok {
			if streamed >= 0 {
				return false
			}

			path, streamed = selected, i
		}
	}

	if streamed < 0 {
		return false
	}

	prefix, before := streamGroupIndependentOperands(expr, operands[:streamed])

	suffix, after := streamGroupIndependentOperands(expr, operands[streamed+1:])
	if !before || !after {
		return false
	}

	p.path, p.groupInput.prefix, p.groupInput.suffix = path, prefix, suffix

	return true
}

func streamGroupIndependentOperands(expr *xpath.Expression, items []xpath.Expr) (*xpath.Expression, bool) {
	if len(items) == 0 {
		return nil, true
	}

	part, err := expr.CompileFragment(xpath.SequenceExpr{Items: items})
	if err != nil {
		return nil, false
	}

	focus := xpath.StreamClass{Posture: xpath.StreamStriding, Kinds: xpath.StreamDocument}
	class := part.ClassifyStream(xpath.StreamContext{Focus: focus, Current: focus})

	return part, streamGroundedMotionless(class) && !class.Unknown
}

// A filtered text step is evaluated on each complete parent record, so
// positional filtering is relative to that parent's selected text nodes.
func (p *documentSelectionPlan) planFilteredGroupText(expr *xpath.Expression, selection xpath.Expr, input streamGroupInput) bool {
	path, projection, ok := expr.StreamingFilteredTextProjection(selection)
	if !ok || path[0].Descendants ||
		!boundedStreamModeXPath(projection, streamModeUse{position: true, knownSize: true, withVariables: true}) {
		return false
	}

	for _, ref := range projection.StaticReferences(nil).FunctionNames {
		if ref.URI == xpath.NSFn && ref.Name == lexicon.FnCurrent {
			return false
		}
	}

	input.textNodes = true
	input.textProjection = projection
	p.path, p.groupInput = path, input

	return true
}

func (p *documentSelectionPlan) planOutermostGroup(expr *xpath.Expression, call xpath.FunctionCall) bool {
	name, builtin := expr.StreamingFunction(call)
	if !builtin || name != fnNameOutermost || len(call.Args) != 1 {
		return false
	}

	path, ok := expr.StreamingCountPath(call.Args[0])
	if !ok || len(path) != 1 || !path[0].Descendants {
		return false
	}

	p.path, p.groupInput.ancestorPopulation = path, &path[0]

	return true
}

func (p *documentSelectionPlan) planGroupPositionPredicate(expr *xpath.Expression, selection xpath.Expr) bool {
	var path xpath.LocationPath

	switch value := selection.(type) {
	case xpath.LocationPath:
		path = value
	case *xpath.LocationPath:
		path = *value
	default:
		return false
	}

	if len(path.Steps) != 2 || len(path.Steps[1].Predicates) != 1 {
		return false
	}

	var predicate xpath.BinaryExpr

	switch value := path.Steps[1].Predicates[0].(type) {
	case xpath.BinaryExpr:
		predicate = value
	case *xpath.BinaryExpr:
		predicate = *value
	default:
		return false
	}

	if predicate.Op != xpath.TokenLt && predicate.Op != xpath.TokenLess {
		return false
	}

	call, ok := predicate.Left.(xpath.FunctionCall)
	if !ok || len(call.Args) != 0 {
		return false
	}

	name, builtin := expr.StreamingFunction(call)
	bound := streamPositiveInt(predicate.Right)

	if !builtin || name != "position" || bound < 2 {
		return false
	}

	path.Steps = append([]xpath.Step(nil), path.Steps...)
	path.Steps[1].Predicates = nil

	steps, ok := expr.StreamingChildPath(path)
	if !ok {
		return false
	}

	p.path, p.groupInput.last = steps, bound-1

	return true
}

func (p *documentSelectionPlan) planShallowGroupRange(expr *xpath.Expression, selection xpath.Expr) bool {
	var filter xpath.FilterExpr

	switch value := selection.(type) {
	case xpath.FilterExpr:
		filter = value
	case *xpath.FilterExpr:
		filter = *value
	default:
		return false
	}

	if len(filter.Predicates) != 1 {
		return false
	}

	var predicate xpath.BinaryExpr

	switch value := filter.Predicates[0].(type) {
	case xpath.BinaryExpr:
		predicate = value
	case *xpath.BinaryExpr:
		predicate = *value
	default:
		return false
	}

	first, last, ok := streamGroupRange(expr, predicate)
	if !ok {
		return false
	}

	path, ok := expr.StreamingCountPath(filter.Expr)
	if !ok || len(path) != 1 || !path[0].Descendants {
		return false
	}

	p.path = path
	p.groupInput = streamGroupInput{first: first, last: last, shallow: true}

	return true
}

func streamGroupRange(expr *xpath.Expression, predicate xpath.BinaryExpr) (int, int, bool) {
	call, isCall := predicate.Left.(xpath.FunctionCall)
	r, isRange := predicate.Right.(xpath.RangeExpr)

	if predicate.Op != xpath.TokenEquals || !isCall || len(call.Args) != 0 || !isRange {
		return 0, 0, false
	}

	name, builtin := expr.StreamingFunction(call)
	first, last := streamPositiveInt(r.Start), streamPositiveInt(r.End)

	return first, last, builtin && name == "position" && first > 0 && last >= first
}

func streamShallowGroup(inst *forEachGroupInst) bool {
	if inst.GroupBy != nil || len(inst.Sort) != 0 {
		return false
	}

	if !streamGroupInspection(inst.GroupAdjacent) {
		return false
	}

	for _, pattern := range []*pattern{inst.GroupStartingWith, inst.GroupEndingWith} {
		if pattern != nil && !streamShallowBoundary(pattern) {
			return false
		}
	}

	for _, inst := range inst.Body {
		text, ok := inst.(*literalTextInst)
		if !ok || !streamGroupInspectionAVT(text.TVT) {
			return false
		}
	}

	return true
}

func streamShallowBoundary(pattern *pattern) bool {
	for _, alt := range pattern.Alternatives {
		switch alt.expr.(type) {
		case xpath.ContextItemExpr, *xpath.ContextItemExpr:
		default:
			return false
		}
	}

	return true
}

func streamGroupInspectionAVT(value *avt) bool {
	if value != nil {
		for _, part := range value.parts {
			if !streamGroupInspection(part.expr) {
				return false
			}
		}
	}

	return true
}

func streamGroupInspection(expr *xpath.Expression) bool {
	if expr == nil {
		return true
	}

	focus := xpath.StreamClass{Posture: xpath.StreamStriding, Kinds: xpath.StreamElement}
	class := expr.ClassifyStream(xpath.StreamContext{Focus: focus, Current: focus})

	return streamGroundedMotionless(streamOperands(xpath.StreamAbsorption, class)) && !class.Unknown
}

func streamPositiveInt(expr xpath.Expr) int {
	value, _ := expr.(xpath.LiteralExpr)
	n, ok := value.Value.(*big.Int)

	if !ok || n.Sign() <= 0 || !n.IsInt64() || n.Int64() > int64(math.MaxInt) {
		return 0
	}

	return int(n.Int64())
}

// copy-of(path) and path/copy-of(.) ground each selected node independently.
func streamGroupCopySelection(expr *xpath.Expression) xpath.Expr {
	switch value := expr.AST().(type) {
	case xpath.FunctionCall:
		if len(value.Args) == 1 && streamIsCopyFunction(expr, value) {
			return value.Args[0]
		}
	case xpath.SimpleMapExpr:
		if call, ok := value.Right.(xpath.FunctionCall); ok && len(call.Args) == 0 && streamIsCopyFunction(expr, call) {
			return value.Left
		}
	case xpath.PathStepExpr:
		if call, ok := value.Right.(xpath.FunctionCall); ok && !value.DescOrSelf && streamIsCopyFunction(expr, call) {
			switch len(call.Args) {
			case 0:
				return value.Left
			case 1:
				if _, isContext := call.Args[0].(xpath.ContextItemExpr); isContext {
					return value.Left
				}
			}
		}
	}

	return nil
}

func streamIsCopyFunction(expr *xpath.Expression, call xpath.FunctionCall) bool {
	name, builtin := expr.StreamingFunction(call)

	return builtin && name == lexicon.FnCopyOf
}

func streamGroupSupported(inst *forEachGroupInst, inFork bool, input streamGroupInput) bool {
	buffered := inst.GroupBy != nil || len(inst.Sort) != 0
	if inst.usesXSLT10() || buffered && !inFork || !motionlessSourceAVT(inst.Collation) {
		return false
	}

	if input.ancestorPopulation != nil {
		return !buffered && streamOutermostAncestorGroup(inst)
	}

	use := streamModeUse{position: true, withVariables: true, knownSize: buffered}
	if !boundedStreamModeXPath(inst.GroupAdjacent, use) || !boundedStreamModeXPath(inst.GroupBy, use) {
		return false
	}

	if inst.GroupStartingWith != nil && !streamGroupBoundary(inst.GroupStartingWith) ||
		inst.GroupEndingWith != nil && !streamGroupBoundary(inst.GroupEndingWith) {
		return false
	}

	use.grouped = true
	use.groupAttributes, use.groupText, use.groupParent = input.attribute != nil, input.textNodes, input.parent

	return streamGroupSorts(inst.Sort, use) && boundedStreamModeBody(inst.Body, use)
}

func streamGroupSorts(keys []*sortKey, use streamModeUse) bool {
	for _, key := range keys {
		if !boundedStreamModeXPath(key.Select, use) || !boundedStreamModeBody(key.Body, use) {
			return false
		}
	}

	return streamGroupSortAttributes(keys)
}

// Sort attributes are evaluated outside the group, possibly on a source
// shell. Sort keys themselves are evaluated on complete group members.
func streamGroupSortAttributes(keys []*sortKey) bool {
	for _, key := range keys {
		for _, attribute := range []*avt{key.Order, key.DataType, key.CaseOrder, key.Lang, key.Collation, key.Stable} {
			if !motionlessSourceAVT(attribute) {
				return false
			}
		}
	}

	return true
}

func streamGroupBoundary(p *pattern) bool {
	if p == nil || p.compat {
		return false
	}

	for _, alt := range p.Alternatives {
		var path xpath.LocationPath

		switch value := alt.expr.(type) {
		case xpath.ContextItemExpr, *xpath.ContextItemExpr:
			continue
		case xpath.LocationPath:
			path = value
		case *xpath.LocationPath:
			path = *value
		default:
			return false
		}

		if path.Absolute || len(path.Steps) != 1 || !streamGroupBoundaryStep(p, path.Steps[0]) {
			return false
		}
	}

	return len(p.Alternatives) != 0
}

func streamGroupBoundaryStep(p *pattern, step xpath.Step) bool {
	if step.Axis != xpath.AxisChild {
		return false
	}

	switch step.NodeTest.(type) {
	case xdm.NameTest, xdm.TypeTest, xdm.PITest:
	default:
		return false
	}

	for i := range step.Predicates {
		predicate := p.predicates[&step.Predicates[i]]
		if predicate == nil || !predicate.focusFree ||
			!boundedStreamModeXPath(predicate.compiled, streamModeUse{withVariables: true}) {
			return false
		}

		focus := xpath.StreamClass{Posture: xpath.StreamStriding, Kinds: xpath.StreamAxisKinds(step, xpath.StreamNodes)}

		class := predicate.compiled.ClassifyStream(xpath.StreamContext{Focus: focus, Current: focus, Pattern: true})
		if class.Unknown || class.Kinds == 0 || class.Kinds&xpath.StreamNumeric != 0 {
			return false
		}
	}

	return true
}

func streamGroupSequenceAtomic(expr *xpath.Expression) bool {
	return streamGroupSequencePosture(expr, xpath.StreamAtomic|xpath.StreamNumeric)
}

func streamGroupSequenceGrounded(expr *xpath.Expression) bool {
	return streamGroupSequencePosture(expr, xpath.StreamAtomic|xpath.StreamNumeric|xpath.StreamFunction)
}

func streamGroupSequencePosture(expr *xpath.Expression, kinds xpath.StreamKinds) bool {
	if expr == nil {
		return false
	}

	focus := xpath.StreamClass{Posture: xpath.StreamStriding, Kinds: xpath.StreamElement}
	group := focus
	group.Sweep = xpath.StreamConsuming
	class := expr.ClassifyStream(xpath.StreamContext{Focus: focus, Current: focus, Group: group.StreamFocus()})

	return !class.Unknown && class.Posture == xpath.StreamGrounded && class.Kinds != 0 && class.Kinds&^kinds == 0
}

func planEnvelopeGroup(inst *forEachGroupInst, inFork bool) *documentSelectionPlan {
	if inst.Select == nil {
		return nil
	}

	var path xpath.LocationPath

	selection := inst.Select.AST()
	if copySelection := streamGroupCopySelection(inst.Select); copySelection != nil {
		selection = copySelection
	}

	switch value := selection.(type) {
	case xpath.LocationPath:
		path = value
	case *xpath.LocationPath:
		path = *value
	default:
		return nil
	}

	if path.Absolute || len(path.Steps) == 0 {
		return nil
	}

	step := path.Steps[0]
	if node, ok := step.NodeTest.(xdm.TypeTest); ok && node.Kind == xdm.NodeKindNode &&
		len(path.Steps) == 1 && step.Axis == xpath.AxisChild && len(step.Predicates) == 0 && streamGroupSupported(inst, inFork, streamGroupInput{}) {
		return &documentSelectionPlan{group: inst}
	}

	plan := &documentSelectionPlan{}
	if !plan.planGrouping(inst, inFork) || len(plan.path) != 1 || plan.path[0].Descendants {
		return nil
	}

	return plan
}
