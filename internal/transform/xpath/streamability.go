// Derived from lestrrat-go/helium at 7362c0a70122a757780f4d0b545a9b370dead6ab.
// Copyright (c) 2015 lestrrat. MIT License; see licenses/MIT-helium.txt at the repository root.

package xpath

import (
	"maps"
	"math"
	"math/big"
	"slices"
	"strings"

	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/transform/xdm"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/internal/xmlchar"
)

// StreamInfo exposes precomputed expression properties to internal consumers,
// including XSLT pattern analysis. It grants no W3C streamability claim.
type StreamInfo struct {
	// UsedFunctions records lexical function names found in the compiled syntax.
	UsedFunctions map[string]struct{}
	// AxisUsed is a bit set of navigation axes used by the expression.
	AxisUsed uint16
	// HasDownwardStep reports child or descendant navigation in the syntax.
	HasDownwardStep bool
	// HasDescOrSelf reports use of the descendant-or-self axis.
	HasDescOrSelf bool
	// IsContextItem reports an expression representing the context item directly.
	IsContextItem bool
}

// AST returns the root AST node of the compiled expression.
// XSLT pattern analysis traverses it with WalkExpr.
func (e *Expression) AST() Expr {
	return e.astExpr()
}

// StreamInfo returns an independent snapshot of precomputed syntax properties. These
// properties support internal analysis and do not establish W3C streamability.
func (e *Expression) StreamInfo() StreamInfo {
	if e == nil || e.program == nil {
		return StreamInfo{}
	}

	s := e.program.stream

	return StreamInfo{
		AxisUsed:        s.axisUsed,
		HasDownwardStep: s.hasDownwardStep,
		HasDescOrSelf:   s.hasDescOrSelf,
		UsedFunctions:   maps.Clone(s.usedFunctions),
		IsContextItem:   s.isContextItem,
	}
}

// StreamingChildPath identifies an element-only child path over the streamed
// document node. A single terminal integer predicate is bounded per parent.
func (e *Expression) StreamingChildPath(expression Expr) ([]tree.RecordStep, bool) {
	return e.streamingChildPath(expression, false)
}

// StreamingPositionalChildPath also accepts a literal positive position
// on each intermediate child step.
func (e *Expression) StreamingPositionalChildPath(expression Expr) ([]tree.RecordStep, bool) {
	return e.streamingChildPath(expression, true)
}

func (e *Expression) streamingChildPath(expression Expr, intermediatePositions bool) ([]tree.RecordStep, bool) {
	path, ok := sourceLocationPath(expression)
	if !ok {
		return nil, false
	}

	path.Steps = skipContextNodeStep(path.Steps)
	if len(path.Steps) == 0 {
		return nil, false
	}

	steps := make([]tree.RecordStep, 0, len(path.Steps))
	for i, step := range path.Steps {
		name, named := step.NodeTest.(xdm.NameTest)
		if step.Axis != AxisChild || !named {
			return nil, false
		}

		selected, ok := e.streamingName(name)
		if !ok {
			return nil, false
		}

		if len(step.Predicates) != 0 {
			if !intermediatePositions && i != len(path.Steps)-1 || len(step.Predicates) != 1 {
				return nil, false
			}

			selected.Position = streamingPosition(step.Predicates[0])
			if selected.Position == 0 {
				return nil, false
			}
		}

		steps = append(steps, selected)
	}

	return steps, true
}

// StreamingPredicatePrefix splits a path at its first intermediate predicate.
// The caller can select that element as a record and evaluate the remaining
// location steps with the complete record as focus.
func (e *Expression) StreamingPredicatePrefix(expression Expr) (*Expression, LocationPath, bool) {
	path, ok := sourceLocationPath(expression)
	if !ok || len(path.Steps) < 2 {
		return nil, LocationPath{}, false
	}

	path.Steps = skipContextNodeStep(path.Steps)
	if len(path.Steps) < 2 {
		return nil, LocationPath{}, false
	}

	for i, step := range path.Steps[:len(path.Steps)-1] {
		if len(step.Predicates) == 0 {
			continue
		}

		prefix := LocationPath{Absolute: path.Absolute, Steps: path.Steps[:i+1]}
		suffix := LocationPath{Steps: path.Steps[i+1:]}
		fragment, err := e.CompileFragment(prefix)

		return fragment, suffix, err == nil
	}

	return nil, LocationPath{}, false
}

// StreamingRecordFilter compiles a terminal, non-positional filter separately
// from its child path, preserving its static XPath context.
func (e *Expression) StreamingRecordFilter() ([]tree.RecordStep, *Expression, bool) {
	return e.streamingRecordFilter(false, false)
}

// StreamingRecordFilterWithDescendants also allows a leading descendant
// search with a motionless predicate on the selected element.
func (e *Expression) StreamingRecordFilterWithDescendants() ([]tree.RecordStep, *Expression, bool) {
	return e.streamingRecordFilter(false, true)
}

// StreamingGroupedRecordFilter allows a filter to read the containing
// grounded group, independently of the records of a nested source document.
func (e *Expression) StreamingGroupedRecordFilter() ([]tree.RecordStep, *Expression, bool) {
	return e.streamingRecordFilter(true, true)
}

func (e *Expression) streamingRecordFilter(grouped, descendants bool) ([]tree.RecordStep, *Expression, bool) {
	path, ok := sourceLocationPath(e.AST())
	if !ok || len(path.Steps) == 0 {
		return nil, nil, false
	}

	last := len(path.Steps) - 1

	predicates := path.Steps[last].Predicates
	if len(predicates) != 1 {
		return nil, nil, false
	}

	path.Steps = slices.Clone(path.Steps)
	path.Steps[last].Predicates = nil

	steps, ok := e.StreamingChildPath(path)
	if descendants && !ok {
		steps, ok = e.StreamingCountPath(path)
	}

	if !ok || steps[0].Descendants && len(steps) != 1 {
		return nil, nil, false
	}

	filter, err := e.CompileFragment(predicates[0])
	if err != nil {
		return nil, nil, false
	}

	focus := StreamClass{Posture: StreamStriding, Kinds: StreamElement}

	scope := StreamContext{Focus: focus, Current: focus}
	if grouped {
		scope.Group = StreamClass{Posture: StreamGrounded, Kinds: StreamNodes}
	}

	class := filter.ClassifyStream(scope)
	if class.Unknown || class.Sweep != StreamMotionless || class.Kinds == 0 || class.Kinds&StreamNumeric != 0 {
		return nil, nil, false
	}

	return steps, filter, true
}

// CompileFragment compiles part of this expression with the same static context.
func (e *Expression) CompileFragment(fragment Expr) (*Expression, error) {
	program, prefixes, err := compileVMProgram(fragment)
	if err != nil {
		return nil, err
	}

	result := *e
	result.ast, result.program, result.prefixPlan = fragment, program, prefixes

	return &result, nil
}

// StreamAttributeEquality is a general comparison between one untyped input
// attribute and a variable outside the streamed source.
type StreamAttributeEquality struct {
	Step      int
	Attribute tree.RecordStep
	Variable  string
	Collation string
}

// StreamingFilteredChildPath permits named attribute equality tests in an
// otherwise ordinary child path.
func (e *Expression) StreamingFilteredChildPath(expression Expr) ([]tree.RecordStep, []StreamAttributeEquality, bool) {
	path, ok := sourceLocationPath(expression)
	if !ok {
		return nil, nil, false
	}

	path.Steps = slices.Clone(path.Steps)

	var equality []StreamAttributeEquality

	for i := range path.Steps {
		step := &path.Steps[i]
		if len(step.Predicates) == 1 && streamingPosition(step.Predicates[0]) == 0 {
			test, ok := e.streamingAttributeEquality(step.Predicates[0])
			if !ok {
				return nil, nil, false
			}

			test.Step = i
			equality = append(equality, test)
			step.Predicates = nil
		}
	}

	steps, ok := e.StreamingChildPath(path)

	return steps, equality, ok
}

// StreamingFilteredCountPath also recognizes a descendant element test
// restricted by a named attribute on its immediate parent.
func (e *Expression) StreamingFilteredCountPath(expression Expr) ([]tree.RecordStep, []StreamAttributeEquality, bool) {
	if steps, equality, ok := e.StreamingFilteredChildPath(expression); ok {
		return steps, equality, true
	}

	selected, ok := streamSingleDescendantStep(expression)
	if !ok || len(selected.Predicates) != 1 {
		return nil, nil, false
	}

	parent, equality, ok := e.streamParentAttributeEquality(selected.Predicates[0])
	if !ok {
		return nil, nil, false
	}

	// A descendant E whose parent P satisfies the predicate is selected by
	// a descendant P followed by the child E. Neither selection duplicates
	// nodes because an element has only one immediate parent.
	selected.Axis, selected.Predicates = AxisChild, nil
	parent.Axis = AxisChild

	path, ok := e.StreamingChildPath(LocationPath{Steps: []Step{parent, selected}})
	if !ok {
		return nil, nil, false
	}

	path[0].Descendants = true

	return path, []StreamAttributeEquality{equality}, true
}

func streamSingleDescendantStep(expression Expr) (Step, bool) {
	path, ok := sourceLocationPath(expression)
	if !ok {
		return Step{}, false
	}

	steps := path.Steps
	if len(steps) > 0 && streamPlainNodeStep(steps[0], AxisSelf) {
		steps = steps[1:]
	}

	if len(steps) == 1 && steps[0].Axis == AxisDescendant {
		return steps[0], true
	}

	if len(steps) == 2 && streamPlainNodeStep(steps[0], AxisDescendantOrSelf) && steps[1].Axis == AxisChild {
		return steps[1], true
	}

	return Step{}, false
}

func streamPlainNodeStep(step Step, axis AxisType) bool {
	node, ok := step.NodeTest.(xdm.TypeTest)

	return ok && node.Kind == xdm.NodeKindNode && step.Axis == axis && len(step.Predicates) == 0
}

func (e *Expression) streamParentAttributeEquality(expression Expr) (Step, StreamAttributeEquality, bool) {
	comparison, ok := derefExpr(expression).(BinaryExpr)
	if !ok || comparison.Op != TokenEquals {
		return Step{}, StreamAttributeEquality{}, false
	}

	path, ok := derefExpr(comparison.Left).(LocationPath)
	if !ok || path.Absolute || len(path.Steps) != 2 {
		return Step{}, StreamAttributeEquality{}, false
	}

	parent := path.Steps[0]
	if parent.Axis != AxisParent || len(parent.Predicates) != 0 {
		return Step{}, StreamAttributeEquality{}, false
	}

	comparison.Left = LocationPath{Steps: path.Steps[1:]}
	equality, ok := e.streamingAttributeEquality(comparison)

	return parent, equality, ok
}

func (e *Expression) streamingAttributeEquality(expression Expr) (StreamAttributeEquality, bool) {
	comparison, ok := derefExpr(expression).(BinaryExpr)
	if !ok || comparison.Op != TokenEquals {
		return StreamAttributeEquality{}, false
	}

	variable, ok := derefExpr(comparison.Right).(VariableExpr)
	if !ok {
		return StreamAttributeEquality{}, false
	}

	attr, ok := e.streamingEqualityAttribute(comparison.Left)
	lexical := variable.Name

	if variable.Prefix != "" {
		lexical = variable.Prefix + ":" + lexical
	}

	return StreamAttributeEquality{Attribute: attr, Variable: VariableKey(lexical, e.staticNamespaces), Collation: e.staticCollation}, ok
}

func (e *Expression) streamingEqualityAttribute(expr Expr) (tree.RecordStep, bool) {
	path, ok := derefExpr(expr).(LocationPath)
	if !ok || path.Absolute || len(path.Steps) != 1 {
		return tree.RecordStep{}, false
	}

	step := path.Steps[0]
	name, named := step.NodeTest.(xdm.NameTest)

	if step.Axis != AxisAttribute || !named || name.Local == "*" || len(step.Predicates) != 0 {
		return tree.RecordStep{}, false
	}

	return e.streamingAttributeName(name)
}

// StreamingTextParentPath identifies a child path ending in an unfiltered
// text() step. Only unfiltered element steps may precede it.
func (e *Expression) StreamingTextParentPath(expression Expr) ([]tree.RecordStep, bool) {
	path, ok := sourceLocationPath(expression)
	if !ok || len(path.Steps) < 2 {
		return nil, false
	}

	last := path.Steps[len(path.Steps)-1]

	test, text := last.NodeTest.(xdm.TypeTest)
	if last.Axis != AxisChild || !text || test.Kind != xdm.NodeKindText {
		return nil, false
	}

	for _, step := range path.Steps {
		if len(step.Predicates) != 0 {
			return nil, false
		}
	}

	path.Steps = path.Steps[:len(path.Steps)-1]

	return e.StreamingCountPath(path)
}

// StreamingFilteredTextProjection separates a parent record path from its
// terminal filtered text step. The latter runs against one complete parent.
func (e *Expression) StreamingFilteredTextProjection(expression Expr) ([]tree.RecordStep, *Expression, bool) {
	path, ok := sourceLocationPath(expression)
	if !ok || len(path.Steps) < 2 {
		return nil, nil, false
	}

	last := len(path.Steps) - 1

	textStep := path.Steps[last]
	if len(textStep.Predicates) == 0 {
		return nil, nil, false
	}

	path.Steps = slices.Clone(path.Steps)
	path.Steps[last].Predicates = nil

	parents, ok := e.StreamingTextParentPath(path)
	if !ok {
		return nil, nil, false
	}

	projection, err := e.CompileFragment(LocationPath{Steps: []Step{textStep}})

	return parents, projection, err == nil
}

// StreamingLeafProjection splits a location path at a final attribute or text
// step. The step and its predicates run with the complete parent as focus.
func (e *Expression) StreamingLeafProjection(expression Expr) (parent, leaf *Expression, ok bool) {
	path, exists := sourceLocationPath(expression)
	if !exists || len(path.Steps) < 2 {
		return nil, nil, false
	}

	last := len(path.Steps) - 1
	step := path.Steps[last]
	test, text := step.NodeTest.(xdm.TypeTest)

	if step.Axis != AxisAttribute && (step.Axis != AxisChild || !text || test.Kind != xdm.NodeKindText) {
		return nil, nil, false
	}

	path.Steps = path.Steps[:last]

	parent, err := e.CompileFragment(path)
	if err != nil {
		return nil, nil, false
	}

	leaf, err = e.CompileFragment(LocationPath{Steps: []Step{step}})

	return parent, leaf, err == nil
}

// StreamingTextProjection separates the record path from its child or
// descendant text() selection. For a leading descendant search, the
// local expression includes nested matches in source document order.
func (e *Expression) StreamingTextProjection(expression Expr) ([]tree.RecordStep, *Expression, bool) {
	path, ok := sourceLocationPath(expression)
	if !ok || len(path.Steps) < 2 {
		return nil, nil, false
	}

	last := len(path.Steps) - 1

	text := path.Steps[last]
	if !streamPlainTextStep(text) {
		return nil, nil, false
	}

	if last > 1 && text.Axis == AxisChild && streamPlainNodeStep(path.Steps[last-1], AxisDescendantOrSelf) {
		last--
	}

	parents := LocationPath{Absolute: path.Absolute, Steps: path.Steps[:last]}
	local := path.Steps[last:]

	records, ok := e.StreamingPositionalChildPath(parents)
	if !ok {
		records, ok = e.StreamingCountPath(parents)
		if !ok || len(records) != 1 || !records[0].Descendants {
			return nil, nil, false
		}

		parent := parents.Steps[len(parents.Steps)-1]
		parent.Axis = AxisDescendantOrSelf
		local = append([]Step{parent}, local...)
	}

	selection, err := e.CompileFragment(LocationPath{Steps: local})

	return records, selection, err == nil
}

func streamPlainTextStep(step Step) bool {
	test, ok := step.NodeTest.(xdm.TypeTest)

	return ok && test.Kind == xdm.NodeKindText && len(step.Predicates) == 0 &&
		(step.Axis == AxisChild || step.Axis == AxisDescendant)
}

// StreamingAncestorProjection splits a forward element selection from one
// reverse-axis step and its optional terminal attribute or namespace step.
// A terminal namespace step can also follow the forward selection directly.
func (e *Expression) StreamingAncestorProjection(expression Expr) ([]tree.RecordStep, *Expression, bool, bool) {
	path, ok := sourceLocationPath(expression)
	if !ok || len(path.Steps) < 2 {
		return nil, nil, false, false
	}

	index, atomicLeaf := streamAncestorProjectionSuffix(path.Steps)
	if index == 0 {
		return nil, nil, false, false
	}

	prefix := LocationPath{Absolute: path.Absolute, Steps: path.Steps[:index]}

	records, ok := e.StreamingPositionalChildPath(prefix)
	if !ok {
		records, ok = e.StreamingCountPath(prefix)
		if !ok || !records[0].Descendants || len(records) != 1 {
			return nil, nil, false, false
		}
	}

	selection, err := e.CompileFragment(LocationPath{Steps: path.Steps[index:]})

	return records, selection, atomicLeaf, err == nil
}

func streamAncestorProjectionSuffix(steps []Step) (int, bool) {
	last := len(steps) - 1

	leaf := steps[last]
	if leaf.Axis != AxisAttribute && leaf.Axis != AxisNamespace {
		if streamAncestorProjectionStep(leaf, false) {
			return last, false
		}

		return 0, false
	}

	for _, predicate := range leaf.Predicates {
		if streamingPosition(predicate) == 0 {
			return 0, false
		}
	}

	if streamAncestorProjectionStep(steps[last-1], true) {
		return last - 1, true
	}

	if leaf.Axis == AxisNamespace {
		return last, true
	}

	return 0, false
}

func streamAncestorProjectionStep(step Step, atomicLeaf bool) bool {
	if step.Axis != AxisParent && step.Axis != AxisAncestor && step.Axis != AxisAncestorOrSelf {
		return false
	}

	for _, predicate := range step.Predicates {
		if streamingPosition(predicate) == 0 {
			return false
		}
	}

	switch test := step.NodeTest.(type) {
	case xdm.NameTest:
		return true
	case xdm.ElementTest:
		return test.TypeName == ""
	case xdm.TypeTest:
		return atomicLeaf && test.Kind == xdm.NodeKindNode
	default:
		return false
	}
}

// StreamingCountPath also permits a leading descendant search. Counting
// matched start tags requires no grounding, even for nested matches.
func (e *Expression) StreamingCountPath(expression Expr) ([]tree.RecordStep, bool) {
	path, ok := sourceLocationPath(expression)
	if !ok || len(path.Steps) == 0 {
		return nil, false
	}

	steps := path.Steps
	if first := steps[0]; first.Axis == AxisSelf && len(first.Predicates) == 0 {
		if node, ok := first.NodeTest.(xdm.TypeTest); ok && node.Kind == xdm.NodeKindNode {
			steps = steps[1:]
		}
	}

	if len(steps) > 1 && steps[0].Axis == AxisDescendantOrSelf && len(steps[0].Predicates) == 0 {
		if node, ok := steps[0].NodeTest.(xdm.TypeTest); ok && node.Kind == xdm.NodeKindNode {
			path.Steps = steps[1:]
			return e.descendantCountPath(path)
		}
	}

	if len(steps) > 0 && steps[0].Axis == AxisDescendant {
		path.Steps = slices.Clone(steps)
		path.Steps[0].Axis = AxisChild

		return e.descendantCountPath(path)
	}

	return e.StreamingChildPath(path)
}

// StreamingSingleDescendantPath compiles a path with one descendant gap
// and no predicates. Descendants marks the step after the gap, which may
// occur between two child steps.
func (e *Expression) StreamingSingleDescendantPath(expression Expr) ([]tree.RecordStep, bool) {
	path, ok := sourceLocationPath(expression)
	if !ok {
		return nil, false
	}

	steps, gap := streamingDescendantSteps(skipContextNodeStep(path.Steps))
	if gap < 0 {
		return nil, false
	}

	path.Steps = steps

	result, ok := e.StreamingChildPath(path)
	if !ok {
		return nil, false
	}

	result[gap].Descendants = true

	return result, true
}

// StreamSetStep combines a start-tag test with an optional condition on the
// ordinal of the matching child among its siblings.
type StreamSetStep struct {
	tree.RecordStep
	MatchPosition func(int) bool
}

// StreamingSetOperandPath extracts element paths with bounded position tests
// on child axes, or codepoint equality with a string literal on named attributes.
func (e *Expression) StreamingSetOperandPath(expression Expr) ([]StreamSetStep, bool) {
	if path, ok := e.StreamingPositionalChildPath(expression); ok {
		return streamSetSteps(path), true
	}

	if path, ok := e.StreamingSingleDescendantPath(expression); ok {
		return streamSetSteps(path), true
	}

	path, ok := sourceLocationPath(expression)
	if !ok {
		return nil, false
	}

	path.Steps = slices.Clone(skipContextNodeStep(path.Steps))
	tests := make([]StreamSetStep, 0, len(path.Steps))

	for i := range path.Steps {
		step := &path.Steps[i]
		if step.Axis == AxisDescendantOrSelf {
			continue
		}

		test, ok := e.streamSetStepTest(step)
		if !ok {
			return nil, false
		}

		tests = append(tests, test)
	}

	selected, ok := e.StreamingChildPath(path)
	if !ok {
		selected, ok = e.StreamingSingleDescendantPath(path)
	}

	if !ok || len(selected) != len(tests) {
		return nil, false
	}

	for i := range selected {
		selected[i].MatchAttributes = tests[i].MatchAttributes
		selected[i].Position = tests[i].Position
		tests[i].RecordStep = selected[i]
	}

	return tests, true
}

func streamSetSteps(path []tree.RecordStep) []StreamSetStep {
	steps := make([]StreamSetStep, len(path))
	for i, step := range path {
		steps[i].RecordStep = step
	}

	return steps
}

func (e *Expression) streamSetStepTest(step *Step) (StreamSetStep, bool) {
	test := StreamSetStep{}

	if len(step.Predicates) == 0 {
		return test, true
	}

	if len(step.Predicates) != 1 {
		return test, false
	}

	predicate := step.Predicates[0]
	step.Predicates = nil

	if step.Axis == AxisChild {
		test.Position = streamingPosition(predicate)
		if test.Position != 0 {
			return test, true
		}

		test.MatchPosition = e.streamSetPositionTest(predicate)
		if test.MatchPosition != nil {
			return test, true
		}
	}

	if e.staticCollation == "" || e.staticCollation == lexicon.CollationCodepoint {
		test.MatchAttributes = e.streamLiteralAttributeFilter(predicate)
	}

	return test, test.MatchAttributes != nil
}

func (e *Expression) streamSetPositionTest(predicate Expr) func(int) bool {
	comparison, ok := derefExpr(predicate).(BinaryExpr)
	if !ok || comparison.Op != TokenEquals {
		return nil
	}

	if interval, ok := derefExpr(comparison.Right).(RangeExpr); ok && e.streamSetPositionCall(comparison.Left) {
		first, last := streamingPosition(interval.Start), streamingPosition(interval.End)
		if first != 0 && last != 0 {
			return func(position int) bool { return position >= first && position <= last }
		}

		return nil
	}

	mod, ok := derefExpr(comparison.Left).(BinaryExpr)
	if !ok || mod.Op != TokenMod || !e.streamSetPositionCall(mod.Left) {
		return nil
	}

	divisor := streamingPosition(mod.Right)

	remainder, ok := streamLiteralNonnegativeInteger(comparison.Right)
	if divisor == 0 || !ok {
		return nil
	}

	return func(position int) bool { return position%divisor == remainder }
}

func (e *Expression) streamSetPositionCall(expr Expr) bool {
	call, ok := derefExpr(expr).(FunctionCall)
	if !ok || len(call.Args) != 0 {
		return false
	}

	name, builtin := e.StreamingFunction(call)

	return builtin && name == lexicon.FnPosition
}

func streamLiteralNonnegativeInteger(expr Expr) (int, bool) {
	literal, _ := derefExpr(expr).(LiteralExpr)

	integer, ok := literal.Value.(*big.Int)
	if !ok || integer.Sign() < 0 || !integer.IsInt64() || integer.Int64() > int64(math.MaxInt) {
		return 0, false
	}

	return int(integer.Int64()), true
}

func (e *Expression) streamLiteralAttributeFilter(predicate Expr) func([]tree.Attribute) (bool, error) {
	comparison, ok := derefExpr(predicate).(BinaryExpr)
	if !ok || comparison.Op != TokenEquals {
		return nil
	}

	literal, ok := derefExpr(comparison.Right).(LiteralExpr)
	if !ok {
		return nil
	}

	value, ok := literal.Value.(string)
	if !ok {
		return nil
	}

	name, ok := e.streamingEqualityAttribute(comparison.Left)
	if !ok || name.AnyNamespace {
		return nil
	}

	return func(attributes []tree.Attribute) (bool, error) {
		for _, attribute := range attributes {
			if attribute.Name == name.Name {
				text := attribute.Value
				if attribute.Name == (tree.Name{Space: tree.XMLNamespace, Local: lexicon.AttrID}) {
					text = xmlchar.CollapseSpace(text)
				}

				return text == value, nil
			}
		}

		return false, nil
	}
}

func streamingDescendantSteps(original []Step) ([]Step, int) {
	steps := make([]Step, 0, len(original))
	gap, pending := -1, false

	for _, step := range original {
		if len(step.Predicates) != 0 {
			return nil, -1
		}

		if step.Axis == AxisDescendantOrSelf {
			test, ok := step.NodeTest.(xdm.TypeTest)
			if !ok || test.Kind != xdm.NodeKindNode || pending || gap >= 0 {
				return nil, -1
			}

			pending = true

			continue
		}

		if step.Axis == AxisDescendant || pending {
			if gap >= 0 || pending && step.Axis != AxisChild {
				return nil, -1
			}

			gap, pending = len(steps), false
			step.Axis = AxisChild
		}

		if step.Axis != AxisChild {
			return nil, -1
		}

		steps = append(steps, step)
	}

	if pending {
		return nil, -1
	}

	return steps, gap
}

func sourceLocationPath(expression Expr) (LocationPath, bool) {
	switch path := derefExpr(expression).(type) {
	case LocationPath:
		return path, true
	case PathExpr:
		if _, contextItem := derefExpr(path.Filter).(ContextItemExpr); contextItem && path.Path != nil {
			return *path.Path, true
		}
	}

	return LocationPath{}, false
}

func skipContextNodeStep(steps []Step) []Step {
	if len(steps) != 0 && steps[0].Axis == AxisSelf && len(steps[0].Predicates) == 0 {
		if node, ok := steps[0].NodeTest.(xdm.TypeTest); ok && node.Kind == xdm.NodeKindNode {
			return steps[1:]
		}
	}

	return steps
}

func (e *Expression) descendantCountPath(path LocationPath) ([]tree.RecordStep, bool) {
	for _, step := range path.Steps {
		if len(step.Predicates) != 0 {
			return nil, false
		}
	}

	result, ok := e.StreamingChildPath(path)
	if ok {
		result[0].Descendants = true
	}

	return result, ok
}

func (e *Expression) streamingName(name xdm.NameTest) (tree.RecordStep, bool) {
	selected := tree.RecordStep{
		Local: name.Local, Space: name.URI,
		AnyLocal:     name.Local == "*",
		AnyNamespace: name.Prefix == "*",
	}
	if name.URIQualified || name.URI != "" || selected.AnyNamespace {
		return selected, true
	}

	if name.Prefix == "" {
		selected.AnyNamespace = selected.AnyLocal
		selected.Space = e.staticNamespaces[""]

		return selected, true
	}

	var ok bool

	selected.Space, ok = e.staticNamespaces[name.Prefix]

	return selected, ok
}

func streamingPosition(expression Expr) int {
	position, _ := streamLiteralNonnegativeInteger(expression)

	return position
}

// StreamingFunction reports the expanded name of a static XPath function call.
func (e *Expression) StreamingFunction(call FunctionCall) (string, bool) {
	name := e.StreamingFunctionName(call)
	return name.Name, name.URI == lexicon.NamespaceFn
}

// StreamingVariableKey resolves a variable against the namespaces in scope
// at its reference, using the same expanded key as evaluation.
func (e *Expression) StreamingVariableKey(variable VariableExpr) string {
	return VariableKey(variable.Name, e.staticNamespaces)
}

// StreamingFunctionName resolves the static expanded name of a function call.
func (e *Expression) StreamingFunctionName(call FunctionCall) QualifiedName {
	return streamClassifier{namespaces: e.staticNamespaces}.qualifiedName(call.Prefix, call.Name, lexicon.NamespaceFn)
}

// StreamingContextProjection separates a streamable element selection and a
// context-only function step. The caller decides which functions are admitted.
func (e *Expression) StreamingContextProjection(expression Expr) ([]tree.RecordStep, FunctionCall, bool) {
	step, ok := derefExpr(expression).(PathStepExpr)
	if !ok || step.DescOrSelf {
		return nil, FunctionCall{}, false
	}

	call, ok := derefExpr(step.Right).(FunctionCall)
	if !ok || len(call.Args) > 1 {
		return nil, FunctionCall{}, false
	}

	if len(call.Args) == 1 {
		if _, ok := derefExpr(call.Args[0]).(ContextItemExpr); !ok {
			return nil, FunctionCall{}, false
		}
	} else if name, builtin := e.StreamingFunction(call); !builtin || name != fnNameData && name != lexicon.FnCopyOf {
		return nil, FunctionCall{}, false
	}

	path, ok := e.StreamingCountPath(step.Left)

	return path, call, ok && (!path[0].Descendants || len(path) == 1)
}

// StreamingAttributeParentPath separates a named attribute step from its
// element-only parent path.
func (e *Expression) StreamingAttributeParentPath(expression Expr) ([]tree.RecordStep, tree.RecordStep, bool) {
	path, attribute, ok := e.streamingAttributeSelection(expression)
	if !ok {
		return nil, tree.RecordStep{}, false
	}

	parents, ok := e.StreamingChildPath(path)

	return parents, attribute, ok
}

// StreamingAttributeSelection exposes the parent selection before planning its
// terminal predicate. The attribute axis itself is handled within each record.
func (e *Expression) StreamingAttributeSelection() (*Expression, tree.RecordStep, bool) {
	path, attribute, ok := e.streamingAttributeSelection(e.AST())
	if !ok {
		return nil, tree.RecordStep{}, false
	}

	parent, err := e.CompileFragment(path)

	return parent, attribute, err == nil
}

func (e *Expression) streamingAttributeSelection(expression Expr) (LocationPath, tree.RecordStep, bool) {
	path, ok := sourceLocationPath(expression)
	if !ok || len(path.Steps) < 2 {
		return LocationPath{}, tree.RecordStep{}, false
	}

	last := path.Steps[len(path.Steps)-1]
	name, named := last.NodeTest.(xdm.NameTest)

	if last.Axis != AxisAttribute || !named || len(last.Predicates) != 0 {
		return LocationPath{}, tree.RecordStep{}, false
	}

	attribute, ok := e.streamingAttributeName(name)
	if !ok {
		return LocationPath{}, tree.RecordStep{}, false
	}

	path.Steps = path.Steps[:len(path.Steps)-1]

	return path, attribute, true
}

func (e *Expression) streamingAttributeName(name xdm.NameTest) (tree.RecordStep, bool) {
	attribute, ok := e.streamingName(name)
	if name.Prefix == "" && !name.URIQualified && name.URI == "" {
		attribute.Space = ""
	}

	return attribute, ok
}

// StreamingTypeName resolves an element type test in its expression's static namespace context.
func (e *Expression) StreamingTypeName(lexical string) (tree.Name, bool) {
	if lexical == "" {
		return tree.Name{}, true
	}

	prefix, name := "", lexical
	if !strings.HasPrefix(lexical, lexicon.EQNamePrefix) {
		if p, local, found := strings.Cut(lexical, ":"); found {
			prefix, name = p, local
		}
	}

	resolved := streamClassifier{namespaces: e.staticNamespaces}.qualifiedName(prefix, name, e.staticNamespaces[""])

	return tree.Name{Space: resolved.URI, Local: resolved.Name}, resolved.Name != "" && (prefix == "" || resolved.URI != "")
}

// WalkExpr visits the shared XPath syntax tree, calling fn for each expression.
// Returning false skips that node's children.
func WalkExpr(expr Expr, fn func(Expr) bool) {
	if expr == nil {
		return
	}
	// Dereference pointer types to value types so type switches work uniformly.
	expr = derefExpr(expr)
	if !fn(expr) {
		return
	}

	walkChildren(expr, fn)
}

// computeStreamInfo collects navigation and function-use properties in one syntax-tree
// walk.
func computeStreamInfo(ast Expr) streamInfo {
	si := streamInfo{
		usedFunctions: make(map[string]struct{}),
	}

	switch v := derefExpr(ast).(type) {
	case ContextItemExpr:
		si.isContextItem = true
	case vmLocationPathExpr:
		// The direct compiler lowers "." to self::node(); recognize it.
		computeStreamInfoAbsolute(&v, &si)
	}

	WalkExpr(ast, si.observe)

	return si
}

func derefExpr(expr Expr) Expr {
	switch e := expr.(type) {
	case *LocationPath:
		if e == nil {
			return nil
		}

		return *e
	case *BinaryExpr:
		if e == nil {
			return nil
		}

		return *e
	case *FilterExpr:
		if e == nil {
			return nil
		}

		return *e
	case *PathExpr:
		if e == nil {
			return nil
		}

		return *e
	case *FunctionCall:
		if e == nil {
			return nil
		}

		return *e
	default:
		return expr
	}
}

func walkChildren(expr Expr, fn func(Expr) bool) {
	if walkPathChildren(expr, fn) {
		return
	}

	if walkBindingChildren(expr, fn) {
		return
	}

	walkValueChildren(expr, fn)
}

func walkPathChildren(expr Expr, fn func(Expr) bool) bool {
	switch e := expr.(type) {
	case LocationPath:
		for _, step := range e.Steps {
			for _, pred := range step.Predicates {
				WalkExpr(pred, fn)
			}
		}

		return true

	case vmLocationPathExpr:
		for _, step := range e.Steps {
			for _, pred := range step.Predicates {
				WalkExpr(pred, fn)
			}
		}

		return true

	case FilterExpr:
		WalkExpr(e.Expr, fn)

		for _, pred := range e.Predicates {
			WalkExpr(pred, fn)
		}

		return true

	case PathExpr:
		WalkExpr(e.Filter, fn)

		if e.Path != nil {
			WalkExpr(*e.Path, fn)
		}

		return true

	case vmPathExpr:
		WalkExpr(e.Filter, fn)

		if e.Path != nil {
			WalkExpr(*e.Path, fn)
		}

		return true

	case PathStepExpr:
		WalkExpr(e.Left, fn)
		WalkExpr(e.Right, fn)

		return true

	case LookupExpr:
		WalkExpr(e.Expr, fn)
		WalkExpr(e.Key, fn)

		return true

	case UnaryLookupExpr:
		WalkExpr(e.Key, fn)

		return true
	}

	return false
}

func walkBindingChildren(expr Expr, fn func(Expr) bool) bool {
	switch e := expr.(type) {
	case FLWORExpr:
		for _, clause := range e.Clauses {
			switch c := clause.(type) {
			case ForClause:
				WalkExpr(c.Expr, fn)
			case LetClause:
				WalkExpr(c.Expr, fn)
			}
		}

		WalkExpr(e.Return, fn)

		return true

	case QuantifiedExpr:
		for _, b := range e.Bindings {
			WalkExpr(b.Domain, fn)
		}

		WalkExpr(e.Satisfies, fn)

		return true

	case IfExpr:
		WalkExpr(e.Cond, fn)
		WalkExpr(e.Then, fn)
		WalkExpr(e.Else, fn)

		return true

	case TryCatchExpr:
		WalkExpr(e.Try, fn)

		for _, cc := range e.Catches {
			WalkExpr(cc.Expr, fn)
		}

		return true

	case InlineFunctionExpr:
		WalkExpr(e.Body, fn)

		return true
	}

	return false
}

func walkValueChildren(expr Expr, fn func(Expr) bool) {
	switch e := expr.(type) {
	case LiteralExpr, VariableExpr, RootExpr, ContextItemExpr, PlaceholderExpr:
		// leaf nodes

	case BinaryExpr:
		WalkExpr(e.Left, fn)
		WalkExpr(e.Right, fn)

	case UnaryExpr:
		WalkExpr(e.Operand, fn)

	case ConcatExpr:
		WalkExpr(e.Left, fn)
		WalkExpr(e.Right, fn)

	case SimpleMapExpr:
		WalkExpr(e.Left, fn)
		WalkExpr(e.Right, fn)

	case RangeExpr:
		WalkExpr(e.Start, fn)
		WalkExpr(e.End, fn)

	case UnionExpr:
		WalkExpr(e.Left, fn)
		WalkExpr(e.Right, fn)

	case IntersectExceptExpr:
		WalkExpr(e.Left, fn)
		WalkExpr(e.Right, fn)

	case InstanceOfExpr:
		WalkExpr(e.Expr, fn)

	case CastExpr:
		WalkExpr(e.Expr, fn)

	case CastableExpr:
		WalkExpr(e.Expr, fn)

	case TreatAsExpr:
		WalkExpr(e.Expr, fn)

	case FunctionCall:
		for _, arg := range e.Args {
			WalkExpr(arg, fn)
		}

	case DynamicFunctionCall:
		WalkExpr(e.Func, fn)

		for _, arg := range e.Args {
			WalkExpr(arg, fn)
		}

	case NamedFunctionRef:
		// leaf

	case MapConstructorExpr:
		for _, pair := range e.Pairs {
			WalkExpr(pair.Key, fn)
			WalkExpr(pair.Value, fn)
		}

	case ArrayConstructorExpr:
		for _, item := range e.Items {
			WalkExpr(item, fn)
		}

	case SequenceExpr:
		for _, item := range e.Items {
			WalkExpr(item, fn)
		}
	}
}

func stepSelectsAtomicNodes(step *Step) bool {
	if step.Axis == AxisAttribute {
		return true
	}

	switch v := step.NodeTest.(type) {
	case xdm.TypeTest:
		switch v.Kind {
		case xdm.NodeKindText, xdm.NodeKindComment, xdm.NodeKindProcessingInstruction:
			return true
		}
	case xdm.AttributeTest:
		return true
	case xdm.NamespaceNodeTest:
		return true
	case xdm.PITest:
		return true
	}

	return false
}

func computeStreamInfoAbsolute(v *vmLocationPathExpr, si *streamInfo) {
	if !v.Absolute && len(v.Steps) == 1 {
		s := v.Steps[0]
		if s.Axis == AxisSelf && len(s.Predicates) == 0 {
			if tt, ok := s.NodeTest.(xdm.TypeTest); ok && tt.Kind == xdm.NodeKindNode {
				si.isContextItem = true
			}
		}
	}
}

func (si *streamInfo) observe(e Expr) bool {
	switch v := e.(type) {
	case LocationPath:
		for _, step := range v.Steps {
			si.observeStep(step.Axis)
		}
	case vmLocationPathExpr:
		for _, step := range v.Steps {
			si.observeStep(step.Axis)
		}
	case PathStepExpr:
		if v.DescOrSelf {
			si.hasDownwardStep = true
			si.hasDescOrSelf = true
		}
	case FunctionCall:
		if local, ok := streamFnLocalName(v); ok {
			si.usedFunctions[local] = struct{}{}
		}
	}

	return true
}

func (si *streamInfo) observeStep(axis AxisType) {
	si.axisUsed |= 1 << uint(axis)
	switch axis {
	case AxisChild, AxisDescendant, AxisDescendantOrSelf:
		si.hasDownwardStep = true
	}
}

// streamFnLocalName resolves a FunctionCall to its streamability local name via
// the lexicalFnLocalName helper, normalizing the EQName
// (Q{...}local) spelling the parseOptions keeps in FunctionCall.Name.
func streamFnLocalName(fc FunctionCall) (string, bool) {
	return lexicalFnLocalName(fc.Name, fc.Prefix)
}

func inspectPredicateMotion(e, pred Expr, step *Step) (bool, bool) {
	// These legacy motion-exclusion labels compare lexical function local names;
	// retaining self/current here neither registers nor validates such functions.
	const (
		predicateMotionSelfName = "self"
	)

	switch v := e.(type) {
	case LocationPath:
		for _, step := range v.Steps {
			switch step.Axis {
			case AxisChild, AxisDescendant, AxisDescendantOrSelf:
				return true, false
			}
		}
	case vmLocationPathExpr:
		for _, step := range v.Steps {
			switch step.Axis {
			case AxisChild, AxisDescendant, AxisDescendantOrSelf:
				return true, false
			}
		}
	case PathStepExpr:
		if v.DescOrSelf {
			return true, false
		}
	case FunctionCall:
		local, isFn := streamFnLocalName(v)
		if isFn && (local == lexicon.FnLast || local == lexicon.FnPosition) {
			return true, false
		}

		if isFn {
			switch local {
			case lexicon.FnName, nameLocalName, nameNamespaceURI, nameNodeName,
				predicateMotionSelfName, lexicon.FnGenerateID, fnNameBaseURI, fnNameDocumentURI,
				fnNameNilled, nameHasChildren, nameStringLength, lexicon.FnCurrent:
				return false, false
			}
		}
	case LiteralExpr:
		if e == pred {
			switch v.Value.(type) {
			case float64, *big.Int, *big.Rat:
				return true, false
			}
		}
	case InstanceOfExpr, CastableExpr:
		return false, false
	case ContextItemExpr:
		if step != nil && stepSelectsAtomicNodes(step) {
			return false, false
		}

		return true, false
	}

	return false, true
}

// isFnNamespacePrefix reports whether a function-call prefix names the XPath
// functions namespace (http://www.w3.org/2005/xpath-functions) for the purpose
// of streamability analysis. For function calls an empty prefix defaults to that
// namespace, and "fn" is the conventional reserved prefix bound to it, so both
// lexical forms name the same built-in. Streamability special-cases functions
// such as position()/last() by (namespace, local-name) and must therefore treat
// the unprefixed and "fn:"-prefixed spellings identically.
//
// This is a deliberately lexical check, not a namespace-resolved one: the
// analysis runs over the static AST with no access to a prefix->URI map (the map
// only exists at eval time, via the xpath evaluator's namespace bindings). We
// make the same assumption the xpath evaluator's own static-shape recognition
// already makes (eval_path.go positionCall: Prefix == "" || Prefix == "fn").
// Edge case: a caller that rebinds "fn" to a custom namespace and then calls
// fn:position() would have it resolve to a user function at eval time while
// streamability still treats it as the built-in. Rebinding the reserved "fn"
// prefix is pathological and unsupported here; consistency with the evaluator is
// preferred.
func isFnNamespacePrefix(prefix string) bool {
	return prefix == "" || prefix == prefixFn
}

// lexicalFnLocalName resolves a function call's lexical (name, prefix) to its
// local name for streamability analysis, reporting whether the call names the
// XPath functions namespace.
//
// The parseOptions keeps an EQName function call's whole braced spelling in the name
// (e.g. "Q{http://www.w3.org/2005/xpath-functions}position"), so a bare lexical
// comparison against "position"/"last" would miss it. This normalizes that form
// to its local part when the braced URI is the functions namespace. For the
// lexical (unprefixed or "fn:") forms it defers to isFnNamespacePrefix and
// returns name unchanged.
func lexicalFnLocalName(name, prefix string) (string, bool) {
	if strings.HasPrefix(name, lexicon.EQNamePrefix) {
		if idx := strings.Index(name, "}"); idx >= 0 {
			return name[idx+1:], name[2:idx] == lexicon.NamespaceFn
		}

		return name, false
	}

	return name, isFnNamespacePrefix(prefix)
}

// StreamSetPath describes an element anchor and an optional terminal selection.
// Ancestor selections use only the open start tags of the source.
type StreamSetPath struct {
	Ancestors            *Expression
	Steps                []StreamSetStep
	Text, DescendantText bool
	Attribute            bool
}

func (e *Expression) StreamingSetPath(operand Expr) (StreamSetPath, bool) {
	if steps, ok := e.StreamingSetOperandPath(operand); ok {
		return StreamSetPath{Steps: steps}, true
	}

	path, ok := sourceLocationPath(operand)
	if !ok || len(path.Steps) < 2 {
		return StreamSetPath{}, false
	}

	last := len(path.Steps) - 1
	leaf := path.Steps[last]

	var result StreamSetPath
	if streamPlainTextStep(leaf) {
		result.Text = true

		result.DescendantText = leaf.Axis == AxisDescendant
		if leaf.Axis == AxisChild && streamPlainNodeStep(path.Steps[last-1], AxisDescendantOrSelf) {
			last--
			result.DescendantText = true
		}
	} else {
		last, result.Attribute = streamAncestorProjectionSuffix(path.Steps)
		if last == 0 {
			return StreamSetPath{}, false
		}

		selection, err := e.CompileFragment(LocationPath{Steps: path.Steps[last:]})
		if err != nil {
			return StreamSetPath{}, false
		}

		result.Ancestors = selection
	}

	path.Steps = path.Steps[:last]
	result.Steps, ok = e.StreamingSetOperandPath(path)

	return result, ok
}

// StreamingAncestorDataPath recognizes a final /data(@name) step on an
// ancestor selection. Deduplicate owners before atomizing their attributes.
func (e *Expression) StreamingAncestorDataPath(operand Expr) (StreamSetPath, bool) {
	step, ok := operand.(PathStepExpr)
	if !ok || step.DescOrSelf {
		return StreamSetPath{}, false
	}

	call, ok := step.Right.(FunctionCall)
	if !ok || len(call.Args) != 1 {
		return StreamSetPath{}, false
	}

	name, builtin := e.StreamingFunction(call)
	owners, ok := sourceLocationPath(step.Left)

	attr, relative := sourceLocationPath(call.Args[0])
	if !builtin || name != "data" || !ok || !relative || attr.Absolute || len(attr.Steps) != 1 || attr.Steps[0].Axis != AxisAttribute {
		return StreamSetPath{}, false
	}

	owners.Steps = append(slices.Clone(owners.Steps), attr.Steps[0])
	path, ok := e.StreamingSetPath(owners)

	return path, ok && path.Ancestors != nil && path.Attribute
}
