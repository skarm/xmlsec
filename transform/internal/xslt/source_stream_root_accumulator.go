package xslt

import (
	"context"
	"maps"

	"github.com/skarm/xmlsec/internal/transform/xdm"
)

// A root stream keeps one accumulator value per declaration. Per-node state is
// used only while matching and processing the current record.
type rootStreamAccumulators struct {
	allowed        map[*accumulatorDef]struct{}
	values         map[string]xdm.Sequence
	errors         map[string]error
	names          []string
	documentBefore rootStreamAccumulatorSnapshot
	envelopeBefore rootStreamAccumulatorSnapshot
}

type rootStreamAccumulatorSnapshot struct {
	values map[string]xdm.Sequence
	errors map[string]error
}

func (s *rootStreamAccumulators) beforeSnapshot() rootStreamAccumulatorSnapshot {
	return rootStreamAccumulatorSnapshot{
		values: cloneAccumulatorSnapshot(s.values), errors: maps.Clone(s.errors),
	}
}

func (s rootStreamAccumulatorSnapshot) install(ec *execContext, node xdm.Node) {
	ec.storeAccumulatorSnapshot(ec.accumulatorBeforeByNode, ec.accumulatorBeforeErrorByNode, node, s.values, s.errors)
}

func newRootStreamAccumulators(sheet *Stylesheet, names []string) rootStreamAccumulators {
	return grantedRootAccumulators(sheet, streamedAccumulatorGrant(names, sheet))
}

func grantedRootAccumulators(sheet *Stylesheet, allowed map[*accumulatorDef]struct{}) rootStreamAccumulators {
	state := rootStreamAccumulators{allowed: allowed}
	if len(allowed) != 0 {
		state.values = make(map[string]xdm.Sequence, len(allowed))
		state.errors = make(map[string]error, len(allowed))

		for _, name := range sheet.accumulatorOrder {
			if _, ok := allowed[sheet.accumulators[name]]; ok {
				state.names = append(state.names, name)
			}
		}
	}

	return state
}

func streamedAccumulatorGrant(names []string, sheet *Stylesheet) map[*accumulatorDef]struct{} {
	allowed := accumulatorGrant(names, sheet)
	for declaration := range allowed {
		if !declaration.Streamable {
			delete(allowed, declaration)
		}
	}

	return allowed
}

func (s *rootStreamAccumulators) beginDocument(ctx context.Context, ec *execContext, doc *xdm.Document) error {
	if len(s.names) == 0 {
		return nil
	}

	defer s.pushRuleContext(ec, doc)()

	for _, name := range s.names {
		value, err := ec.evaluateAccumulatorInitialValue(ctx, doc, ec.effectiveAccumulators()[name])
		if failure := preserveControlFailure(ctx, err); failure != nil {
			return failure
		}

		if err != nil {
			s.errors[name], value = err, xdm.EmptySequence()
		}

		s.values[name] = value
	}

	if err := ec.applyAccumulatorPhase(ctx, doc, s.names, accumulatorPhaseStart); err != nil {
		return err
	}

	s.documentBefore = s.beforeSnapshot()

	return nil
}

func (s *rootStreamAccumulators) beginEnvelope(ctx context.Context, ec *execContext, root *xdm.Element) error {
	defer s.attachRecord(ec, root.OwnerDocument())()

	if err := s.envelopePhase(ctx, ec, root, accumulatorPhaseStart); err != nil {
		return err
	}

	s.envelopeBefore = s.beforeSnapshot()

	return nil
}

func (s *rootStreamAccumulators) endEnvelope(ctx context.Context, ec *execContext, root *xdm.Element) error {
	defer s.attachRecord(ec, root.OwnerDocument())()

	return s.envelopePhase(ctx, ec, root, accumulatorPhaseEnd)
}

func (s *rootStreamAccumulators) documentEnd(ctx context.Context, ec *execContext, doc *xdm.Document) error {
	return s.envelopePhase(ctx, ec, doc, accumulatorPhaseEnd)
}

func (s *rootStreamAccumulators) endStreamShell(ctx context.Context, ec *execContext, node xdm.Node) error {
	if err := s.envelopePhase(ctx, ec, node, accumulatorPhaseEnd); err != nil {
		return err
	}

	if len(s.names) != 0 {
		ec.storeAccumulatorSnapshot(ec.accumulatorAfterByNode, ec.accumulatorAfterErrorByNode, node, s.values, s.errors)
	}

	return nil
}

func (s *rootStreamAccumulators) envelopePhase(ctx context.Context, ec *execContext, node xdm.Node, phase string) error {
	if len(s.names) == 0 {
		return nil
	}

	defer s.pushRuleContext(ec, node)()

	return ec.applyAccumulatorPhase(ctx, node, s.names, phase)
}

func (s *rootStreamAccumulators) visitRecord(ctx context.Context, ec *execContext, node xdm.Node) error {
	if len(s.names) == 0 {
		return nil
	}

	defer s.pushRuleContext(ec, node)()

	return ec.walkAccumulatorTree(ctx, node, s.names)
}

func (s *rootStreamAccumulators) selectEnvelopeTemplate(ctx context.Context, ec *execContext, root *xdm.Element, mode string) (*template, error) {
	defer s.attachRecord(ec, root.OwnerDocument())()

	return ec.selectNodeTemplate(ctx, root, mode)
}

func (s *rootStreamAccumulators) attachRecord(ec *execContext, doc *xdm.Document) func() {
	ec.addAccumulatorGrant(doc, s.allowed)

	// This view contains a single record. The ordinary lazy walker must not
	// restart the accumulator on its synthetic document or envelope.
	key := ec.accumulatorTreeKey(doc)
	ec.recordAccumulatorTree(key, nil)

	if len(s.names) != 0 {
		initRootRecordAccumulatorMaps(ec)
		s.documentBefore.install(ec, doc)

		if root := doc.DocumentElement(); root != nil {
			s.envelopeBefore.install(ec, root)
		}
	}

	return func() {
		delete(ec.accumulatorGrants, doc)
		delete(ec.accumulatorTreeErrors, key)

		if len(s.names) != 0 {
			clearRootRecordAccumulatorSnapshots(ec, doc)
		}
	}
}

func initRootRecordAccumulatorMaps(ec *execContext) {
	if ec.accumulatorBeforeByNode == nil {
		ec.accumulatorBeforeByNode = make(map[xdm.Node]map[string]xdm.Sequence)
	}

	if ec.accumulatorAfterByNode == nil {
		ec.accumulatorAfterByNode = make(map[xdm.Node]map[string]xdm.Sequence)
	}

	if ec.accumulatorBeforeErrorByNode == nil {
		ec.accumulatorBeforeErrorByNode = make(map[xdm.Node]map[string]error)
	}

	if ec.accumulatorAfterErrorByNode == nil {
		ec.accumulatorAfterErrorByNode = make(map[xdm.Node]map[string]error)
	}
}

func clearRootRecordAccumulatorSnapshots(ec *execContext, node xdm.Node) {
	delete(ec.accumulatorBeforeByNode, node)
	delete(ec.accumulatorAfterByNode, node)
	delete(ec.accumulatorBeforeErrorByNode, node)
	delete(ec.accumulatorAfterErrorByNode, node)

	for child := range xdm.Children(node) {
		clearRootRecordAccumulatorSnapshots(ec, child)
	}
}

func (s *rootStreamAccumulators) pushRuleContext(ec *execContext, node xdm.Node) func() {
	focus := ec.captureExecutionFocus()
	restoreGrouping := ec.pushAbsentGroupingContext()

	ec.setIterateContext(xdm.NodeItem{Node: node}, 1)
	ec.size = 1

	locals := ec.localVars
	ec.localVars = nil
	ec.localVarsVer++

	values, errs, tree := ec.accumulatorState, ec.accumulatorStateError, ec.accumulatorEvaluationTree
	ec.accumulatorState, ec.accumulatorStateError, ec.accumulatorEvaluationTree = s.values, s.errors, ec.accumulatorTreeKey(node)

	return func() {
		ec.accumulatorState, ec.accumulatorStateError, ec.accumulatorEvaluationTree = values, errs, tree
		ec.localVars = locals
		ec.localVarsVer++

		restoreGrouping()
		ec.restoreExecutionFocus(focus)
	}
}

func rootStreamAccumulator(def *accumulatorDef) bool {
	if !def.Streamable || def.Type == nil || !rootStreamAccumulatorType(*def.Type) ||
		len(def.InitialBody) != 0 || !rootStreamExpression(def.Initial, 0, false) {
		return false
	}

	for _, rule := range def.Rules {
		if !rootStreamPattern(rule.Match, false) {
			return false
		}

		kinds := streamPatternKinds(rule.Match)
		if rule.Select != nil {
			if !rootStreamExpression(rule.Select, kinds, false) {
				return false
			}

			continue
		}

		for _, inst := range rule.Body {
			sequence, ok := inst.(*xslSequenceInst)
			if !ok || !rootStreamExpression(sequence.Select, kinds, false) {
				return false
			}
		}
	}

	return true
}

// Only accumulator values made from atoms can be retained across records.
// A node or a function with a bound context could retain the entire record.
func rootStreamAccumulatorType(typ xdm.SequenceType) bool {
	switch test := typ.ItemTest.(type) {
	case xdm.AtomicOrUnionType:
		return true
	case xdm.MapTest:
		return !test.AnyType && rootStreamAccumulatorType(test.ValType)
	case xdm.ArrayTest:
		return !test.AnyType && rootStreamAccumulatorType(test.MemberType)
	default:
		return false
	}
}
