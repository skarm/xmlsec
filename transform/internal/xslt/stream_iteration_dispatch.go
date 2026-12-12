package xslt

import (
	"context"

	"github.com/skarm/xmlsec/internal/lexicon"

	"github.com/skarm/xmlsec/internal/transform/xdm"
	"github.com/skarm/xmlsec/internal/transform/xpath"
)

type streamIterationReplay struct {
	permitted map[*applyTemplatesInst]struct{}
	output    *outputFrame
	applies   []streamIterationApply
}

type streamIterationApply struct {
	instruction *applyTemplatesInst
	item        xdm.MapItem
	itemOffset  int
}

func streamIterationMapApply(inst *applyTemplatesInst) bool {
	if inst.Select == nil || len(inst.Sort) != 0 || len(inst.Params) != 0 {
		return false
	}

	constructor, ok := inst.Select.AST().(xpath.MapConstructorExpr)
	if !ok {
		return false
	}

	for _, entry := range constructor.Pairs {
		if !streamIterationMapOperand(entry.Key) || !streamIterationMapOperand(entry.Value) {
			return false
		}
	}

	return true
}

func streamIterationMapOperand(expr xpath.Expr) bool {
	switch value := expr.(type) {
	case xpath.VariableExpr, xpath.LiteralExpr:
		return true
	case xpath.SequenceExpr:
		return len(value.Items) == 0
	default:
		return false
	}
}

// A context-item pattern restricted by a map type cannot match any source
// node. It can be left out of the streamed node-dispatch checks.
func streamMapOnlyPattern(pattern *pattern) bool {
	if pattern == nil || len(pattern.Alternatives) == 0 {
		return false
	}

	for _, alternative := range pattern.Alternatives {
		filter, ok := alternative.expr.(xpath.FilterExpr)
		if !ok || !streamMapOnlyFilter(filter) {
			return false
		}
	}

	return true
}

func streamMapOnlyFilter(filter xpath.FilterExpr) bool {
	if _, ok := filter.Expr.(xpath.ContextItemExpr); !ok || len(filter.Predicates) == 0 {
		return false
	}

	test, ok := filter.Predicates[0].(xpath.InstanceOfExpr)
	if !ok {
		return false
	}

	_, dot := test.Expr.(xpath.ContextItemExpr)
	_, onlyMaps := test.Type.ItemTest.(xdm.MapTest)

	return dot && onlyMaps
}

// A map built exclusively from atomic values carries no streamed node into
// the ordinary item dispatcher.
func streamLocalMapApply(inst *applyTemplatesInst) bool {
	if inst.Select == nil || len(inst.Params) != 0 {
		return false
	}

	constructor, ok := inst.Select.AST().(xpath.MapConstructorExpr)
	if !ok {
		return false
	}

	for _, entry := range constructor.Pairs {
		if _, literal := entry.Key.(xpath.LiteralExpr); !literal || !streamLocalMapValue(inst.Select, entry.Value) {
			return false
		}
	}

	return true
}

func streamLocalMapValue(expr *xpath.Expression, value xpath.Expr) bool {
	switch value := value.(type) {
	case xpath.LiteralExpr:
		return true
	case xpath.SequenceExpr:
		return len(value.Items) == 0
	}

	call, ok := forkFunctionCall(value)
	if !ok || len(call.Args) != 1 {
		return false
	}

	return expr.StreamingFunctionName(call).URI == lexicon.NamespaceXSD && streamEnvelopeAttributeSyntax(call.Args[0])
}

func streamModeMapRules(sheet *Stylesheet, mode string) bool {
	for _, group := range [][]*template{sheet.modeTemplates[mode], sheet.modeTemplates[modeAll]} {
		for _, rule := range group {
			if streamMapOnlyPattern(rule.Match) && !streamLocalMapRule(rule) {
				return false
			}

			if !streamMapUsesUntypedScope(rule.Body) {
				return false
			}

			for _, param := range rule.Params {
				if !streamMapUsesUntypedScope(param.Body) {
					return false
				}
			}
		}
	}

	return true
}

// Node dispatch can carry an enclosing default-validation to a different
// template. Check the mode's callers as well as the map rule so even a
// temporary result constructed by a downstream rule stays untyped.
func streamMapUsesUntypedScope(body []instruction) bool {
	for _, inst := range body {
		switch value := inst.(type) {
		case *literalResultElement:
			if !untypedStreamConstructor("", value.DefaultValidation) {
				return false
			}
		case *sequenceInst:
			if !untypedStreamConstructor("", value.DefaultValidation) {
				return false
			}
		case *valueOfInst:
			if len(value.Body) != 0 {
				return false
			}
		case *applyTemplatesInst, *copyOfInst, *textInst, *literalTextInst,
			*copyInst, *elementInst, *variableInst, *forEachInst, *ifInst, *chooseInst:
			// These bodies are covered by instructionChildren.
		default:
			return false
		}

		for _, children := range instructionChildren(inst) {
			if !streamMapUsesUntypedScope(children) {
				return false
			}
		}
	}

	return true
}

func streamLocalMapRule(rule *template) bool {
	if rule.Match.compat || rule.As != "" || rule.ContextItemAs != "" || rule.ContextItemUse == ctxItemAbsent || len(rule.Params) != 0 {
		return false
	}

	for _, alternative := range rule.Match.Alternatives {
		filter, ok := alternative.expr.(xpath.FilterExpr)
		if !ok || len(filter.Predicates) != 1 {
			return false
		}
	}

	return streamLocalMapBody(rule.Body)
}

func streamLocalMapBody(body []instruction) bool {
	for _, inst := range body {
		switch value := inst.(type) {
		case *literalResultElement:
			if len(value.UseAttrSets) != 0 || !untypedStreamConstructor(value.TypeName, value.Validation) ||
				!untypedStreamConstructor("", value.DefaultValidation) || !streamLocalMapBody(value.Body) {
				return false
			}

			for _, attribute := range value.Attrs {
				if !streamLocalMapAVT(attribute.Value) {
					return false
				}
			}
		case *textInst:
			if value.TVT != nil {
				return false
			}
		case *literalTextInst:
			if value.TVT != nil {
				return false
			}
		case *valueOfInst:
			if value.usesXSLT10() || len(value.Body) != 0 || !streamLocalMapAVT(value.Separator) || !streamLocalMapRead(value.Select) {
				return false
			}
		default:
			return false
		}
	}

	return true
}

func streamLocalMapAVT(value *avt) bool {
	if value == nil {
		return true
	}

	for _, part := range value.parts {
		if part.expr != nil && !streamLocalMapRead(part.expr) {
			return false
		}
	}

	return true
}

func streamLocalMapRead(expr *xpath.Expression) bool {
	if expr == nil {
		return false
	}

	if _, literal := expr.AST().(xpath.LiteralExpr); literal {
		return true
	}

	call, ok := forkFunctionCall(expr.AST())
	if !ok || len(call.Args) != 2 {
		return false
	}

	name := expr.StreamingFunctionName(call)
	_, dot := call.Args[0].(xpath.ContextItemExpr)
	_, literal := call.Args[1].(xpath.LiteralExpr)

	return name.URI == lexicon.NamespaceMap && name.Name == "get" && dot && literal
}

func (ec *execContext) pushIterationReplay(replay *streamIterationReplay) func() {
	saved := ec.streamIterationReplay
	ec.streamIterationReplay = replay

	return func() { ec.streamIterationReplay = saved }
}

func (ec *execContext) isDeferredIterationApply(inst *applyTemplatesInst) bool {
	replay := ec.streamIterationReplay
	if replay == nil || ec.currentOutput() != replay.output {
		return false
	}

	_, permitted := replay.permitted[inst]

	return permitted
}

// The input record is available here, but dispatch belongs to the branch's
// replay. Keeping just the grounded map leaves secondary output in declaration
// order, under the same xsl:try and output state as the xsl:iterate.
func (ec *execContext) deferStreamIterationApply(ctx context.Context, inst *applyTemplatesInst) error {
	selected, err := ec.evalXPath(ctx, inst.Select, ec.contextNode)
	if err != nil {
		return err
	}

	item, ok := selected.Sequence().Get(0).(xdm.MapItem)
	if !ok {
		return ErrSourceStreamingUnavailable
	}

	if err := ec.checkDeferredIterationMap(ctx, item); err != nil {
		return err
	}

	replay := ec.streamIterationReplay
	replay.applies = append(replay.applies, streamIterationApply{
		instruction: inst,
		item:        item,
		itemOffset:  len(replay.output.pendingItems),
	})

	return nil
}

func (ec *execContext) checkDeferredIterationMap(ctx context.Context, item xdm.MapItem) error {
	var record *xdm.Document
	if ec.contextNode != nil {
		record = ec.contextNode.OwnerDocument()
	}

	entries := item.EntriesView()
	if err := xpath.ChargeTreeNodes(ctx, len(entries)+1); err != nil {
		return err
	}

	for _, entry := range entries {
		if err := xpath.ChargeTreeNodes(ctx, xdm.SequenceLen(entry.Value)); err != nil {
			return err
		}

		for value := range xdm.SequenceItems(entry.Value) {
			switch value := value.(type) {
			case xdm.AtomicValue:
			case xdm.NodeItem:
				owner := value.Node.OwnerDocument()
				if owner != nil && (owner == record || owner.HasProperty(xdm.DocStreamedShell)) {
					return ErrSourceStreamingUnavailable
				}
			default:
				return ErrSourceStreamingUnavailable
			}
		}
	}

	return nil
}

func (ec *execContext) replayStreamIteration(ctx context.Context, value streamForkValue) error {
	items := xdm.ItemSlice(xdm.Materialize(value.sequence))
	previous := 0

	for _, apply := range value.applies {
		if err := ec.writeXSLSequence(items[previous:apply.itemOffset]); err != nil {
			return err
		}

		if err := ec.replayStreamIterationApply(ctx, apply); err != nil {
			return err
		}

		previous = apply.itemOffset
	}

	if err := ec.writeXSLSequence(items[previous:]); err != nil {
		return err
	}

	return value.err
}

func (ec *execContext) replayStreamIterationApply(ctx context.Context, apply streamIterationApply) error {
	defer ec.restoreExecutionFocus(ec.captureExecutionFocus())
	defer ec.pushDeclarationBaseURI(apply.instruction.StaticBaseURI)()
	defer ec.leaveStreamedGroupingContext()()

	savedInMerge := ec.inMergeAction

	defer func() { ec.inMergeAction = savedInMerge }()

	ec.errSourceLine = apply.instruction.getSourceLine()
	ec.errSourceModule = apply.instruction.getSourceModule()
	ec.position, ec.size = 1, 1
	ec.inMergeAction = false

	return ec.dispatchApplyTemplatesItem(ctx, apply.item, apply.instruction.Mode, nil)
}
