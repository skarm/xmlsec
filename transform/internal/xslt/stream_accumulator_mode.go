package xslt

import (
	"context"
	"errors"
	"io"
	"strings"

	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/transform/xdm"
	"github.com/skarm/xmlsec/internal/transform/xpath"
	"github.com/skarm/xmlsec/internal/tree"
)

// An ordinary mode can also be evaluated on records when both its templates
// and its accumulator rules stay within the record or inspect start tags.
func accumulatorMode(def *modeDef) bool {
	return def != nil && def.UseAccumulators != nil && *def.UseAccumulators != "" && def.OnNoMatch != onNoMatchDeepCopy
}

func modeAccumulatorGrant(ss *Stylesheet, def *modeDef) map[*accumulatorDef]struct{} {
	names := strings.Fields(*def.UseAccumulators)
	if def.Streamable {
		return streamedAccumulatorGrant(names, ss)
	}

	return accumulatorGrant(names, ss)
}

func recordAccumulator(def *accumulatorDef) bool {
	if rootStreamAccumulator(def) || evaluatedMapAccumulator(def) {
		return true
	}

	if def.Type == nil && !atomicAccumulator(def) {
		return false
	}

	if def.Initial == nil || len(def.InitialBody) != 0 || def.Type != nil && !rootStreamAccumulatorType(*def.Type) {
		return false
	}

	if !accumulatorExpression(def.Initial, false) {
		return false
	}

	for _, r := range def.Rules {
		if !accumulatorPattern(r.Match) {
			return false
		}

		text := streamPatternKinds(r.Match)&(xpath.StreamElement|xpath.StreamDocument) == 0
		if r.Select != nil {
			if !accumulatorExpression(r.Select, text) {
				return false
			}
		} else if !accumulatorBody(r.Body, text || !def.Streamable) {
			return false
		}
	}

	return true
}

func accumulatorPattern(pattern *pattern) bool {
	if pattern == nil || pattern.compat {
		return false
	}

	for _, alt := range pattern.Alternatives {
		path := outputPath(alt.expr)
		if len(path.Steps) == 0 && !path.Absolute {
			return false
		}

		for _, step := range path.Steps {
			if step.Axis != xpath.AxisChild {
				return false
			}

			for i := range step.Predicates {
				pred := pattern.predicates[&step.Predicates[i]]
				if pred == nil || !pred.focusFree || !accumulatorExpression(pred.compiled, false) {
					return false
				}
			}
		}
	}

	return true
}

func accumulatorExpression(e *xpath.Expression, record bool) bool {
	if e == nil {
		return true
	}

	valid := true

	xpath.WalkExpr(e.AST(), func(n xpath.Expr) bool {
		if !valid {
			return false
		}

		switch v := n.(type) {
		case xpath.RootExpr, xpath.NamedFunctionRef, xpath.InlineFunctionExpr, xpath.PlaceholderExpr:
			valid = false
		case xpath.LocationPath:
			valid = rootStreamMotionlessPath(v) || record && boundedStreamModePath(v, streamModeUse{})
		case xpath.ContextItemExpr:
			valid = record
		case xpath.FunctionCall:
			ref := e.StreamingFunctionName(v)
			switch ref.URI {
			case xpath.NSFn:
				switch ref.Name {
				case lexicon.FnAccumulatorBefore, lexicon.FnAccumulatorAfter, lexicon.FnName, streamFnNodeName, fnNameStringJoin,
					streamFnHead, streamFnTail, "reverse", "concat", "serialize", fnNameRound, sourceAggregateMinimum, sourceAggregateMaximum, streamFnNot, "true", "false":
				case fnNameData, fnNameString, streamFnTokenize, sourceAggregateCount:
					valid = record || len(v.Args) > 0
				case lexicon.FnPosition:
					valid = record
				default:
					valid = false
				}
			case lexicon.NamespaceMap, lexicon.NamespaceXSD:
			default:
				valid = false
			}
		}

		return valid
	})

	return valid
}

func accumulatorAVT(a *avt, record bool) bool {
	if a != nil {
		for _, part := range a.parts {
			if !accumulatorExpression(part.expr, record) {
				return false
			}
		}
	}

	return true
}

func accumulatorBody(body []instruction, record bool) bool {
	for _, inst := range body {
		if !accumulatorInstruction(inst, record) {
			return false
		}
	}

	return true
}

func accumulatorInstruction(inst instruction, record bool) bool {
	switch v := inst.(type) {
	case *literalResultElement:
		for _, a := range v.Attrs {
			if !accumulatorAVT(a.Value, record) {
				return false
			}
		}

		return len(v.UseAttrSets) == 0 && accumulatorBody(v.Body, record)
	case *literalTextInst:
		return accumulatorAVT(v.TVT, record)
	case *textInst:
		return accumulatorAVT(v.TVT, record)
	case *chooseInst:
		for _, w := range v.When {
			if !accumulatorExpression(w.Test, record) || !accumulatorBody(w.Body, record) {
				return false
			}
		}

		return accumulatorBody(v.Otherwise, record)
	case *tryCatchInst:
		for _, c := range v.Catches {
			if c.Select != nil || !accumulatorBody(c.Body, record) {
				return false
			}
		}

		return accumulatorBody(v.Try, record)
	case *resultDocumentInst:
		for _, a := range resultDocumentAVTs(v) {
			if !accumulatorAVT(a, record) {
				return false
			}
		}

		return v.ParameterDocAVT == nil && accumulatorBody(v.Body, record)
	default:
		return accumulatorRecordInstruction(inst, record)
	}
}

func accumulatorRecordInstruction(inst instruction, record bool) bool {
	switch v := inst.(type) {
	case *copyOfInst:
		path, _ := accumulatorSelection(v.Select)
		return path != nil
	case *applyTemplatesInst:
		return accumulatorApply(v)
	case *copyInst:
		return streamEnvelopeCopy(v) && accumulatorBody(v.Body, record)
	case *variableInst:
		return accumulatorExpression(v.Select, record) && accumulatorBody(v.Body, record)
	case *attributeInst:
		return accumulatorAVT(v.Name, record) && accumulatorAVT(v.Namespace, record) && accumulatorExpression(v.Select, record) && accumulatorBody(v.Body, record)
	case *valueOfInst:
		return accumulatorAVT(v.Separator, record) && (accumulatorCount(v.Select) != nil || accumulatorExpression(v.Select, record)) && accumulatorBody(v.Body, record)
	case *xslSequenceInst:
		return v.Select != nil && accumulatorExpression(v.Select, record)
	case *ifInst:
		return accumulatorExpression(v.Test, record) && accumulatorBody(v.Body, record)
	case *nextMatchInst:
		return len(v.Params) == 0
	case *messageInst:
		return record && v.Select != nil && accumulatorExpression(v.Select, true)
	case *forEachInst:
		if path, ok := streamChildPath(v.Select); ok && len(path) <= 2 && len(v.Sort) == 0 && accumulatorBody(v.Body, true) {
			return true
		}

		return v.Select != nil && accumulatorExpression(v.Select, record) && accumulatorBody(v.Body, true)
	}

	return false
}

// An after-value on an open document or root consumes the unread suffix.
// Matching records and skipped records run exactly the same phase transitions.
func (s *documentStreamDispatch) completeAccumulatorNode(node xdm.Node) error {
	if node == s.document && !s.documentEnded {
		s.documentConsumed = true
		return s.finish()
	}

	if node == s.envelope && !s.envelopeConsumed {
		s.envelopeConsumed = true
		return s.skipEnvelope()
	}

	return nil
}

// Positional document selections are evaluated against the current child,
// with snapshots transferred while the temporary record is still attached.
func accumulatorSelection(expr *xpath.Expression) ([]tree.RecordStep, string) {
	if expr == nil {
		return nil, ""
	}

	operand := expr.AST()

	var fn string

	if call, ok := forkFunctionCall(operand); ok {
		name, builtin := expr.StreamingFunction(call)
		if !builtin || len(call.Args) != 1 || name != lexicon.FnCopyOf && name != lexicon.FnSnapshot {
			return nil, ""
		}

		operand, fn = call.Args[0], name
	}

	path, ok := expr.StreamingPositionalChildPath(operand)
	if !ok || len(path) != 2 || path[0].Position > 1 || path[1].Position == 0 {
		return nil, ""
	}

	return path, fn
}

func (s *documentStreamDispatch) visitAccumulatorRecords(path []tree.RecordStep, visit func(xdm.Node) error) error {
	return s.visitRoot(path[0], func(*xdm.Element) error {
		if err := consumeDocumentEvents(&s.envelopeConsumed); err != nil {
			return err
		}

		selection := &streamEnvelopeSelection{path: path[1:]}
		matched := 0

		for {
			event, ok, err := s.nextEvent()
			if err != nil || !ok || event.closed {
				return err
			}

			if err := s.dispatchPathRecord(event, selection, &matched, visit); err != nil {
				return err
			}
		}
	})
}

func (s *documentStreamDispatch) accumulatorSelection(path []tree.RecordStep, fn string) (*xpath.Result, error) {
	var selected xdm.Sequence

	err := s.visitAccumulatorRecords(path, func(node xdm.Node) error {
		var err error

		args := []xdm.Sequence{xdm.ItemSlice{xdm.NodeItem{Node: node}}}
		if fn == lexicon.FnCopyOf {
			selected, err = s.ec.fnCopyOf(s.ctx, args)
		} else {
			selected, err = s.ec.fnSnapshot(s.ctx, args)
		}

		return err
	})

	return xpath.SequenceResult(selected), err
}

func accumulatorCount(e *xpath.Expression) *xpath.Expression {
	if e == nil {
		return nil
	}

	call, ok := forkFunctionCall(e.AST())
	if !ok || len(call.Args) != 1 {
		return nil
	}

	name, builtin := e.StreamingFunction(call)
	if !builtin || name != sourceAggregateCount {
		return nil
	}

	steps, ok := e.StreamingCountPath(call.Args[0])
	if !ok || len(steps) != 1 || !steps[0].Descendants || outputPath(call.Args[0]).Absolute {
		return nil
	}

	path, err := e.CompileFragment(call.Args[0])
	if err != nil {
		return nil
	}

	return path
}

func (s *documentStreamDispatch) countAccumulatorRecords(path *xpath.Expression) (*xpath.Result, error) {
	if err := consumeDocumentEvents(&s.envelopeConsumed); err != nil {
		return nil, err
	}

	var count int64

	err := s.visitEnvelopeSelections(s.ctx, path, func(seq xdm.Sequence) error { count += int64(xdm.SequenceLen(seq)); return nil })

	return xpath.SequenceResult(xdm.SingleInteger(count)), err
}

func accumulatorSource(inst *sourceDocumentInst) bool {
	if len(inst.UseAccumulators) == 0 || len(inst.Body) != 2 {
		return false
	}

	switch first := inst.Body[0].(type) {
	case *forEachInst:
		if len(first.Body) != 0 || len(first.Sort) != 0 || streamDocumentElementStep(first.Select) == nil {
			return false
		}
	case *applyTemplatesInst:
		if first.Select != nil || len(first.Sort) != 0 || len(first.Params) != 0 {
			return false
		}
	default:
		return false
	}

	var e *xpath.Expression

	switch v := inst.Body[1].(type) {
	case *xslSequenceInst:
		e = v.Select
	case *valueOfInst:
		e = v.Select
	}

	return e != nil && streamConstructorAccumulatorName(e) != ""
}

func (ec *execContext) canStreamAccumulatorSource(inst *sourceDocumentInst) bool {
	sheet := ec.effectiveStylesheet()
	for def := range streamedAccumulatorGrant(inst.UseAccumulators, sheet) {
		if !recordAccumulator(def) {
			return false
		}
	}

	if apply, ok := inst.Body[0].(*applyTemplatesInst); ok {
		mode := ec.streamDispatchMode(apply.Mode)
		def := ec.lookupModeDef(mode)

		return def != nil && def.OnNoMatch == onNoMatchShallowSkip && len(sheet.modeTemplates[mode]) == 0 && len(sheet.modeTemplates[modeAll]) == 0
	}

	return true
}

func (ec *execContext) executeAccumulatorSource(ctx context.Context, inst *sourceDocumentInst, options xdm.ParseOptions, input io.Reader, reader io.Closer, original, resolved string) error {
	doc := newStreamedDocument(resolved)
	defer ec.pushStreamConstructorFocus(doc)()

	state := newRootStreamAccumulators(ec.effectiveStylesheet(), inst.UseAccumulators)

	completed, err := ec.withDocumentStream(ctx, options, input, int64(options.Limits.MaxBytes), doc, original, "", &state, nil, true, func() error {
		if err := ec.documentStream.finish(); err != nil {
			return err
		}

		return ec.executeInstruction(ctx, inst.Body[1])
	})
	if completed {
		markCompletedSourceStream(ctx)
	}

	return errors.Join(err, reader.Close(), ctx.Err())
}

func accumulatorApply(v *applyTemplatesInst) bool {
	_, fn := accumulatorSelection(v.Select)

	variable := false
	if v.Select != nil {
		_, variable = v.Select.AST().(xpath.VariableExpr)
	}

	return len(v.Params) == 0 && len(v.Sort) == 0 && (fn != "" || variable || v.Select == nil || streamEnvelopeAttributes(v.Select) || planStreamEnvelopeSelection(v.Select) != nil)
}

// Without a declared type, retain only values known to be atomic. A node
// reference would otherwise keep the entire previous record alive.
func atomicAccumulator(def *accumulatorDef) bool {
	if def.Initial == nil || !atomicAccumulatorValue(def.Initial, def.Initial.AST()) {
		return false
	}

	for _, rule := range def.Rules {
		if rule.Select == nil || !atomicAccumulatorValue(rule.Select, rule.Select.AST()) {
			return false
		}
	}

	return true
}

func atomicAccumulatorValue(e *xpath.Expression, syntax xpath.Expr) bool {
	switch v := syntax.(type) {
	case xpath.LiteralExpr:
		return true
	case xpath.VariableExpr:
		return v.Name == "value"
	case xpath.SequenceExpr:
		for _, item := range v.Items {
			if !atomicAccumulatorValue(e, item) {
				return false
			}
		}

		return true
	case xpath.FunctionCall:
		name, builtin := e.StreamingFunction(v)
		return builtin && (name == streamMergeConcat || name == fnNameString || name == lexicon.FnName)
	}

	return false
}

func evaluatedMapAccumulator(def *accumulatorDef) bool {
	if !def.Streamable || def.Initial == nil || len(def.Rules) != 1 {
		return false
	}

	initial, ok := def.Initial.AST().(xpath.MapConstructorExpr)
	if !ok || len(initial.Pairs) != 0 {
		return false
	}

	rule := def.Rules[0]
	if len(rule.Body) != 2 || !accumulatorPattern(rule.Match) || !evaluatedAttribute(rule.Body[0]) {
		return false
	}

	seq, ok := rule.Body[1].(*xslSequenceInst)
	if !ok || seq.Select == nil {
		return false
	}

	call, ok := forkFunctionCall(seq.Select.AST())
	if !ok || len(call.Args) != 3 {
		return false
	}

	name := seq.Select.StreamingFunctionName(call)

	key, ok := forkFunctionCall(call.Args[1])
	if !ok || len(key.Args) != 2 {
		return false
	}

	fn, builtin := seq.Select.StreamingFunction(key)
	_, dot := key.Args[1].(xpath.ContextItemExpr)
	_, base := call.Args[0].(xpath.VariableExpr)
	_, value := call.Args[2].(xpath.VariableExpr)

	return base && value && name.URI == xpath.NSMap && name.Name == "put" && builtin && fn == "resolve-QName" && dot && streamEnvelopeAttributeSyntax(key.Args[0])
}

func evaluatedAttribute(inst instruction) bool {
	binding, ok := inst.(*variableInst)
	if !ok || len(binding.Body) != 1 {
		return false
	}

	eval, ok := binding.Body[0].(*evaluateInst)

	return ok && eval.ContextItem == nil && eval.XPath != nil && streamEnvelopeAttributes(eval.XPath) && eval.WithParamsExpr != nil && accumulatorExpression(eval.WithParamsExpr, false)
}

func evaluatedMetadataRule(t *template) bool {
	if t.Match == nil || len(t.Body) != 2 || len(t.Params) != 0 || len(t.Match.predicates) == 0 {
		return false
	}

	if evaluatedAttribute(t.Body[0]) {
		cond, ok := t.Body[1].(*ifInst)
		if !ok || len(cond.Body) != 1 || cond.Test == nil {
			return false
		}

		param, variable := cond.Test.AST().(xpath.VariableExpr)
		next, ok := cond.Body[0].(*nextMatchInst)
		binding, _ := t.Body[0].(*variableInst)

		return variable && param.Name == binding.Name && ok && len(next.Params) == 0
	}

	attr, ok := t.Body[1].(*attributeInst)

	if !ok || len(attr.Body) != 2 || !streamAttributePattern(t.Match) {
		return false
	}

	binding, ok := t.Body[0].(*variableInst)
	if !ok || binding.Select == nil || !accumulatorExpression(binding.Select, false) {
		return false
	}

	_, variable := attr.Body[0].(*variableInst)
	_, analysis := attr.Body[1].(*analyzeStringInst)

	return variable && analysis
}

func streamAttributePattern(p *pattern) bool {
	if len(p.Alternatives) != 1 {
		return false
	}

	steps := outputPath(p.Alternatives[0].expr).Steps

	return len(steps) == 2 && steps[0].Axis == xpath.AxisChild && steps[1].Axis == xpath.AxisAttribute
}
