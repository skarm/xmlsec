package xslt

import (
	"fmt"

	"github.com/skarm/xmlsec/internal/transform/xdm"
	"github.com/skarm/xmlsec/internal/transform/xpath"
)

func (s streamScope) sort(selection xpath.StreamClass, keys []*sortKey) xpath.StreamClass {
	ops := make([]xpath.StreamOperand, 0, 2*len(keys))

	focus := s.focus(selection)
	for _, key := range keys {
		value := focus.binding(key.Select, key.Body)
		if value.Sweep != xpath.StreamMotionless {
			return xpath.StreamInvalid()
		}

		ops = append(ops, streamOperand(value, xpath.StreamAbsorption),
			streamOperand(s.avts(key.Order, key.DataType, key.CaseOrder, key.Lang, key.Collation, key.Stable), xpath.StreamAbsorption))
	}

	return xpath.CombineStreamOperands(ops...)
}

func (s streamScope) loop(selection xpath.StreamClass, body []instruction, sort []*sortKey) xpath.StreamClass {
	loopBody := s.focus(selection).body(body)
	if selection.Posture == xpath.StreamGrounded {
		if loopBody.Sweep != xpath.StreamMotionless {
			return xpath.StreamInvalid()
		}

		return xpath.CombineStreamOperands(streamOperand(selection, xpath.StreamInspection), streamOperand(loopBody, xpath.StreamTransmission),
			streamOperand(s.sort(selection, sort), xpath.StreamAbsorption))
	}

	if len(sort) > 0 || selection.Posture == xpath.StreamCrawling && loopBody.Sweep == xpath.StreamConsuming {
		return xpath.StreamInvalid()
	}

	return streamComposeFocus(selection, loopBody)
}

func streamComposeFocus(selection, body xpath.StreamClass) xpath.StreamClass {
	if selection.Sweep == xpath.StreamFreeRanging || body.Sweep == xpath.StreamFreeRanging {
		return xpath.StreamInvalid()
	}

	body.Sweep = max(selection.Sweep, body.Sweep)
	body.Unknown = body.Unknown || selection.Unknown

	return body
}

func (s streamScope) iterate(inst *iterateInst) xpath.StreamClass {
	selection := s.expression(inst.Select)
	ops := []xpath.StreamOperand{streamOperand(selection, xpath.StreamInspection)}
	loop := s.focus(selection)

	for _, param := range inst.Params {
		value := s.binding(param.Select, param.Body)
		if selection.Posture != xpath.StreamGrounded && !streamGroundedMotionless(value) {
			return xpath.StreamInvalid()
		}

		ops = append(ops, streamOperand(value, xpath.StreamNavigation))
		loop = loop.bind(param.Name, xpath.StreamClass{Kinds: streamBindingKinds(param.As, nil, value.Kinds)})
	}

	completion := loop.focus(xpath.StreamInvalid()).body(inst.OnCompletion)

	body := loop.body(inst.Body)
	switch {
	case selection.Posture == xpath.StreamGrounded:
		ops = append(ops, streamOperand(body, xpath.StreamTransmission), streamOperand(completion, xpath.StreamTransmission))
		return xpath.CombineStreamOperands(ops...)
	case !streamGroundedMotionless(completion):
		return xpath.StreamInvalid()
	case selection.Posture == xpath.StreamCrawling && body.Sweep == xpath.StreamConsuming:
		return xpath.StreamInvalid()
	default:
		body.Kinds |= completion.Kinds
		return streamComposeFocus(selection, body)
	}
}

func streamGroundedMotionless(class xpath.StreamClass) bool {
	return class.Posture == xpath.StreamGrounded && class.Sweep == xpath.StreamMotionless
}

func (s streamScope) group(inst *forEachGroupInst) xpath.StreamClass {
	return s.groupInFork(inst, false)
}

func (s streamScope) groupInFork(inst *forEachGroupInst, inFork bool) xpath.StreamClass {
	selection := s.expression(inst.Select)
	scope := s.focus(selection)
	key := streamConstruct(0, scope.expression(inst.GroupBy), scope.expression(inst.GroupAdjacent))

	scope.xpath.Group = selection.StreamFocus()
	if selection.Posture != xpath.StreamGrounded {
		if !inFork && (inst.GroupBy != nil || len(inst.Sort) != 0) || key.Sweep != xpath.StreamMotionless {
			return xpath.StreamInvalid()
		}

		scope.xpath.Group.Sweep = xpath.StreamConsuming

		s.pattern(inst.GroupStartingWith, "xsl:for-each-group")
		s.pattern(inst.GroupEndingWith, "xsl:for-each-group")
	}

	collation := s.avt(inst.Collation)

	body := scope.body(inst.Body)
	if selection.Posture == xpath.StreamGrounded {
		return xpath.CombineStreamOperands(streamOperand(selection, xpath.StreamInspection), streamOperand(key, xpath.StreamAbsorption),
			streamOperand(collation, xpath.StreamAbsorption), streamOperand(s.sort(selection, inst.Sort), xpath.StreamAbsorption),
			streamOperand(body, xpath.StreamTransmission))
	}

	if collation.Sweep != xpath.StreamMotionless || selection.Posture == xpath.StreamCrawling && body.Sweep == xpath.StreamConsuming {
		return xpath.StreamInvalid()
	}

	return streamComposeFocus(selection, body)
}

func (s streamScope) fork(inst *forkInst) xpath.StreamClass {
	var result xpath.StreamClass

	for i, branch := range inst.Branches {
		if len(branch) == 1 {
			if group, ok := branch[0].(*forEachGroupInst); ok {
				return s.groupInFork(group, true)
			}
		}

		value := s.body(branch)
		// §19.10 allows the execution profile to flatten a motionless
		// prefix followed by a single transmitting branch. No reordering
		// or buffering of streamed nodes is needed in this case.
		if s.check.optimize && i == len(inst.Branches)-1 && result.Sweep == xpath.StreamMotionless && value.Posture != xpath.StreamGrounded {
			return xpath.CombineStreamOperands(streamOperand(result, xpath.StreamTransmission), streamOperand(value, xpath.StreamTransmission))
		}

		// §19.8.4.20 requires every sequence branch to be grounded.
		if value.Posture != xpath.StreamGrounded || value.Sweep == xpath.StreamFreeRanging {
			return xpath.StreamInvalid()
		}

		result = streamComposeFocus(value, result)
		result.Kinds |= value.Kinds
	}

	return result
}

func (s streamScope) mapEntries(body []instruction) xpath.StreamClass {
	var result xpath.StreamClass

	for _, child := range body {
		if _, ok := child.(*mapEntryInst); !ok {
			return s.body(body)
		}

		result = streamComposeFocus(result, s.instruction(child))
	}

	if result.Sweep != xpath.StreamFreeRanging {
		result.Kinds = xpath.StreamFunction
	}

	return result
}

func (s streamScope) merge(inst *mergeInst) xpath.StreamClass {
	var ops []xpath.StreamOperand

	for _, source := range inst.Sources {
		s.check.mergeAccumulators(source)
		// §19.8.4.25 limits reads in the containing focus. A separate
		// merge population establishes its own focus for select.
		if source.ForEachSource != nil && !streamGroundedMotionless(s.expression(source.ForEachSource)) ||
			source.ForEachItem != nil && !streamGroundedMotionless(s.expression(source.ForEachItem)) {
			return xpath.StreamInvalid()
		}

		contextItem := xpath.StreamClass{Kinds: xpath.StreamDocument}
		if source.StreamableDeclared && source.ForEachSource != nil {
			contextItem.Posture = xpath.StreamStriding
		}

		if source.ForEachItem != nil {
			contextItem.Kinds = xpath.StreamAll
		} else if source.ForEachSource == nil {
			contextItem = s.xpath.Focus
		}

		selection := s.focus(contextItem).selection(source.Select, false)
		if source.StreamableDeclared && source.ForEachSource != nil {
			if source.SortBeforeMerge {
				s.check.require(xpath.StreamInvalid(), xpath.StreamGrounded, xpath.StreamConsuming,
					fmt.Sprintf("streamable xsl:merge-source %q", source.Name), "sort-before-merge must be disabled")
			}

			switch selection.Posture {
			case xpath.StreamGrounded, xpath.StreamStriding:
			default:
				s.check.require(selection, xpath.StreamStriding, xpath.StreamConsuming,
					fmt.Sprintf("streamable xsl:merge-source %q", source.Name), "select must be striding or grounded")
			}
		}

		if source.ForEachSource == nil && source.ForEachItem == nil && !streamGroundedMotionless(selection) {
			return xpath.StreamInvalid()
		}

		keyFocus := s.focus(xpath.StreamClass{Kinds: selection.Kinds})
		for _, key := range source.Keys {
			keyFocus.body(key.Body)
			ops = append(ops, streamOperand(s.avts(key.OrderAVT, key.DataTypeAVT, key.CollationAVT, key.LangAVT, key.CaseOrderAVT),
				xpath.StreamAbsorption))
		}
	}

	action := s.focus(xpath.StreamClass{Kinds: xpath.StreamAll})
	action.xpath.MergeGroup = xpath.StreamClass{Kinds: xpath.StreamAll}
	ops = append(ops, streamOperand(action.body(inst.Action), xpath.StreamTransmission))

	return xpath.CombineStreamOperands(ops...)
}

func (c *streamCheck) mergeAccumulators(source *mergeSource) {
	if c.failure() != nil {
		return
	}

	if source.invalidSourceAttributes {
		c.err = staticError(errCodeXTSE3195, "incompatible attributes on xsl:merge-source %q", source.Name)

		return
	}

	if token := source.invalidAccumulatorToken; token != "" {
		c.err = staticError(errCodeXTSE3300, "invalid accumulator token %q on xsl:merge-source %q", token, source.Name)

		return
	}

	for _, name := range source.UseAccumulators {
		if def := c.sheet.accumulators[name]; name != modeAll && (def == nil || !def.Streamable) {
			c.err = staticError(errCodeXTSE3300, "accumulator %q on xsl:merge-source %q must be visible and streamable", name, source.Name)

			return
		}
	}
}

func streamPatternKinds(pattern *pattern) xpath.StreamKinds {
	if pattern == nil {
		return xpath.StreamNodes
	}

	var result xpath.StreamKinds

	for _, alt := range pattern.Alternatives {
		switch path := alt.expr.(type) {
		case xpath.RootExpr, *xpath.RootExpr:
			result |= xpath.StreamDocument
		case xpath.LocationPath:
			result |= streamPatternPathKinds(path)
		case *xpath.LocationPath:
			result |= streamPatternPathKinds(*path)
		default:
			result |= xpath.StreamNodes
		}
	}

	return result
}

func streamPatternPathKinds(path xpath.LocationPath) xpath.StreamKinds {
	if len(path.Steps) == 0 {
		if path.Absolute {
			return xpath.StreamDocument
		}

		return xpath.StreamNodes
	}

	step := path.Steps[len(path.Steps)-1]
	switch test := step.NodeTest.(type) {
	case xdm.DocumentTest:
		return xpath.StreamDocument
	case xdm.TypeTest:
		if test.Kind == xdm.NodeKindNode && len(path.Steps) == 1 && !step.ExplicitAxis {
			return xpath.StreamNodes
		}
	}

	return xpath.StreamAxisKinds(step, xpath.StreamNodes)
}

func (s streamScope) pattern(p *pattern, label string) {
	if p == nil || s.check.failure() != nil {
		return
	}

	s.xpath.Pattern = true

	for _, alt := range p.Alternatives {
		switch alt.expr.(type) {
		case xpath.PathExpr, *xpath.PathExpr:
			s.check.require(xpath.StreamInvalid(), xpath.StreamGrounded, xpath.StreamMotionless,
				label, "match uses a rooted pattern")

			return
		}

		xpath.WalkExpr(alt.expr, func(expr xpath.Expr) bool {
			switch step := expr.(type) {
			case xpath.LocationPath:
				for i := range step.Steps {
					s.patternPredicates(p, &step.Steps[i], label)
				}

				return false
			case xpath.FilterExpr:
				filter := xpath.Step{Axis: xpath.AxisSelf, Predicates: step.Predicates}
				s.patternPredicates(p, &filter, label)

				return false
			}

			return true
		})
	}
}

func (s streamScope) patternPredicates(p *pattern, step *xpath.Step, label string) {
	kinds := xpath.StreamAxisKinds(*step, xpath.StreamNodes)
	if step.NodeTest == nil {
		kinds = xpath.StreamNodes
	}

	focus := xpath.StreamClass{Posture: xpath.StreamStriding, Kinds: kinds}
	for _, predicate := range step.Predicates {
		scope := s.focus(focus)
		scope.xpath.Current = scope.xpath.Focus

		value := xpath.ClassifyStreamSyntax(predicate, p.nsBindings, scope.xpath)
		if value.Kinds&xpath.StreamNumeric != 0 && !value.Unknown {
			value = xpath.StreamInvalid()
		}

		inspection := streamOperands(xpath.StreamInspection, value)
		s.check.require(inspection, xpath.StreamGrounded, xpath.StreamMotionless, label, "match predicate must be motionless and non-positional")
	}
}
