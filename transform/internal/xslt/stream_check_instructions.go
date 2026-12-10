package xslt

import (
	"fmt"

	"github.com/skarm/xmlsec/transform/internal/xpath"
)

func (s streamScope) instruction(inst instruction) xpath.StreamClass {
	if source, ok := inst.(interface{ usesXSLT10() bool }); ok && source.usesXSLT10() {
		return xpath.StreamInvalid()
	}

	switch v := inst.(type) {
	case *collationScopeInst:
		return s.instruction(v.Inner)
	case *fallbackInst:
		return s.body(v.Body)
	case *literalTextInst, *textInst, *literalResultElement, *elementInst, *attributeInst, *namespaceInst,
		*documentInst, *copyInst, *copyOfInst, *valueOfInst, *commentInst, *piInst, *numberInst, *messageInst, *assertInst:
		return s.constructingInstruction(inst)
	case *sequenceInst:
		return s.body(v.Body)
	case *xslSequenceInst:
		return s.expression(v.Select)
	case *wherePopulatedInst:
		return s.body(v.Body)
	case *onEmptyInst:
		return s.binding(v.Select, v.Body)
	case *onNonEmptyInst:
		return s.binding(v.Select, v.Body)
	case *breakInst:
		return s.binding(v.Select, v.Body)
	case *ifInst:
		return xpath.CombineStreamOperands(streamOperand(s.expression(v.Test), xpath.StreamInspection), streamOperand(s.body(v.Body), xpath.StreamTransmission))
	case *chooseInst:
		return s.choose(v)
	case *tryCatchInst:
		return s.try(v)
	case *sourceDocumentInst:
		return s.sourceDocument(v)
	case *applyTemplatesInst:
		return s.applyTemplates(v)
	case *nextMatchInst:
		return s.nextMatch(v.Params)
	case *applyImportsInst:
		return s.nextMatch(v.Params)
	case *callTemplateInst:
		return s.callTemplate(v)
	case *nextIterationInst:
		return s.callParameters(v.Params, nil)
	default:
		return s.iteratingInstruction(inst)
	}
}

func (s streamScope) constructingInstruction(inst instruction) xpath.StreamClass {
	switch v := inst.(type) {
	case *literalTextInst:
		return streamConstruct(xpath.StreamLeaf, s.avt(v.TVT))
	case *textInst:
		return streamConstruct(xpath.StreamLeaf, s.avt(v.TVT))
	case *literalResultElement:
		return s.literalElement(v)
	case *elementInst:
		return streamConstruct(xpath.StreamElement, s.avts(v.Name, v.Namespace), s.attributeSets(v.UseAttrSets), s.body(v.Body))
	case *attributeInst:
		return streamConstruct(xpath.StreamAttribute, s.avts(v.Name, v.Namespace, v.Separator), s.binding(v.Select, v.Body))
	case *namespaceInst:
		return streamConstruct(xpath.StreamNamespace, s.avt(v.Name), s.binding(v.Select, v.Body))
	case *documentInst:
		return streamConstruct(xpath.StreamDocument, s.body(v.Body))
	case *copyInst:
		return s.copy(v)
	case *copyOfInst:
		selected := s.expression(v.Select)
		return streamConstruct(selected.Kinds, selected, s.avt(v.CopyNamespacesAVT))
	case *valueOfInst:
		return streamConstruct(xpath.StreamLeaf, s.binding(v.Select, v.Body), s.avt(v.Separator))
	case *commentInst:
		return streamConstruct(xpath.StreamLeaf, s.binding(v.Select, v.Body))
	case *piInst:
		return streamConstruct(xpath.StreamLeaf, s.avt(v.Name), s.binding(v.Select, v.Body))
	case *numberInst:
		if v.Value == nil {
			return xpath.CombineStreamOperands(streamOperand(s.selection(v.Select, false), xpath.StreamNavigation),
				streamOperand(s.avts(v.Format, v.GroupingSeparator, v.GroupingSize, v.Ordinal, v.StartAt, v.Lang, v.LetterValue), xpath.StreamInspection))
		}

		return streamConstruct(xpath.StreamLeaf, s.expression(v.Value), s.avts(v.Format, v.GroupingSeparator, v.GroupingSize, v.Ordinal, v.StartAt, v.Lang, v.LetterValue))
	case *messageInst:
		return streamConstruct(0, s.binding(v.Select, v.Body), s.avts(v.Terminate, v.ErrorCode))
	case *assertInst:
		return xpath.CombineStreamOperands(streamOperand(s.expression(v.Test), xpath.StreamInspection),
			streamOperand(s.binding(v.Select, v.Body), xpath.StreamAbsorption), streamOperand(s.avt(v.ErrorCode), xpath.StreamAbsorption))
	default:
		return xpath.StreamClass{Unknown: true, Kinds: xpath.StreamAll}
	}
}

func (s streamScope) iteratingInstruction(inst instruction) xpath.StreamClass {
	switch v := inst.(type) {
	case *forEachInst:
		selection := s.expression(v.Select)
		if selection.Posture == xpath.StreamCrawling && v.Select.PeerUnion() {
			selection.Posture = xpath.StreamStriding
		}

		return s.loop(selection, v.Body, v.Sort)
	case *iterateInst:
		return s.iterate(v)
	case *forEachGroupInst:
		return s.group(v)
	case *mergeInst:
		return s.merge(v)
	case *forkInst:
		return s.fork(v)
	case *mapInst:
		return s.mapEntries(v.Body)
	case *mapEntryInst:
		return xpath.CombineStreamOperands(streamOperand(s.expression(v.Key), xpath.StreamAbsorption),
			streamOperand(s.binding(v.Select, v.Body), xpath.StreamNavigation))
	case *performSortInst:
		value := s.binding(v.Select, v.Body)
		return xpath.CombineStreamOperands(streamOperand(value, xpath.StreamNavigation), streamOperand(s.sort(value, v.Sort), xpath.StreamAbsorption))
	case *resultDocumentInst:
		return streamConstruct(0, s.body(v.Body), s.avts(v.Href, v.FormatAVT, v.ItemSeparator, v.OutputVersion,
			v.Encoding, v.Indent, v.OmitXMLDeclaration, v.Standalone, v.DoctypeSystem, v.DoctypePublic,
			v.CDATASectionElements, v.ByteOrderMark, v.MethodAVT, v.MediaType, v.HTMLVersion, v.IncludeContentType,
			v.AllowDuplicateNames, v.UndeclarePrefixes, v.EscapeURIAttributes, v.JSONNodeOutputMethodAVT,
			v.NormalizationForm, v.ParameterDocAVT, v.BuildTree))
	case *analyzeStringInst:
		atomic := s.focus(xpath.StreamClass{Kinds: xpath.StreamAtomic})
		branches := xpath.StreamChoice(atomic.body(v.MatchingBody), atomic.body(v.NonMatchingBody))

		return xpath.CombineStreamOperands(streamOperand(s.expression(v.Select), xpath.StreamAbsorption),
			streamOperand(s.avts(v.Regex, v.Flags), xpath.StreamAbsorption), streamOperand(branches, xpath.StreamNavigation))
	case *evaluateInst:
		return s.evaluate(v)
	default:
		return xpath.StreamClass{Unknown: true, Kinds: xpath.StreamAll}
	}
}

func (s streamScope) literalElement(inst *literalResultElement) xpath.StreamClass {
	ops := make([]xpath.StreamOperand, 0, len(inst.Attrs)+2)
	for _, attr := range inst.Attrs {
		ops = append(ops, streamOperand(s.avt(attr.Value), xpath.StreamAbsorption))
	}

	ops = append(ops, streamOperand(s.attributeSets(inst.UseAttrSets), xpath.StreamInspection),
		streamOperand(s.body(inst.Body), xpath.StreamAbsorption))

	return streamConstruct(xpath.StreamElement, xpath.CombineStreamOperands(ops...))
}

func (s streamScope) attributeSets(names []string) xpath.StreamClass {
	if s.xpath.Focus.Posture != xpath.StreamGrounded {
		for _, name := range names {
			if def := s.check.sheet.attributeSets[name]; def != nil && !def.Streamable {
				return xpath.StreamInvalid()
			}
		}
	}

	return xpath.StreamClass{}
}

func (s streamScope) copy(v *copyInst) xpath.StreamClass {
	selected := s.selection(v.Select, false)

	bodyScope := s
	if v.Select != nil {
		bodyScope = s.focus(selected)
	}

	body := streamOperands(xpath.StreamAbsorption, bodyScope.body(v.Body))
	selection := streamOperands(xpath.StreamInspection, selected)

	if v.Select != nil && body.Sweep == xpath.StreamConsuming {
		if !streamLocalCopySelection(v.Select) || selected.Posture != xpath.StreamStriding && selected.Posture != xpath.StreamGrounded ||
			s.xpath.Group.Sweep == xpath.StreamConsuming || s.hasStreamingParameter {
			return xpath.StreamInvalid()
		}

		// A copy of the current node or its selected children can consume
		// that node's content before the selector advances to its siblings.
		selection = streamComposeFocus(selection, body)
		body = xpath.StreamClass{}
	}

	result := xpath.CombineStreamOperands(streamOperand(selection, xpath.StreamInspection),
		streamOperand(body, xpath.StreamInspection), streamOperand(bodyScope.attributeSets(v.UseAttrSets), xpath.StreamInspection),
		streamOperand(s.avts(v.CopyNamespacesAVT, v.InheritNamespacesAVT), xpath.StreamAbsorption))
	if result.Sweep != xpath.StreamFreeRanging {
		result.Kinds = selected.Kinds
	}

	return result
}

func streamLocalCopySelection(expr *xpath.Expression) bool {
	switch value := expr.AST().(type) {
	case xpath.ContextItemExpr, *xpath.ContextItemExpr:
		return true
	case xpath.LocationPath:
		return streamLocalCopyPath(value)
	case *xpath.LocationPath:
		return streamLocalCopyPath(*value)
	default:
		return false
	}
}

func streamLocalCopyPath(path xpath.LocationPath) bool {
	for _, step := range path.Steps {
		if step.Axis != xpath.AxisChild {
			return false
		}
	}

	return len(path.Steps) != 0
}

func (s streamScope) choose(inst *chooseInst) xpath.StreamClass {
	ops := make([]xpath.StreamOperand, 0, len(inst.When)+1)
	branches := make([]xpath.StreamClass, 0, len(inst.When)+1)

	for _, when := range inst.When {
		ops = append(ops, streamOperand(s.expression(when.Test), xpath.StreamInspection))
		branches = append(branches, s.body(when.Body))
	}

	branches = append(branches, s.body(inst.Otherwise))
	ops = append(ops, streamOperand(xpath.StreamChoice(branches...), xpath.StreamTransmission))

	return xpath.CombineStreamOperands(ops...)
}

func (s streamScope) try(inst *tryCatchInst) xpath.StreamClass {
	body := s.binding(inst.Select, inst.Try)
	branches := []xpath.StreamClass{body}

	for _, branch := range inst.Catches {
		caught := s.binding(branch.Select, branch.Body)
		if caught.Sweep != xpath.StreamMotionless {
			return xpath.StreamInvalid()
		}

		branches = append(branches, caught)
	}

	return xpath.StreamChoice(branches...)
}

func (s streamScope) evaluate(inst *evaluateInst) xpath.StreamClass {
	return xpath.CombineStreamOperands(
		streamOperand(s.expression(inst.XPath), xpath.StreamAbsorption),
		streamOperand(s.expression(inst.ContextItem), xpath.StreamNavigation),
		streamOperand(s.expression(inst.NamespaceContext), xpath.StreamInspection),
		streamOperand(s.avts(inst.BaseURI, inst.SchemaAwareAVT), xpath.StreamAbsorption),
		streamOperand(s.expression(inst.WithParamsExpr), xpath.StreamNavigation),
		streamOperand(s.callParameters(inst.Params, nil), xpath.StreamInspection),
	)
}

func (s streamScope) sourceDocument(inst *sourceDocumentInst) xpath.StreamClass {
	contextItem := xpath.StreamClass{Kinds: xpath.StreamDocument}
	if inst.Streamable {
		contextItem.Posture = xpath.StreamStriding
	}

	inner := s.focus(contextItem)
	inner.xpath.AccumulatorAfter = false

	body := inner.body(inst.Body)
	if inst.Streamable {
		label := fmt.Sprintf("xsl:source-document at %s:%d", inst.SourceModule, inst.SourceLine)
		s.check.require(body, xpath.StreamGrounded, xpath.StreamConsuming, label, "sequence constructor must be grounded and single-pass")
	}

	result := s.avt(inst.Href)
	if result.Sweep == xpath.StreamFreeRanging {
		return result
	}

	result.Kinds = body.Kinds
	result.Unknown = result.Unknown || body.Unknown

	return result
}

func (s streamScope) selection(selectExpr *xpath.Expression, children bool) xpath.StreamClass {
	if selectExpr != nil {
		return s.expression(selectExpr)
	}

	if children {
		step := xpath.Step{Axis: xpath.AxisChild}

		kinds := s.xpath.Focus.Kinds
		if kinds&(xpath.StreamElement|xpath.StreamDocument) == 0 {
			return xpath.StreamClass{}
		}

		return xpath.ClassifyStreamAxis(step.Axis, xpath.StreamElement|xpath.StreamLeaf, s.xpath.Focus)
	}

	return s.xpath.Focus
}

func (s streamScope) applyTemplates(inst *applyTemplatesInst) xpath.StreamClass {
	selected := s.selection(inst.Select, true)

	params := s.callParameters(inst.Params, nil)
	if selected.Posture != xpath.StreamGrounded {
		// XSLT 3.0 §19.8.4.5 treats #current as a streamable mode
		// for this check, even when the caller's mode is not known.
		if selected.Posture != xpath.StreamStriding || len(inst.Sort) != 0 ||
			inst.Mode != modeCurrent && !s.isStreamableMode(s.selectMode(inst.Mode)) {
			return xpath.StreamInvalid()
		}
	}

	result := xpath.CombineStreamOperands(streamOperand(selected, xpath.StreamAbsorption),
		streamOperand(params, xpath.StreamInspection), streamOperand(s.sort(selected, inst.Sort), xpath.StreamAbsorption))
	if result.Sweep != xpath.StreamFreeRanging {
		result.Kinds = xpath.StreamAll
	}

	return result
}

func (s streamScope) selectMode(mode string) string {
	switch mode {
	case "", modeDefault:
		mode = s.check.sheet.defaultMode
	}

	if mode == modeUnnamed {
		return ""
	}

	return mode
}

func (s streamScope) isStreamableMode(mode string) bool {
	def := s.check.sheet.modeDefs[mode]
	if def == nil && mode == "" {
		def = s.check.sheet.modeDefs[modeDefault]
	}

	return def != nil && def.Streamable
}

func (s streamScope) callTemplate(inst *callTemplateInst) xpath.StreamClass {
	def := s.check.sheet.namedTemplates[inst.Name]

	params := s.callParameters(inst.Params, def)
	if def != nil && def.ContextItemUse == ctxItemAbsent {
		return params
	}

	usage := xpath.StreamNavigation
	if def != nil {
		usage = xpath.StreamTypeUsage(def.contextItemType)
	}

	return xpath.CombineStreamOperands(streamOperand(s.xpath.Focus, usage), streamOperand(params, xpath.StreamInspection))
}

func (s streamScope) callParameters(params []*withParam, template *template) xpath.StreamClass {
	ops := make([]xpath.StreamOperand, 0, len(params))
	for _, param := range params {
		typ := param.Type
		if typ == nil && template != nil {
			for _, declared := range template.Params {
				if declared.Name == param.Name && declared.Tunnel == param.Tunnel {
					typ = streamDeclaredType(declared.As, declared.TypeNamespaces)
					break
				}
			}
		}

		ops = append(ops, streamOperand(s.binding(param.Select, param.Body), xpath.StreamTypeUsage(typ)))
	}

	return xpath.CombineStreamOperands(ops...)
}

func (s streamScope) nextMatch(params []*withParam) xpath.StreamClass {
	if s.xpath.Focus.Posture == xpath.StreamGrounded {
		return s.callParameters(params, nil)
	}

	if s.xpath.Focus.Posture != xpath.StreamStriding || !s.isStreamableMode(s.mode) {
		return xpath.StreamInvalid()
	}

	return xpath.CombineStreamOperands(streamOperand(s.xpath.Focus, xpath.StreamAbsorption), streamOperand(s.callParameters(params, nil), xpath.StreamInspection))
}
