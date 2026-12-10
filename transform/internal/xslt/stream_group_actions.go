package xslt

import (
	"github.com/skarm/xmlsec/transform/internal/xdm"
	"github.com/skarm/xmlsec/transform/internal/xpath"
)

func boundedNestedGroup(inst *forEachGroupInst, use streamModeUse) bool {
	if !boundedStreamModeXPath(inst.Select, use) || !boundedStreamModeAVT(inst.Collation, use) {
		return false
	}

	use.knownSize = true

	if !boundedStreamModeXPath(inst.GroupBy, use) || !boundedStreamModeXPath(inst.GroupAdjacent, use) {
		return false
	}

	_, textPopulation := inst.Select.StreamingTextParentPath(inst.Select.AST())
	use.groupAttributes, use.groupText, use.groupParent = false, textPopulation, false
	use.grouped = true

	return (inst.GroupStartingWith == nil || streamGroupBoundary(inst.GroupStartingWith)) &&
		(inst.GroupEndingWith == nil || streamGroupBoundary(inst.GroupEndingWith)) &&
		streamGroupSorts(inst.Sort, use) && boundedStreamModeBody(inst.Body, use)
}

func boundedGroupResultDocument(inst *resultDocumentInst, use streamModeUse) bool {
	for _, attr := range []*avt{
		inst.Href, inst.FormatAVT, inst.ItemSeparator, inst.OutputVersion, inst.Encoding, inst.Indent, inst.OmitXMLDeclaration,
		inst.Standalone, inst.DoctypeSystem, inst.DoctypePublic, inst.CDATASectionElements, inst.ByteOrderMark, inst.MethodAVT,
		inst.MediaType, inst.HTMLVersion, inst.IncludeContentType, inst.AllowDuplicateNames, inst.UndeclarePrefixes,
		inst.EscapeURIAttributes, inst.JSONNodeOutputMethodAVT, inst.NormalizationForm, inst.ParameterDocAVT, inst.BuildTree,
	} {
		if !boundedStreamModeAVT(attr, use) {
			return false
		}
	}

	return boundedStreamModeBody(inst.Body, use)
}

func boundedGroupIteration(inst *iterateInst, use streamModeUse) bool {
	if !boundedStreamModeXPath(inst.Select, use) || !boundedStreamModeBody(inst.OnCompletion, use) {
		return false
	}

	for _, param := range inst.Params {
		if !boundedStreamModeXPath(param.Select, use) || !boundedStreamModeBody(param.Body, use) {
			return false
		}
	}

	use.knownSize = true

	return streamIterationBody(inst.Body, use)
}

func boundedGroupElement(inst *elementInst, use streamModeUse) bool {
	if len(inst.UseAttrSets) != 0 || !boundedStreamModeAVT(inst.Name, use) || !boundedStreamModeAVT(inst.Namespace, use) {
		return false
	}

	use.constructing = true

	return boundedStreamModeBody(inst.Body, use)
}

func (ec *execContext) withStreamingGroup(active bool) func() {
	saved := ec.streamingGroup
	ec.streamingGroup = active

	return func() { ec.streamingGroup = saved }
}

func boundedGroupApply(inst *applyTemplatesInst, use streamModeUse) bool {
	if len(inst.Sort) != 0 || !boundedStreamModeXPath(inst.Select, use) {
		return false
	}

	for _, param := range inst.Params {
		if param.Select == nil || len(param.Body) != 0 || !boundedStreamModeXPath(param.Select, use) {
			return false
		}

		if !streamGroupSequenceAtomic(param.Select) && !groupSelectionMakesCopies(param.Select) {
			switch param.Select.AST().(type) {
			case xpath.VariableExpr, xpath.LiteralExpr:
			default:
				return false
			}
		}
	}

	return true
}

func groupSelectionMakesCopies(expr *xpath.Expression) bool {
	if expr == nil {
		return false
	}

	if streamGroupCopySelection(expr) != nil {
		return true
	}

	if mapping, ok := expr.AST().(xpath.SimpleMapExpr); ok {
		if call, ok := mapping.Right.(xpath.FunctionCall); ok && len(call.Args) == 0 {
			return streamIsCopyFunction(expr, call)
		}
	}

	return false
}

func (ec *execContext) withStreamGroupDispatch(inst *applyTemplatesInst) func() {
	if !ec.streamingGroup || ec.streamGroupDispatch != nil || len(inst.Params) == 0 && groupSelectionMakesCopies(inst.Select) {
		return func() {}
	}

	ec.streamGroupDispatch = make(map[string]bool)

	return func() { ec.streamGroupDispatch = nil }
}

func (ec *execContext) streamGroupModeUsesLocalPatterns(mode string) bool {
	if allowed, found := ec.streamGroupDispatch[mode]; found {
		return allowed
	}

	sheet := ec.activeModePackage()
	if sheet == nil || sheet != ec.effectiveStylesheet() || len(sheet.usedPackages) != 0 {
		return false
	}

	def := ec.lookupModeDef(mode)
	if def != nil && def.Typed != "" && def.Typed != "no" {
		return false
	}

	for _, group := range [][]*template{sheet.modeTemplates[mode], sheet.modeTemplates[modeAll]} {
		for _, rule := range group {
			if !streamModeOnlyDocument(rule.Match) && !streamGroupBoundary(rule.Match) && !simpleStreamModeMatch(rule.Match) {
				return false
			}
		}
	}

	ec.streamGroupDispatch[mode] = true

	return true
}

func (ec *execContext) streamGroupCanRunRule(rule *template, mode string) bool {
	use := streamModeUse{
		mode: mode, defaultMode: ec.activeModePackage().defaultMode, localDispatch: true,
		position: true, knownSize: true, withVariables: true,
	}

	return rule.ContextItemAs == "" && streamModeRuleParameters(rule.Params, use) && boundedStreamModeBody(rule.Body, use)
}

// These paths can inspect or copy the real parent of a projected member.
// The parent's complete subtree was read as the record.
func streamGroupReadsAttributeOwner(expr *xpath.Expression) bool {
	base, path := streamGroupPath(expr.AST())
	if path == nil || path.Absolute || len(path.Steps) != 2 || !streamCurrentGroupCall(expr, base) {
		return false
	}

	parent, attribute := path.Steps[0], path.Steps[1]

	return parent.Axis == xpath.AxisParent && len(parent.Predicates) == 0 &&
		attribute.Axis == xpath.AxisAttribute && len(attribute.Predicates) == 0
}

func streamGroupCopiesTextOwner(expr *xpath.Expression) bool {
	base, path := streamGroupPath(expr.AST())
	if path == nil || path.Absolute || len(path.Steps) != 1 || path.Steps[0].Axis != xpath.AxisParent || len(path.Steps[0].Predicates) != 0 {
		return false
	}

	call, ok := base.(xpath.FunctionCall)
	if !ok || len(call.Args) != 1 {
		return false
	}

	name, builtin := expr.StreamingFunction(call)

	return builtin && name == "snapshot" && streamCurrentGroupCall(expr, call.Args[0])
}

func streamGroupCountsTextOwners(expr *xpath.Expression) bool {
	call, ok := expr.AST().(xpath.FunctionCall)
	if !ok || len(call.Args) != 1 {
		return false
	}

	name, builtin := expr.StreamingFunction(call)
	if !builtin || name != sourceAggregateCount {
		return false
	}

	base, path := streamGroupPath(call.Args[0])

	return path != nil && !path.Absolute && len(path.Steps) == 1 && path.Steps[0].Axis == xpath.AxisParent &&
		len(path.Steps[0].Predicates) == 0 && streamCurrentGroupCall(expr, base)
}

func streamGroupPath(expr xpath.Expr) (xpath.Expr, *xpath.LocationPath) {
	switch path := expr.(type) {
	case xpath.PathExpr:
		return path.Filter, path.Path
	case *xpath.PathExpr:
		return path.Filter, path.Path
	default:
		return nil, nil
	}
}

func streamCurrentGroupCall(expr *xpath.Expression, ast xpath.Expr) bool {
	call, ok := ast.(xpath.FunctionCall)
	if !ok || len(call.Args) != 0 {
		return false
	}

	name, builtin := expr.StreamingFunction(call)

	return builtin && name == "current-group"
}

func streamGroupRecordNavigation(expr *xpath.Expression, use streamModeUse) bool {
	return use.groupAttributes && streamGroupReadsAttributeOwner(expr) ||
		use.groupText && (streamGroupCopiesTextOwner(expr) || streamGroupCountsTextOwners(expr)) || use.groupParent && streamGroupReadsParentName(expr)
}

func streamGroupNeedsParent(body []instruction) bool {
	for _, inst := range body {
		if sequence, ok := inst.(*xslSequenceInst); ok && streamGroupReadsParentName(sequence.Select) {
			return true
		}
	}

	return false
}

// Only the immediate parent's name is observable here. The selected record's
// siblings and any children of the shell other than this record are absent.
func streamGroupReadsParentName(expr *xpath.Expression) bool {
	if expr == nil {
		return false
	}

	step, ok := expr.AST().(xpath.PathStepExpr)
	if !ok || step.DescOrSelf || !streamCurrentGroupCall(expr, step.Left) {
		return false
	}

	call, ok := step.Right.(xpath.FunctionCall)
	if !ok || len(call.Args) != 1 {
		return false
	}

	name, builtin := expr.StreamingFunction(call)
	if !builtin || name != "name" {
		return false
	}

	var path xpath.LocationPath

	switch value := call.Args[0].(type) {
	case xpath.LocationPath:
		path = value
	case *xpath.LocationPath:
		path = *value
	default:
		return false
	}

	if path.Absolute || len(path.Steps) != 1 {
		return false
	}

	parent := path.Steps[0]
	if parent.Axis == xpath.AxisParent {
		return len(parent.Predicates) == 0
	}

	node, named := parent.NodeTest.(xdm.NameTest)

	return parent.Axis == xpath.AxisAncestor && named && node.Local == "*" && node.Prefix == "" && !node.URIQualified &&
		len(parent.Predicates) == 1 && streamPositiveInt(parent.Predicates[0]) == 1
}

// An outermost selection may see only the actual ancestor chain of each
// record. The inner group can copy names, namespaces and attributes from
// that chain, whose other descendants are not retained.
func streamOutermostAncestorGroup(inst *forEachGroupInst) bool {
	if len(inst.Body) != 1 || !streamGroupInspection(inst.GroupAdjacent) ||
		inst.GroupStartingWith != nil && !streamShallowBoundary(inst.GroupStartingWith) ||
		inst.GroupEndingWith != nil && !streamShallowBoundary(inst.GroupEndingWith) {
		return false
	}

	group, ok := inst.Body[0].(*forEachGroupInst)
	if !ok || group.usesXSLT10() || group.GroupBy != nil || len(group.Sort) != 0 || len(group.Body) != 1 ||
		!motionlessSourceAVT(group.Collation) || !streamGroupInspection(group.GroupAdjacent) ||
		group.GroupStartingWith != nil && !streamShallowBoundary(group.GroupStartingWith) ||
		group.GroupEndingWith != nil && !streamShallowBoundary(group.GroupEndingWith) ||
		!streamAncestorSelection(group.Select) {
		return false
	}

	return streamAncestorMetadataCopy(group.Body[0])
}

func streamAncestorMetadataCopy(inst instruction) bool {
	node, ok := inst.(*copyInst)
	if !ok || !streamEnvelopeCopy(node) || len(node.Body) != 1 {
		return false
	}

	attributes, ok := node.Body[0].(*copyOfInst)
	if !ok || attributes.Select == nil || attributes.CopyAccumulators || attributes.TypeName != "" ||
		attributes.Validation != "" || attributes.CopyNamespacesAVT != nil {
		return false
	}

	base, path := streamGroupPath(attributes.Select.AST())

	return path != nil && !path.Absolute && len(path.Steps) == 1 && path.Steps[0].Axis == xpath.AxisAttribute &&
		len(path.Steps[0].Predicates) == 0 && streamCurrentGroupCall(attributes.Select, base)
}

func streamAncestorSelection(expr *xpath.Expression) bool {
	if expr == nil {
		return false
	}

	var path xpath.LocationPath

	switch value := expr.AST().(type) {
	case xpath.LocationPath:
		path = value
	case *xpath.LocationPath:
		path = *value
	default:
		return false
	}

	return !path.Absolute && len(path.Steps) == 1 && path.Steps[0].Axis == xpath.AxisAncestor && len(path.Steps[0].Predicates) == 0
}
