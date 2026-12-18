package xslt

import (
	"context"

	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/transform/xdm"
	"github.com/skarm/xmlsec/internal/transform/xpath"
	"github.com/skarm/xmlsec/internal/tree"
)

// Ancestor shells expose names, namespaces, attributes and base URIs.
// Their children and string values would differ from the original source.
const (
	streamFnLocalName    = "local-name"
	streamFnNamespaceURI = "namespace-uri"
	streamFnNodeName     = "node-name"
)

func streamProjectionMetadata(expr *xpath.Expression, syntax xpath.Expr) bool {
	if mapping, ok := syntax.(xpath.SimpleMapExpr); ok {
		return streamAncestorPath(mapping.Left, false) && streamProjectionMetadata(expr, mapping.Right)
	}

	call, ok := forkFunctionCall(syntax)
	if !ok {
		return false
	}

	name, builtin := expr.StreamingFunction(call)
	if !builtin {
		return false
	}

	switch name {
	case lexicon.FnName, streamFnLocalName, streamFnNamespaceURI, streamFnNodeName, nameBaseURI:
		return len(call.Args) == 0 || len(call.Args) == 1 && streamAncestorPath(call.Args[0], false)
	case fnNameString, fnNameData:
		return len(call.Args) == 1 && streamAncestorPath(call.Args[0], true)
	case streamMergeConcat, fnNameStringJoin:
		for _, arg := range call.Args {
			switch arg.(type) {
			case xpath.LiteralExpr, xpath.VariableExpr:
			default:
				if !streamProjectionMetadata(expr, arg) {
					return false
				}
			}
		}

		return true
	}

	return false
}

func streamAncestorPath(syntax xpath.Expr, atomicLeafOnly bool) bool {
	return streamAncestorPathPredicates(syntax, atomicLeafOnly, func(_ xpath.AxisType, predicate xpath.Expr) bool {
		return streamPositiveInt(predicate) != 0
	})
}

func streamAncestorPathPredicates(syntax xpath.Expr, atomicLeafOnly bool, allowsPredicate func(xpath.AxisType, xpath.Expr) bool) bool {
	var path xpath.LocationPath

	switch value := syntax.(type) {
	case xpath.ContextItemExpr:
		return !atomicLeafOnly
	case xpath.LocationPath:
		path = value
	case *xpath.LocationPath:
		path = *value
	default:
		return false
	}

	if path.Absolute || len(path.Steps) == 0 {
		return false
	}

	for i, step := range path.Steps {
		if streamDocumentElementTest(step.NodeTest) {
			return false
		}

		switch step.Axis {
		case xpath.AxisSelf, xpath.AxisAncestor, xpath.AxisAncestorOrSelf, xpath.AxisParent:
		case xpath.AxisAttribute, xpath.AxisNamespace:
			if i != len(path.Steps)-1 {
				return false
			}
		default:
			return false
		}

		for _, predicate := range step.Predicates {
			if !allowsPredicate(step.Axis, predicate) {
				return false
			}
		}
	}

	last := path.Steps[len(path.Steps)-1].Axis

	return !atomicLeafOnly || last == xpath.AxisAttribute || last == xpath.AxisNamespace
}

func streamAncestorInspection(expr *xpath.Expression) bool {
	call, ok := forkFunctionCall(expr.AST())
	if !ok || len(call.Args) != 1 {
		return false
	}

	name, builtin := expr.StreamingFunction(call)
	if !builtin {
		return false
	}

	switch name {
	case sourceAggregateCount, sourceAggregateExists, sourceAggregateEmpty, lexicon.TypeBoolean, streamFnNot:
		return streamAncestorPathPredicates(call.Args[0], false, func(axis xpath.AxisType, predicate xpath.Expr) bool {
			return streamInspectionPredicate(expr, axis, predicate)
		})
	default:
		return false
	}
}

func streamInspectionPredicate(expr *xpath.Expression, axis xpath.AxisType, syntax xpath.Expr) bool {
	predicate, err := expr.CompileFragment(syntax)
	if err != nil || !boundedStreamProjectionExpression(predicate, streamModeUse{position: true, knownSize: true}) {
		return false
	}

	if axis == xpath.AxisAttribute || axis == xpath.AxisNamespace {
		// Terminal attributes and namespace nodes have their actual value
		// and no descendants. The bounded evaluator excludes upward reads.
		return true
	}

	focus := xpath.StreamClass{Posture: xpath.StreamClimbing, Kinds: xpath.StreamElement | xpath.StreamDocument}
	class := predicate.ClassifyStream(xpath.StreamContext{Focus: focus, Current: focus})

	return !class.Unknown && class.Sweep == xpath.StreamMotionless
}

func (p *streamProjectionBranch) planAncestorInspection(expr *xpath.Expression, selection xpath.Expr, inspection *xpath.Expression) bool {
	wrapped := streamNonEmptyOperand(expr, selection)
	if wrapped != nil {
		selection = wrapped
	}

	path, filter, ok := streamInspectionSelection(expr, selection)
	if !ok {
		return false
	}

	p.path, p.filter, p.mapRight = path, filter, inspection
	p.siblingFocus, p.requireItems = filter != nil && !path[0].Descendants, wrapped != nil
	p.keepAncestors, p.shallowMetadata = true, true

	return true
}

func streamInspectionSelection(expr *xpath.Expression, selection xpath.Expr) ([]tree.RecordStep, *xpath.Expression, bool) {
	if path, ok := expr.StreamingPositionalChildPath(selection); ok {
		return path, nil, true
	}

	if path, ok := expr.StreamingCountPath(selection); ok && path[0].Descendants && len(path) == 1 {
		return path, nil, true
	}

	selected, err := expr.CompileFragment(selection)
	if err != nil {
		return nil, nil, false
	}

	path, filter, ok := selected.StreamingRecordFilterWithDescendants()
	if !ok {
		return nil, nil, false
	}

	// Nested descendant records do not share a single sibling focus.
	use := streamModeUse{position: !path[0].Descendants, withVariables: true}

	return path, filter, boundedStreamProjectionExpression(filter, use) ||
		streamAncestorPath(filter.AST(), false) || streamAncestorInspection(filter)
}

// Only inspect start-tag data while focused on an ancestor shell. The
// ordinary for-each executor supplies the complete local position and size.
func boundedStreamAncestorLoop(inst *forEachInst, use streamModeUse) bool {
	if !use.ancestorMetadata {
		return false
	}

	focus := xpath.StreamClass{Posture: xpath.StreamClimbing, Kinds: xpath.StreamNodes}
	metadata := streamModeUse{ancestorMetadata: true, withVariables: use.withVariables, position: true, knownSize: true}

	return boundedStreamMetadataLoop(inst, focus, metadata)
}

func boundedStreamMetadataLoop(inst *forEachInst, focus xpath.StreamClass, use streamModeUse) bool {
	if inst.Select == nil || inst.usesXSLT10() || len(inst.Sort) != 0 ||
		!streamAncestorPath(inst.Select.AST(), false) {
		return false
	}

	focus = inst.Select.ClassifyStream(xpath.StreamContext{Focus: focus, Current: focus})
	if focus.Unknown || focus.Sweep != xpath.StreamMotionless {
		return false
	}

	return boundedStreamMetadataBody(inst.Body, focus.StreamFocus(), use)
}

func boundedStreamMetadataBody(body []instruction, focus xpath.StreamClass, use streamModeUse) bool {
	for _, inst := range body {
		if !boundedStreamMetadataInstruction(inst, focus, use) {
			return false
		}
	}

	return true
}

func boundedStreamMetadataInstruction(inst instruction, focus xpath.StreamClass, use streamModeUse) bool {
	if source, ok := inst.(interface{ usesXSLT10() bool }); ok && source.usesXSLT10() {
		return false
	}

	switch value := inst.(type) {
	case *forEachInst:
		return boundedStreamMetadataLoop(value, focus, use)
	case *ifInst:
		return streamMetadataExpression(value.Test, focus, use, xpath.StreamInspection) &&
			boundedStreamMetadataBody(value.Body, focus, use)
	case *valueOfInst:
		return value.Separator == nil && len(value.Body) == 0 &&
			streamMetadataExpression(value.Select, focus, use, xpath.StreamAbsorption)
	case *textInst:
		return value.TVT == nil
	case *literalTextInst:
		return value.TVT == nil
	default:
		return false
	}
}

func streamMetadataExpression(expr *xpath.Expression, focus xpath.StreamClass, use streamModeUse, usage xpath.StreamUsage) bool {
	if expr == nil || !boundedStreamProjectionExpression(expr, use) || streamReadsDocumentElement(expr) {
		return false
	}

	result := expr.ClassifyStream(xpath.StreamContext{Focus: focus, Current: focus})
	result = streamOperands(usage, result)

	return !result.Unknown && result.Posture == xpath.StreamGrounded && result.Sweep == xpath.StreamMotionless
}

// The owner document of a streamed top-level leaf has no document element.
func streamReadsDocumentElement(expr *xpath.Expression) bool {
	reads := false

	xpath.WalkExpr(expr.AST(), func(node xpath.Expr) bool {
		if reads {
			return false
		}

		if path, ok := node.(xpath.LocationPath); ok {
			for _, step := range path.Steps {
				if streamDocumentElementTest(step.NodeTest) {
					reads = true

					return false
				}
			}
		}

		return true
	})

	return reads
}

func streamDocumentElementTest(test xdm.NodeTest) bool {
	doc, ok := test.(xdm.DocumentTest)

	return ok && doc.Inner != nil
}

// A validated ancestor shell carries names, type annotations, nilled state,
// attributes and logical identity. XPath can inspect those properties
// without reading the remaining children.
func streamSchemaAncestorValue(expr *xpath.Expression, syntax xpath.Expr) bool {
	switch value := syntax.(type) {
	case xpath.LiteralExpr:
		return true
	case xpath.InstanceOfExpr:
		return streamAncestorPath(value.Expr, false) && streamSchemaAncestorType(value.Type.ItemTest)
	case xpath.BinaryExpr:
		return streamSchemaMetadataOperator(value.Op) &&
			streamSchemaAncestorValue(expr, value.Left) && streamSchemaAncestorValue(expr, value.Right)
	case xpath.FunctionCall:
		return streamSchemaAncestorCall(expr, value)
	default:
		return streamAncestorPath(syntax, true)
	}
}

func streamSchemaAncestorType(test xdm.NodeTest) bool {
	switch test.(type) {
	case xdm.ElementTest, xdm.AttributeTest, xdm.TypeTest:
		return true
	default:
		return false
	}
}

func streamSchemaMetadataOperator(op xpath.TokenType) bool {
	switch op {
	case xpath.TokenAnd, xpath.TokenOr, xpath.TokenEq, xpath.TokenNe, xpath.TokenLt, xpath.TokenLe, xpath.TokenGt, xpath.TokenGe:
		return true
	default:
		return generalStreamComparison(op)
	}
}

func streamSchemaAncestorCall(expr *xpath.Expression, call xpath.FunctionCall) bool {
	name, builtin := expr.StreamingFunction(call)
	if !builtin {
		return false
	}

	switch name {
	case lexicon.FnName, streamFnLocalName, streamFnNamespaceURI, streamFnNodeName, nameBaseURI, "nilled":
		return len(call.Args) == 1 && streamAncestorPath(call.Args[0], false)
	case lexicon.FnGenerateID:
		return len(call.Args) == 1 && streamRecordIdentityPath(call.Args[0])
	case sourceAggregateCount, sourceAggregateExists, sourceAggregateEmpty, lexicon.TypeBoolean, streamFnNot:
		return len(call.Args) == 1 &&
			(streamAncestorPath(call.Args[0], false) || streamSchemaAncestorValue(expr, call.Args[0]))
	case fnNameSubstringAfter, fnNameStringLength:
		for _, arg := range call.Args {
			if !streamSchemaAncestorValue(expr, arg) {
				return false
			}
		}

		return true
	default:
		return false
	}
}

func streamRecordIdentityPath(syntax xpath.Expr) bool {
	if !streamAncestorPath(syntax, false) {
		return false
	}

	if path, ok := syntax.(xpath.LocationPath); ok {
		return path.Steps[len(path.Steps)-1].Axis != xpath.AxisNamespace
	}

	if path, ok := syntax.(*xpath.LocationPath); ok {
		return path.Steps[len(path.Steps)-1].Axis != xpath.AxisNamespace
	}

	return true
}

func (s *documentStreamDispatch) withRecordNodeIDs(ctx context.Context, snapshot *xdm.Document) context.Context {
	if snapshot == nil {
		return ctx
	}

	shell, source, document := snapshot.DocumentElement(), s.envelope, s.document

	return xpath.WithNodeIDAlias(ctx, func(node xdm.Node) xdm.Node {
		switch node {
		case snapshot:
			return document
		case shell:
			return source
		}

		if attr, ok := node.(*xdm.Attribute); ok && attr.Parent() == shell {
			if original := source.GetAttributeNodeNS(attr.LocalName(), attr.URI()); original != nil {
				return original
			}
		}

		return node
	})
}
