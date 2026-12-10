package transform

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/xmlchar"
	"github.com/skarm/xmlsec/transform/internal/xdm"
	"github.com/skarm/xmlsec/transform/internal/xpath"
)

func planStreamableStylesheet(ctx context.Context, root document.Element) (*StreamableStylesheet, error) {
	if !streamElement(root, "stylesheet", "version") || streamAttr(root, "version") != "3.0" {
		return nil, streamPlanError("expected an XSLT 3.0 stylesheet")
	}

	var output, streamingMode, renderingMode, initial, renderTemplate document.Element

	for _, decl := range root.Children() {
		switch {
		case !output.Valid() && streamElement(decl, "output", "method") && streamAttr(decl, "method") == "text":
			output = decl
		case !streamingMode.Valid() && streamElement(decl, "mode", "streamable") &&
			slices.Contains([]string{"yes", "true", "1"}, streamAttr(decl, "streamable")):
			streamingMode = decl
		case !renderingMode.Valid() && streamElement(decl, "mode", "name", "on-no-match") && streamAttr(decl, "on-no-match") == "fail":
			renderingMode = decl
		case !initial.Valid() && streamElement(decl, "template", "match") && streamAttr(decl, "match") == "/":
			initial = decl
		case !renderTemplate.Valid() && streamElement(decl, "template", "match", "mode") && streamAttr(decl, "mode") != "":
			renderTemplate = decl
		default:
			return nil, streamPlanError("unsupported or repeated streaming declaration")
		}
	}

	if !output.Valid() || !streamingMode.Valid() || !renderingMode.Valid() || !initial.Valid() || !renderTemplate.Valid() {
		return nil, streamPlanError("expected text output, a streamable default mode, and two templates")
	}

	plan := &StreamableStylesheet{}

	render, err := streamQName(renderingMode, streamAttr(renderingMode, "name"))
	if err != nil {
		return nil, err
	}

	plan.render = render
	if err := plan.streamSelection(initial, render); err != nil {
		return nil, err
	}

	pattern, err := streamQName(renderTemplate, streamAttr(renderTemplate, "match"))
	if err != nil || pattern != plan.path[len(plan.path)-1] || !sameStreamQName(renderTemplate, "mode", render) {
		return nil, streamPlanError("rendering template must match the selected element names in the rendering mode")
	}

	if err := checkGroundedRenderer(ctx, renderTemplate); err != nil {
		return nil, err
	}

	return plan, nil
}

func (s *StreamableStylesheet) streamSelection(template document.Element, render document.Name) error {
	if hasLiteralText(template) {
		return streamPlanError("use xsl:text for literal stream text")
	}

	for _, inst := range template.Children() {
		if streamElement(inst, "text") && len(inst.Children()) == 0 {
			if len(s.path) == 0 {
				s.before += inst.Text()
			} else {
				s.after += inst.Text()
			}

			continue
		}

		if len(s.path) != 0 || !streamElement(inst, "for-each", "select") || hasLiteralText(inst) {
			return streamPlanError("expected one forward child selection")
		}

		body := inst.Children()
		if len(body) != 1 || !streamElement(body[0], "apply-templates", "select", "mode") ||
			!sameStreamQName(body[0], "mode", render) || !selectsGroundedCopy(body[0]) || len(body[0].Children()) != 0 {
			return streamPlanError("each streamed node must be copied once into the rendering mode")
		}

		path, filter, err := streamChildPath(inst)
		if err != nil {
			return err
		}

		s.path = path
		s.filter = filter
	}

	if len(s.path) == 0 {
		return streamPlanError("missing forward child selection")
	}

	return nil
}

type streamAttributePredicate struct {
	name   document.Name
	equals *string // If nil, the attribute only needs to be present.
}

func streamChildPath(inst document.Element) ([]document.Name, []streamAttributePredicate, error) {
	expr, err := xpath.Parse(streamAttr(inst, "select"))
	if err != nil {
		return nil, nil, err
	}

	path, ok := parsedStreamPath(expr)
	if !ok || !path.Absolute || len(path.Steps) == 0 {
		return nil, nil, streamPlanError("selection must be an absolute path of child names")
	}

	names := make([]document.Name, 0, len(path.Steps))

	var predicates []streamAttributePredicate

	for i, step := range path.Steps {
		test, isName := step.NodeTest.(xdm.NameTest)
		if step.Axis != xpath.AxisChild || !isName || !xmlchar.IsValidNCName(test.Local) || (i != len(path.Steps)-1 && len(step.Predicates) != 0) {
			return nil, nil, streamPlanError("selection must be an absolute path of child names with predicates only on the final step")
		}

		name := document.Name{Local: test.Local, Space: test.URI}
		if test.Prefix != "" {
			uri, exists := inst.Namespace(test.Prefix)
			if !exists {
				return nil, nil, streamPlanError("undefined prefix in child path")
			}

			name.Space = uri
		}

		names = append(names, name)

		for _, expression := range step.Predicates {
			predicate, err := streamSelectionPredicate(inst, expression)
			if err != nil {
				return nil, nil, err
			}

			predicates = append(predicates, predicate)
		}
	}

	return names, predicates, nil
}

func streamSelectionPredicate(inst document.Element, expression xpath.Expr) (streamAttributePredicate, error) {
	var predicate streamAttributePredicate

	if comparison, ok := expression.(xpath.BinaryExpr); ok && (comparison.Op == xpath.TokenEq || comparison.Op == xpath.TokenEquals) {
		literal, ok := comparison.Right.(xpath.LiteralExpr)

		value, isString := literal.Value.(string)
		if !ok || !isString {
			return predicate, streamPlanError("streamed attribute comparisons require a string literal")
		}

		predicate.equals = &value
		expression = comparison.Left
	}

	path, ok := parsedStreamPath(expression)
	if !ok || path.Absolute || len(path.Steps) != 1 || path.Steps[0].Axis != xpath.AxisAttribute ||
		len(path.Steps[0].Predicates) != 0 || !streamSafeAttributes(inst, path.Steps) {
		return predicate, streamPlanError("streamed predicates must test a single named attribute")
	}

	test, _ := path.Steps[0].NodeTest.(xdm.NameTest)

	name := document.Name{Local: test.Local, Space: test.URI}
	if test.Prefix != "" {
		var exists bool

		name.Space, exists = inst.Namespace(test.Prefix)
		if !exists {
			return predicate, streamPlanError("undefined prefix in streamed attribute predicate")
		}
	}

	predicate.name = name

	return predicate, nil
}

func parsedStreamPath(expr xpath.Expr) (xpath.LocationPath, bool) {
	switch path := expr.(type) {
	case xpath.LocationPath:
		return path, true
	case *xpath.LocationPath:
		return *path, true
	default:
		return xpath.LocationPath{}, false
	}
}

func selectsGroundedCopy(inst document.Element) bool {
	expr, err := xpath.Parse(streamAttr(inst, "select"))
	if err != nil {
		return false
	}

	var eligible bool

	xpath.WalkExpr(expr, func(item xpath.Expr) bool {
		if call, ok := item.(xpath.FunctionCall); ok && call.Prefix == "" && call.Name == "copy-of" && len(call.Args) == 1 {
			switch call.Args[0].(type) {
			case xpath.ContextItemExpr, *xpath.ContextItemExpr:
				eligible = true
			}
		}

		return false
	})

	return eligible
}

func checkGroundedRenderer(ctx context.Context, parent document.Element) error {
	if hasLiteralText(parent) {
		return streamPlanError("use xsl:text for literal rendering text")
	}

	for _, inst := range parent.Children() {
		if err := ctx.Err(); err != nil {
			return err
		}

		switch {
		case streamElement(inst, "text") && len(inst.Children()) == 0:
			continue
		case streamElement(inst, "value-of", "select", "separator") && len(inst.Children()) == 0 && !hasLiteralText(inst):
			if err := checkGroundedExpression(inst, "select"); err != nil {
				return err
			}

			separator, _ := inst.Attribute(document.Name{Local: "separator"})
			if strings.ContainsAny(separator, "{}") {
				return streamPlanError("rendering separator must be literal")
			}
		case streamElement(inst, "if", "test"), streamElement(inst, "for-each", "select"):
			attr := "select"
			if inst.Name().Local == "if" {
				attr = "test"
			}

			if err := checkGroundedExpression(inst, attr); err != nil {
				return err
			}

			if err := checkGroundedRenderer(ctx, inst); err != nil {
				return err
			}
		default:
			return streamPlanError("unsupported rendering instruction")
		}
	}

	return nil
}

func checkGroundedExpression(node document.Element, attribute string) error {
	expr, err := xpath.Parse(streamAttr(node, attribute))
	if err != nil {
		return err
	}

	allowed := true

	xpath.WalkExpr(expr, func(item xpath.Expr) bool {
		if !allowed {
			return false
		}

		switch value := item.(type) {
		case xpath.DynamicFunctionCall, xpath.NamedFunctionRef:
			allowed = false
		case xpath.FunctionCall:
			allowed = streamPureFunction(node, value)
		case xpath.LocationPath:
			allowed = streamSafeAttributes(node, value.Steps)
		}

		return allowed
	})

	if !allowed {
		return streamPlanError("rendering expression uses an unsupported function or attribute test")
	}

	return nil
}

func streamPureFunction(node document.Element, fn xpath.FunctionCall) bool {
	if fn.Prefix != "" {
		uri, ok := node.Namespace(fn.Prefix)
		if !ok || uri != lexicon.NamespaceFn {
			return false
		}
	}

	switch fn.Name {
	case "boolean", "concat", "count", "data", "empty", "exists", "false",
		"last", "lower-case", "normalize-space", "not", "number", "position",
		"replace", "string", "string-join", "substring", "sum", "true", "upper-case":
		return true
	default:
		return false
	}
}

// A record preserves ambient xml:* context by supplying those attributes on
// its synthetic root. Tests that could observe those synthesized attributes
// are outside the grounded rendering profile.
func streamSafeAttributes(node document.Element, steps []xpath.Step) bool {
	for _, step := range steps {
		if step.Axis != xpath.AxisAttribute {
			continue
		}

		name, ok := step.NodeTest.(xdm.NameTest)
		if !ok || !xmlchar.IsValidNCName(name.Local) || name.Prefix == "*" || name.URI == lexicon.NamespaceXML {
			return false
		}

		if uri, _ := node.Namespace(name.Prefix); name.Prefix != "" && uri == lexicon.NamespaceXML {
			return false
		}
	}

	return true
}

func hasLiteralText(node document.Element) bool {
	for _, child := range node.Node().Children() {
		if child.Kind() == document.TextNode && strings.Trim(child.Value(), " \t\r\n") != "" {
			return true
		}
	}

	return false
}

func streamElement(node document.Element, local string, allowed ...string) bool {
	if node.Name() != (document.Name{Space: lexicon.NamespaceXSLT, Local: local}) {
		return false
	}

	for _, attr := range node.Attributes() {
		if attr.Name.Space != "" || !slices.Contains(allowed, attr.Name.Local) {
			return false
		}
	}

	return true
}

func streamAttr(node document.Element, local string) string {
	value, _ := node.Attribute(document.Name{Local: local})
	return strings.Trim(value, " \t\r\n")
}

func streamQName(node document.Element, value string) (document.Name, error) {
	prefix, local, qualified := strings.Cut(value, ":")
	if !qualified {
		local, prefix = prefix, ""
	}

	if !xmlchar.IsValidNCName(local) || qualified && !xmlchar.IsValidNCName(prefix) {
		return document.Name{}, streamPlanError("invalid QName")
	}

	if prefix == "" {
		return document.Name{Local: local}, nil
	}

	uri, ok := node.Namespace(prefix)
	if !ok {
		return document.Name{}, streamPlanError("undefined prefix in QName")
	}

	return document.Name{Space: uri, Local: local}, nil
}

func sameStreamQName(node document.Element, attribute string, name document.Name) bool {
	parsed, err := streamQName(node, streamAttr(node, attribute))

	return err == nil && parsed == name
}

func streamPlanError(reason string) error { return fmt.Errorf("%w: %s", ErrUnsupported, reason) }
