package transform

import (
	"cmp"
	"context"
	"fmt"
	"math/big"
	"slices"
	"strings"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/transform/xdm"
	"github.com/skarm/xmlsec/internal/transform/xpath"
	"github.com/skarm/xmlsec/internal/xmlchar"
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
	if err := plan.streamSelection(ctx, initial, render); err != nil {
		return nil, err
	}

	pattern, err := streamQName(renderTemplate, streamAttr(renderTemplate, "match"))
	if err != nil || pattern != plan.path[len(plan.path)-1].name || !sameStreamQName(renderTemplate, "mode", render) {
		return nil, streamPlanError("rendering template must match the selected element names in the rendering mode")
	}

	if err := checkGroundedRenderer(ctx, renderTemplate); err != nil {
		return nil, err
	}

	return plan, nil
}

func (s *StreamableStylesheet) streamSelection(ctx context.Context, template document.Element, render document.Name) error {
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

		expr, err := xpath.Parse(streamAttr(inst, "select"))
		if err != nil {
			return err
		}

		selection, copies, err := streamTerminalSelection(ctx, inst, expr)
		if err != nil {
			return err
		}

		body := inst.Children()
		if len(body) != 1 || !streamElement(body[0], "apply-templates", "select", "mode") ||
			!sameStreamQName(body[0], "mode", render) || !selectsGroundedCopy(body[0], copies != nil) || len(body[0].Children()) != 0 {
			return streamPlanError("each streamed node must be copied once into the rendering mode")
		}

		path, err := streamChildPath(ctx, inst, selection)
		if err != nil {
			return err
		}

		s.path, s.copies = path, copies
	}

	if len(s.path) == 0 {
		return streamPlanError("missing forward child selection")
	}

	return nil
}

// Evaluate ancestor predicates once at the start tag, including siblings
// without selected descendants. Each positional chain has its own counters.
type streamSelectionStep struct {
	name       document.Name
	filters    []streamPredicate
	work       int
	positional bool
}

type streamCandidate struct {
	attrs    []document.Attribute
	position int
	distance int
}

func (c streamCandidate) attribute(name document.Name) (string, bool) {
	for _, a := range c.attrs {
		if a.Name == name {
			return a.Value, true
		}
	}

	return "", false
}

type streamPredicate func(streamCandidate) bool

// A copied sequence has a single focus across all accepted parent groups.
// Each size-dependent filter ends a stage and creates a new focus.
type streamCopyStep struct {
	before streamSelectionStep
	window int
	work   int
	keep   streamPredicate
}

const maxStreamWindow = 8

func streamTerminalSelection(ctx context.Context, inst document.Element, expr xpath.Expr) (xpath.Expr, []streamCopyStep, error) {
	var predicates []xpath.Expr
	if filter, ok := expr.(xpath.FilterExpr); ok {
		predicates = filter.Predicates
		expr = filter.Expr
	}

	call, ok := expr.(xpath.FunctionCall)
	if !ok || call.Prefix != "" || call.Name != "copy-of" || len(call.Args) != 1 {
		if len(predicates) != 0 {
			return nil, nil, streamPlanError("expected filters on a copied sequence")
		}

		return expr, nil, nil
	}

	copies := []streamCopyStep{{}}
	remaining := maxStreamWindow

	for _, pred := range predicates {
		current := &copies[len(copies)-1]

		compiler := streamPredicateCompiler{copied: true}

		filter, err := compiler.streamSelectionPredicate(inst, pred, xpath.DepthLimit(ctx, maximumDepth), true)
		if err != nil {
			return nil, nil, err
		}

		if compiler.window == 0 {
			current.before.filters = append(current.before.filters, filter)
			current.before.work += compiler.work

			continue
		}

		if compiler.window > remaining {
			return nil, nil, streamPlanError("combined copy window exceeds eight records")
		}

		remaining -= compiler.window
		current.window, current.keep, current.work = compiler.window, filter, compiler.work

		copies = append(copies, streamCopyStep{})
	}

	return call.Args[0], copies, nil
}

func streamFocusCall(inst document.Element, expr xpath.Expr, name string) bool {
	call, ok := expr.(xpath.FunctionCall)

	return ok && call.Name == name && len(call.Args) == 0 && streamPureFunction(inst, call)
}

// Rewrite the comparison in terms of the number of successors. Once
// distance exceeds every literal bound the result cannot change.
func streamTailFilter(inst document.Element, pred xpath.Expr, top bool) (int, streamPredicate) {
	if cmp, ok := pred.(xpath.BinaryExpr); ok {
		if streamFocusCall(inst, cmp.Left, "position") {
			return streamTailBounds(inst, cmp.Right, cmp.Op, true, true)
		}

		if streamFocusCall(inst, cmp.Right, "position") {
			return streamTailBounds(inst, cmp.Left, cmp.Op, false, true)
		}

		if streamDistance(inst, cmp.Left) {
			return streamTailBounds(inst, cmp.Right, cmp.Op, false, false)
		}

		if streamDistance(inst, cmp.Right) {
			return streamTailBounds(inst, cmp.Left, cmp.Op, true, false)
		}
	}

	// Bare numeric predicates select positions only at the top level.
	if top {
		if offset, ok := streamLastOffset(inst, pred); ok {
			return int(offset) + 1, streamComparePosition(xpath.TokenEq, false, offset, 0)
		}
	}

	return 0, nil
}

func streamDistance(inst document.Element, expr xpath.Expr) bool {
	minus, ok := expr.(xpath.BinaryExpr)

	return ok && minus.Op == xpath.TokenMinus && streamFocusCall(inst, minus.Left, "last") && streamFocusCall(inst, minus.Right, "position")
}

func streamLastOffset(inst document.Element, expr xpath.Expr) (int64, bool) {
	var offset int64
	if minus, ok := expr.(xpath.BinaryExpr); ok && minus.Op == xpath.TokenMinus {
		offset, ok = streamInteger(minus.Right)
		if !ok || offset < 0 || offset >= maxStreamWindow {
			return 0, false
		}

		expr = minus.Left
	}

	return offset, streamFocusCall(inst, expr, "last")
}

// position() op last()-N becomes N op distance. A range of end-relative
// positions therefore reverses both the comparison and the endpoints.
func streamTailBounds(inst document.Element, expr xpath.Expr, op xpath.TokenType, reverse, relative bool) (int, streamPredicate) {
	bound := func(e xpath.Expr) (int64, bool) {
		if relative {
			return streamLastOffset(inst, e)
		}

		n, ok := streamInteger(e)

		return n, ok && n >= 0 && n < maxStreamWindow
	}

	if interval, ok := expr.(xpath.RangeExpr); ok {
		start, first := bound(interval.Start)

		end, last := bound(interval.End)
		if !first || !last {
			return 0, nil
		}

		if relative {
			start, end = end, start
		}

		return int(max(start, end)) + 1, streamRangeComparison(op, reverse, start, end, 0)
	}

	target, ok := bound(expr)
	if !ok {
		return 0, nil
	}

	return int(target) + 1, streamComparePosition(op, reverse, target, 0)
}

func streamChildPath(ctx context.Context, inst document.Element, expr xpath.Expr) ([]streamSelectionStep, error) {
	path, ok := parsedStreamPath(expr)
	if !ok || !path.Absolute || len(path.Steps) == 0 {
		return nil, streamPlanError("selection must be an absolute path of child names")
	}

	steps := make([]streamSelectionStep, len(path.Steps))
	for i, step := range path.Steps {
		test, isName := step.NodeTest.(xdm.NameTest)
		if step.Axis != xpath.AxisChild || !isName || !xmlchar.IsValidNCName(test.Local) || test.Prefix == "*" {
			return nil, streamPlanError("selection must be an absolute path of child names")
		}

		selected := &steps[i]

		selected.name = document.Name{Local: test.Local, Space: test.URI}
		if test.Prefix != "" {
			uri, exists := inst.Namespace(test.Prefix)
			if !exists {
				return nil, streamPlanError("undefined prefix in child path")
			}

			selected.name.Space = uri
		}

		for _, expression := range step.Predicates {
			var compiler streamPredicateCompiler

			predicate, err := compiler.streamSelectionPredicate(inst, expression, xpath.DepthLimit(ctx, maximumDepth), true)
			if err != nil {
				return nil, err
			}

			selected.filters = append(selected.filters, predicate)
			selected.work += compiler.work
			selected.positional = selected.positional || compiler.positional
		}
	}

	return steps, nil
}

// All branches of one predicate share a focus and a single lookahead
// window. A subsequent predicate starts a new focus.
type streamPredicateCompiler struct {
	copied     bool
	positional bool
	work       int
	window     int
}

func (s *streamPredicateCompiler) tailPredicate(inst document.Element, expression xpath.Expr, top bool) streamPredicate {
	if !s.copied {
		return nil
	}

	width, keep := streamTailFilter(inst, expression, top)
	if keep == nil {
		return nil
	}

	s.window = max(s.window, width)

	return func(e streamCandidate) bool { return keep(streamCandidate{position: e.distance}) }
}

func (s *streamPredicateCompiler) streamSelectionPredicate(inst document.Element, expression xpath.Expr, depth int, top bool) (streamPredicate, error) {
	if depth <= 0 {
		return nil, ErrLimit
	}

	s.work++

	if keep := s.tailPredicate(inst, expression, top); keep != nil {
		return keep, nil
	}

	switch expr := expression.(type) {
	case xpath.LiteralExpr:
		if n, ok := streamInteger(expr); top && ok {
			s.positional = true
			return func(e streamCandidate) bool { return int64(e.position) == n }, nil
		}
	case xpath.BinaryExpr:
		if predicate := streamPositionComparison(inst, expr); predicate != nil {
			s.positional = true
			return predicate, nil
		}

		switch expr.Op {
		case xpath.TokenAnd, xpath.TokenOr:
			left, err := s.streamSelectionPredicate(inst, expr.Left, depth-1, false)
			if err != nil {
				return nil, err
			}

			right, err := s.streamSelectionPredicate(inst, expr.Right, depth-1, false)
			if err != nil {
				return nil, err
			}

			if expr.Op == xpath.TokenAnd {
				return func(e streamCandidate) bool { return left(e) && right(e) }, nil
			}

			return func(e streamCandidate) bool { return left(e) || right(e) }, nil
		case xpath.TokenEq, xpath.TokenEquals, xpath.TokenNe, xpath.TokenNotEquals:
			return streamAttributeComparison(inst, expr)
		}
	case xpath.FunctionCall:
		if len(expr.Args) != 1 || !streamPureFunction(inst, expr) {
			return nil, streamPlanError("unsupported streamed predicate function")
		}

		switch expr.Name {
		case "boolean":
			return s.streamSelectionPredicate(inst, expr.Args[0], depth-1, false)
		case "not":
			match, err := s.streamSelectionPredicate(inst, expr.Args[0], depth-1, false)
			if err != nil {
				return nil, err
			}

			return func(e streamCandidate) bool { return !match(e) }, nil
		// empty(false()) is false. Restrict these calls to node selections.
		case "empty":
			return streamAttributePresence(inst, expr.Args[0], false)
		case "exists":
			return streamAttributePresence(inst, expr.Args[0], true)
		}
	}

	return streamAttributePresence(inst, expression, true)
}

func streamInteger(expr xpath.Expr) (int64, bool) {
	lit, _ := expr.(xpath.LiteralExpr)

	value, ok := lit.Value.(*big.Int)
	if !ok || !value.IsInt64() {
		return 0, false
	}

	return value.Int64(), true
}

func streamPositionComparison(inst document.Element, expr xpath.BinaryExpr) streamPredicate {
	position, literal := expr.Left, expr.Right

	switch position.(type) {
	case xpath.LiteralExpr, xpath.RangeExpr:
		position, literal = literal, position
		return streamPositionTest(inst, position, literal, expr.Op, true)
	}

	return streamPositionTest(inst, position, literal, expr.Op, false)
}

func streamPositionTest(inst document.Element, position, literal xpath.Expr, op xpath.TokenType, reverse bool) streamPredicate {
	var divisor int64
	if mod, ok := position.(xpath.BinaryExpr); ok && mod.Op == xpath.TokenMod {
		divisor, ok = streamInteger(mod.Right)
		if !ok || divisor <= 0 {
			return nil
		}

		position = mod.Left
	}

	if !streamFocusCall(inst, position, "position") {
		return nil
	}

	if interval, ok := literal.(xpath.RangeExpr); ok {
		start, first := streamInteger(interval.Start)

		end, last := streamInteger(interval.End)
		if !first || !last {
			return nil
		}

		return streamRangeComparison(op, reverse, start, end, divisor)
	}

	target, ok := streamInteger(literal)
	if !ok {
		return nil
	}

	return streamComparePosition(op, reverse, target, divisor)
}

// A general comparison is existential, including !=. For an ordered
// comparison it suffices to check the extreme value at either endpoint.
func streamRangeComparison(op xpath.TokenType, reverse bool, start, end, divisor int64) streamPredicate {
	switch op {
	case xpath.TokenEquals, xpath.TokenNotEquals, xpath.TokenLess, xpath.TokenLessEq, xpath.TokenGreater, xpath.TokenGreaterEq:
	default:
		return nil
	}

	if start > end {
		return func(streamCandidate) bool { return false }
	}

	if op == xpath.TokenEquals {
		return func(e streamCandidate) bool {
			value := int64(e.position)
			if divisor != 0 {
				value %= divisor
			}

			return value >= start && value <= end
		}
	}

	low := streamComparePosition(op, reverse, start, divisor)
	high := streamComparePosition(op, reverse, end, divisor)

	return func(e streamCandidate) bool { return low(e) || high(e) }
}

func streamComparePosition(op xpath.TokenType, reverse bool, target, divisor int64) streamPredicate {
	var test func(int) bool

	switch op {
	case xpath.TokenEq, xpath.TokenEquals:
		test = func(n int) bool { return n == 0 }
	case xpath.TokenNe, xpath.TokenNotEquals:
		test = func(n int) bool { return n != 0 }
	case xpath.TokenLt, xpath.TokenLess:
		test = func(n int) bool { return n < 0 }
	case xpath.TokenLe, xpath.TokenLessEq:
		test = func(n int) bool { return n <= 0 }
	case xpath.TokenGt, xpath.TokenGreater:
		test = func(n int) bool { return n > 0 }
	case xpath.TokenGe, xpath.TokenGreaterEq:
		test = func(n int) bool { return n >= 0 }
	default:
		return nil
	}

	return func(e streamCandidate) bool {
		actual := int64(e.position)
		if divisor != 0 {
			actual %= divisor
		}

		order := cmp.Compare(actual, target)
		if reverse {
			order = -order
		}

		return test(order)
	}
}

func streamAttributePresence(inst document.Element, expression xpath.Expr, want bool) (streamPredicate, error) {
	name, err := streamPredicateAttribute(inst, expression)
	if err != nil {
		return nil, err
	}

	return func(e streamCandidate) bool {
		_, present := e.attribute(name)

		return present == want
	}, nil
}

func streamAttributeComparison(inst document.Element, expr xpath.BinaryExpr) (streamPredicate, error) {
	attr, literal := expr.Left, expr.Right
	if _, ok := attr.(xpath.LiteralExpr); ok {
		attr, literal = literal, attr
	}

	token, _ := literal.(xpath.LiteralExpr)

	value, ok := token.Value.(string)
	if !ok {
		return nil, streamPlanError("streamed attribute comparisons require a string literal")
	}

	name, err := streamPredicateAttribute(inst, attr)
	if err != nil {
		return nil, err
	}

	equal := expr.Op == xpath.TokenEq || expr.Op == xpath.TokenEquals

	return func(e streamCandidate) bool {
		got, present := e.attribute(name)
		// Neither general nor value inequality selects an absent attribute.
		return present && (got == value) == equal
	}, nil
}

func streamPredicateAttribute(inst document.Element, expression xpath.Expr) (document.Name, error) {
	path, ok := parsedStreamPath(expression)
	if !ok || path.Absolute || len(path.Steps) != 1 || path.Steps[0].Axis != xpath.AxisAttribute ||
		len(path.Steps[0].Predicates) != 0 || !streamSafeAttributes(inst, path.Steps) {
		return document.Name{}, streamPlanError("streamed predicates must test a single named attribute")
	}

	test, _ := path.Steps[0].NodeTest.(xdm.NameTest)

	name := document.Name{Local: test.Local, Space: test.URI}
	if test.Prefix != "" {
		var exists bool

		name.Space, exists = inst.Namespace(test.Prefix)
		if !exists {
			return document.Name{}, streamPlanError("undefined prefix in streamed attribute predicate")
		}
	}

	return name, nil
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

func selectsGroundedCopy(inst document.Element, copied bool) bool {
	expr, err := xpath.Parse(streamAttr(inst, "select"))
	if err != nil {
		return false
	}

	var eligible bool

	xpath.WalkExpr(expr, func(item xpath.Expr) bool {
		if _, ok := item.(xpath.ContextItemExpr); ok && copied {
			eligible = true
		}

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

// Keep the same explicit attribute-name subset for selection and rendering.
// XML context attributes and wildcard tests are outside this profile.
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
