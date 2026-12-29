package xslt

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/transform/xdm"
	"github.com/skarm/xmlsec/internal/transform/xpath"
	"github.com/skarm/xmlsec/transform/internal/schematypes"
)

// CheckStreamability applies static streamability rules to declarations in an
// already linked package. The ordinary stylesheet execution profile can use
// materialized evaluation without invoking this check (XSLT 3.0 §19.10).
func (ss *Stylesheet) CheckStreamability(ctx context.Context, optimize bool) error {
	checker := streamCheck{ctx: ctx, sheet: ss, optimize: optimize}
	checker.checkPackage(make(map[*Stylesheet]bool))

	return checker.failure()
}

type streamCheck struct {
	ctx      context.Context
	sheet    *Stylesheet
	err      error
	optimize bool
}

func (c *streamCheck) failure() error {
	if c.err != nil {
		return c.err
	}

	return c.ctx.Err()
}

func (c *streamCheck) checkPackage(seen map[*Stylesheet]bool) {
	if c.sheet == nil || seen[c.sheet] || c.failure() != nil {
		return
	}

	seen[c.sheet] = true
	if err := c.sheet.validateAccumulatorNames(c.sheet.accumulatorRefs, true); err != nil {
		c.err = err
		return
	}

	grounded := c.scope(xpath.StreamClass{Kinds: xpath.StreamAll}, "")

	for _, mode := range slices.Sorted(maps.Keys(c.sheet.modeDefs)) {
		def := c.sheet.modeDefs[mode]
		if !def.Streamable || def.OwnerPackage != nil && def.OwnerPackage != c.sheet {
			continue
		}

		modeName := mode
		if mode == modeDefault {
			modeName = ""
		}

		rules := append(slices.Clone(c.sheet.modeTemplates[modeName]), c.sheet.modeTemplates[modeAll]...)

		for _, rule := range rules {
			c.templateRule(rule, modeName)
		}
	}

	templates := slices.Clone(c.sheet.templates)

	for _, name := range slices.Sorted(maps.Keys(c.sheet.namedTemplates)) {
		templates = append(templates, c.sheet.namedTemplates[name])
	}

	checked := make(map[*template]bool)

	for _, rule := range templates {
		if checked[rule] || rule.OwnerPackage != nil && rule.OwnerPackage != c.sheet {
			continue
		}

		checked[rule] = true
		c.parameters(grounded, rule.Params)
		grounded.body(rule.Body)
	}

	for _, def := range c.sheet.globalVars {
		grounded.body(def.Body)
	}

	c.parameters(grounded, c.sheet.globalParams)

	for _, key := range sortedStreamFunctions(c.sheet.functions) {
		c.function(c.sheet.functions[key])
	}

	for _, name := range slices.Sorted(maps.Keys(c.sheet.attributeSets)) {
		c.attributeSet(c.sheet.attributeSets[name])
	}

	for _, name := range slices.Sorted(maps.Keys(c.sheet.accumulators)) {
		c.accumulator(c.sheet.accumulators[name])
	}

	for _, pkg := range c.sheet.usedPackages {
		sub := streamCheck{ctx: c.ctx, sheet: pkg, optimize: c.optimize}
		sub.checkPackage(seen)

		if err := sub.failure(); err != nil && c.err == nil {
			c.err = err
		}
	}
}

func sortedStreamFunctions(functions map[funcKey]*xslFunction) []funcKey {
	keys := slices.Collect(maps.Keys(functions))
	slices.SortFunc(keys, func(left, right funcKey) int {
		if left.Name != right.Name {
			lp, rp := left.Name.URI, right.Name.URI

			if lp == rp {
				lp, rp = left.Name.Name, right.Name.Name
			}

			if lp < rp {
				return -1
			}

			return 1
		}

		return left.Arity - right.Arity
	})

	return keys
}

func (c *streamCheck) scope(focus xpath.StreamClass, mode string) streamScope {
	return streamScope{check: c, mode: mode, xpath: xpath.StreamContext{
		Focus: focus, Group: xpath.StreamInvalid(), Function: func(name xpath.QualifiedName, arity int) (xpath.StreamFunctionDecl, bool) {
			f := c.sheet.functions[funcKey{Name: name, Arity: arity}]
			if f == nil {
				return xpath.StreamFunctionDecl{}, false
			}

			return xpath.StreamFunctionDecl{Category: f.Streamability, Params: f.paramTypes, Return: f.returnType}, true
		},
	}}
}

func (c *streamCheck) require(result xpath.StreamClass, posture xpath.StreamPosture, sweep xpath.StreamSweep, component, problem string) {
	if c.failure() != nil {
		return
	}

	if result.Sweep == xpath.StreamFreeRanging || !result.Unknown && (result.Posture != posture || result.Sweep > sweep) {
		c.err = staticError(errCodeXTSE3430, "%s: %s", component, problem)
	}
}

func (c *streamCheck) templateRule(rule *template, mode string) {
	if c.failure() != nil || rule.Match == nil || rule.OwnerPackage != nil && rule.OwnerPackage != c.sheet {
		return
	}

	label := fmt.Sprintf("template match=%q in streamable mode %q", rule.Match.source, mode)

	kind := streamPatternKinds(rule.Match)
	if rule.contextItemType != nil {
		kind &= xpath.StreamTypeKinds(rule.contextItemType.ItemTest)
	}

	scope := c.scope(xpath.StreamClass{Posture: xpath.StreamStriding, Kinds: kind}, mode)
	scope.pattern(rule.Match, label)

	for _, param := range rule.Params {
		value := scope.binding(param.Select, param.Body)
		typ := streamDeclaredType(param.As, param.TypeNamespaces)
		usage := streamBindingUsage(typ, param.As == "" && param.Select == nil)
		c.require(streamOperands(usage, value), xpath.StreamGrounded, xpath.StreamMotionless, label, "parameter default must be motionless")
		scope = scope.bind(param.Name, streamBindingClass(typ, value.Kinds))
	}

	result := scope.body(rule.Body)

	typ := streamDeclaredType(rule.As, rule.returnNamespaces)
	if typ != nil && xpath.StreamTypeUsage(typ) == xpath.StreamAbsorption {
		result = streamOperands(xpath.StreamAbsorption, result)
	}

	c.require(result, xpath.StreamGrounded, xpath.StreamConsuming, label, "sequence constructor must be grounded and single-pass")
}

func (c *streamCheck) parameters(scope streamScope, params []*param) {
	for _, p := range params {
		scope.body(p.Body)
	}
}

func streamDeclaredType(as string, ns map[string]string) *xdm.SequenceType {
	if as == "" {
		return nil
	}

	typ, err := xpath.ParseSequenceType(as)
	if err != nil {
		return nil
	}

	if atomic, ok := typ.ItemTest.(xdm.AtomicOrUnionType); ok && atomic.Prefix != "" {
		if uri, known := ns[atomic.Prefix]; known {
			typ.ItemTest = xdm.AtomicOrUnionType{Name: xdm.QAnnotation(uri, atomic.Name)}
		}
	}

	return &typ
}

func (c *streamCheck) function(f *xslFunction) {
	if c.failure() != nil || f.OwnerPackage != nil && f.OwnerPackage != c.sheet {
		return
	}

	scope := c.scope(xpath.StreamInvalid(), "")
	if f.Streamability == "" || f.Streamability == lexicon.StreamUnclassified || len(f.Params) == 0 {
		scope.body(f.Body)
		return
	}

	label := fmt.Sprintf("streamable function %s#%d", f.Name.Name, len(f.Params))

	binding := xpath.StreamClass{Posture: xpath.StreamStriding, Kinds: xpath.StreamAll}
	if f.Streamability == lexicon.StreamAscent {
		binding.Posture = xpath.StreamClimbing
	}

	first := streamDeclaredType(f.Params[0].As, f.Params[0].TypeNamespaces)
	if first != nil {
		binding.Kinds = xpath.StreamTypeKinds(first.ItemTest)
	}

	many := first == nil || first.Occurrence == xdm.OccurrenceOneOrMore || first.Occurrence == xdm.OccurrenceZeroOrMore
	if many && f.Streamability != lexicon.StreamAbsorbing && binding.Kinds&xpath.StreamNodes != 0 {
		c.err = staticError(errCodeXTSE3430, "%s: streaming parameter permits multiple nodes", label)
		return
	}

	if many {
		binding.Sweep = xpath.StreamConsuming
	}

	scope = scope.bind(f.Params[0].Name, binding)
	scope.hasStreamingParameter = binding.Kinds&xpath.StreamNodes != 0

	result := scope.body(f.Body)
	if f.returnType != nil && xpath.StreamTypeUsage(f.returnType) == xpath.StreamAbsorption {
		result = streamOperands(xpath.StreamAbsorption, result)
	}

	posture, sweep := xpath.StreamGrounded, xpath.StreamConsuming

	switch f.Streamability {
	case lexicon.StreamInspection:
		sweep = xpath.StreamMotionless
	case "filter":
		posture, sweep = xpath.StreamStriding, xpath.StreamMotionless
	case lexicon.StreamShallowDescent:
		posture = xpath.StreamStriding
	case lexicon.StreamDeepDescent:
		posture = xpath.StreamCrawling
	case lexicon.StreamAscent:
		sweep = xpath.StreamMotionless

		if result.Posture == xpath.StreamClimbing {
			posture = xpath.StreamClimbing
		}
	}

	c.require(result, posture, sweep, label, "body does not satisfy its streamability category")
}

func (c *streamCheck) attributeSet(set *attributeSetDef) {
	scope := c.scope(xpath.StreamClass{Kinds: xpath.StreamNodes}, "")
	if set.Streamable {
		scope.xpath.Focus.Posture = xpath.StreamStriding
	}

	result := scope.body(set.Attrs)
	if set.Streamable {
		c.require(result, xpath.StreamGrounded, xpath.StreamMotionless, "streamable attribute set "+set.Name, "attributes must be motionless")
	}
}

func (c *streamCheck) accumulator(def *accumulatorDef) {
	initial := c.scope(xpath.StreamInvalid(), "")

	initialResult := initial.binding(def.Initial, def.InitialBody)
	if !def.Streamable {
		for _, rule := range def.Rules {
			initial.body(rule.Body)
		}

		return
	}

	label := "streamable accumulator " + def.Name
	c.require(initialResult, xpath.StreamGrounded, xpath.StreamMotionless, label, "initial value must be grounded and motionless")

	for _, rule := range def.Rules {
		scope := c.scope(xpath.StreamClass{Posture: xpath.StreamStriding, Kinds: streamPatternKinds(rule.Match)}, "")
		scope.pattern(rule.Match, label)
		scope = scope.bind("value", streamBindingClass(def.Type, xpath.StreamAll))
		scope.xpath.AccumulatorAfter = rule.Phase == "end"
		body := scope.binding(rule.Select, rule.Body)
		typ := def.Type

		if typ != nil && xpath.StreamTypeUsage(typ) == xpath.StreamAbsorption {
			body = streamOperands(xpath.StreamAbsorption, body)
		}

		c.require(body, xpath.StreamGrounded, xpath.StreamMotionless, label, "rule must be grounded and motionless")
	}
}

type streamScope struct {
	check                 *streamCheck
	mode                  string
	xpath                 xpath.StreamContext
	hasStreamingParameter bool
}

func (s streamScope) focus(focus xpath.StreamClass) streamScope {
	s.xpath.Focus = focus.StreamFocus()
	if s.xpath.Group.Posture != xpath.StreamGrounded {
		s.xpath.Group = xpath.StreamInvalid()
	}

	return s
}

func (s streamScope) bind(lexical string, value xpath.StreamClass) streamScope {
	if strings.HasPrefix(lexical, "{") {
		lexical = "Q" + lexical
	}

	name := schematypes.ExpandedName(lexical)
	previous := s.xpath.Variable
	s.xpath.Variable = func(query xpath.QualifiedName) (xpath.StreamClass, bool) {
		if query.URI == name.Space && query.Name == name.Local {
			return value, true
		}

		if previous != nil {
			return previous(query)
		}

		return xpath.StreamClass{}, false
	}

	return s
}

func (s streamScope) expression(expr *xpath.Expression) xpath.StreamClass {
	s.xpath.Current = s.xpath.Focus

	return expr.ClassifyStream(s.xpath)
}

func (s streamScope) binding(expr *xpath.Expression, body []instruction) xpath.StreamClass {
	if expr != nil {
		return s.expression(expr)
	}

	return s.body(body)
}

func (s streamScope) body(instructions []instruction) xpath.StreamClass {
	ops := make([]xpath.StreamOperand, 0, len(instructions))
	for _, inst := range instructions {
		if s.check.failure() != nil {
			break
		}

		if binding, ok := inst.(*variableInst); ok {
			value := s.binding(binding.Select, binding.Body)
			typ := streamDeclaredType(binding.As, binding.TypeNamespaces)
			usage := streamBindingUsage(typ, binding.As == "" && binding.Select == nil)
			ops = append(ops, streamOperand(value, usage))
			s = s.bind(binding.Name, streamBindingClass(typ, value.Kinds))
			s.recordConsumption(ops)

			continue
		}

		ops = append(ops, streamOperand(s.instruction(inst), xpath.StreamTransmission))
		s.recordConsumption(ops)
	}

	return xpath.CombineStreamOperands(ops...)
}

func (s *streamScope) recordConsumption(ops []xpath.StreamOperand) {
	if s.xpath.AccumulatorAfter {
		return
	}

	last := ops[len(ops)-1]
	s.xpath.AccumulatorAfter = xpath.CombineStreamOperands(last).Sweep == xpath.StreamConsuming
}

func (s streamScope) avt(value *avt) xpath.StreamClass {
	if value == nil {
		return xpath.StreamClass{}
	}

	operands := make([]xpath.StreamOperand, 0, len(value.parts))
	for _, part := range value.parts {
		operands = append(operands, streamOperand(s.expression(part.expr), xpath.StreamAbsorption))
	}

	return xpath.CombineStreamOperands(operands...)
}

func (s streamScope) avts(values ...*avt) xpath.StreamClass {
	ops := make([]xpath.StreamOperand, 0, len(values))
	for _, value := range values {
		ops = append(ops, streamOperand(s.avt(value), xpath.StreamInspection))
	}

	return xpath.CombineStreamOperands(ops...)
}

func streamOperand(value xpath.StreamClass, usage xpath.StreamUsage) xpath.StreamOperand {
	return xpath.StreamOperand{Value: value, Usage: usage}
}

func streamOperands(usage xpath.StreamUsage, values ...xpath.StreamClass) xpath.StreamClass {
	ops := make([]xpath.StreamOperand, 0, len(values))
	for _, value := range values {
		ops = append(ops, streamOperand(value, usage))
	}

	return xpath.CombineStreamOperands(ops...)
}

func streamConstruct(kind xpath.StreamKinds, values ...xpath.StreamClass) xpath.StreamClass {
	result := streamOperands(xpath.StreamAbsorption, values...)
	if result.Sweep != xpath.StreamFreeRanging {
		result.Kinds = kind
	}

	return result
}

func streamBindingUsage(typ *xdm.SequenceType, wrapsDocument bool) xpath.StreamUsage {
	if wrapsDocument {
		return xpath.StreamAbsorption
	}

	return xpath.StreamTypeUsage(typ)
}

func streamBindingClass(typ *xdm.SequenceType, fallback xpath.StreamKinds) xpath.StreamClass {
	if typ == nil {
		return xpath.StreamClass{Kinds: fallback}
	}

	_, isMap := typ.ItemTest.(xdm.MapTest)

	return xpath.StreamClass{Kinds: xpath.StreamTypeKinds(typ.ItemTest), Map: isMap}
}

func streamBindingKinds(as string, ns map[string]string, fallback xpath.StreamKinds) xpath.StreamKinds {
	if typ := streamDeclaredType(as, ns); typ != nil {
		return xpath.StreamTypeKinds(typ.ItemTest)
	}

	return fallback
}
