// Derived from lestrrat-go/helium at 7362c0a70122a757780f4d0b545a9b370dead6ab.
// Copyright (c) 2015 lestrrat. MIT License; see licenses/MIT-helium.txt at the repository root.

package xslt

import (
	"context"
	"fmt"

	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/transform/xdm"
	"github.com/skarm/xmlsec/internal/transform/xpath"
	"github.com/skarm/xmlsec/internal/tree"
)

// maxRecursionDepth is the fallback ceiling for nested template, function and
// attribute-set execution, and for the HTML serializer namespace stack.
// An active XPath depth budget replaces this fallback through DepthLimit.
const maxRecursionDepth = 2000

// conflictCandidateResult classifies one candidate template probed by
// hasConflictingMatchIn against the current best match.
type conflictCandidateResult int

const (
	conflictCandidateNone  conflictCandidateResult = iota // not a conflict; keep scanning
	conflictCandidateFound                                // a genuine conflicting match
	// conflictCandidateStop means precedence/priority dropped below best's:
	// templates are sorted, so no later candidate can conflict either.
	conflictCandidateStop
)

func (ec *execContext) applyTemplates(ctx context.Context, node xdm.Node, mode string, params map[string]xdm.Sequence) error {
	return ec.applyTemplatesWithTail(ctx, node, mode, params, nil)
}

func (ec *execContext) applyTemplatesWithTail(ctx context.Context, node xdm.Node, mode string, params map[string]xdm.Sequence, tail *tailTemplateRule) error {
	if ec.transformConfig != nil && node == ec.sourceDoc {
		if plan := ec.transformConfig.principalStream; plan != nil && plan.whole && !plan.started {
			return ec.executePrincipalDocumentMode(ctx, plan, node, mode, params)
		}
	}

	initialCall := ec.initialTemplateCall
	ec.initialTemplateCall = false

	if normalizeNode(node) == nil {
		return nil
	}

	limit := xpath.DepthLimit(ctx, maxRecursionDepth)

	mode, restoreMode := ec.pushMode(mode)
	defer restoreMode()

	sameMode := tail != nil && mode == tail.mode && ec.currentModePackage == tail.modePackage
	if !sameMode {
		if ec.depth >= limit {
			return xpath.ErrRecursionLimit
		}

		ec.depth++
		defer func() { ec.depth-- }()
	}

	if ec.streamRecordDispatch != nil && !ec.streamRecordModeUsesLocalPatterns(mode) {
		return ErrSourceStreamingUnavailable
	}

	tmpl, err := ec.selectNodeTemplate(ctx, node, mode)
	if err != nil {
		return err
	}

	if ec.streamRecordDispatch != nil && tmpl != nil && !ec.streamRecordCanRunRule(tmpl, mode) {
		return ErrSourceStreamingUnavailable
	}

	if sameMode {
		// Matching still happens with the caller's focus and mode. Only a
		// return to the same rule can reuse its frame after that focus closes.
		if tmpl == tail.target {
			tail.node, tail.parameters, tail.tunnel = node, params, ec.tunnelParams

			return nil
		}

		if ec.depth >= limit {
			return xpath.ErrRecursionLimit
		}

		ec.depth++
		defer func() { ec.depth-- }()
	}

	if tmpl == nil {
		return ec.applyBuiltinRules(ctx, node, mode, params)
	}

	if err := ec.checkStreamedTemplate(node, mode, tmpl); err != nil {
		return err
	}

	if initialCall {
		if err := ec.checkInitialTemplateParameters(tmpl); err != nil {
			return err
		}
	}

	return ec.executeTemplate(ctx, tmpl, node, mode, params)
}

func (ec *execContext) checkStreamedTemplate(node xdm.Node, mode string, tmpl *template) error {
	stream := ec.documentStream
	if !stream.owns(node) || stream.independentTunnel.plan != nil && stream.independentTunnel.plan.rule == tmpl {
		return nil
	}

	plan := streamEnvelopePlan{
		document: node.Type() == xdm.DocumentNode, validated: stream.validation != nil,
		resultDocuments: ec.canDispatchStreamedResultDocuments(),
		argArithmetic:   stream.sourceDocument && !ec.nonRollbackTry,
	}
	if stream.packageEntry && node == stream.document && ec.activeModePackage() != ec.stylesheet {
		def := ec.lookupModeDef(mode)
		if def == nil || !def.Streamable {
			return ErrSourceStreamingUnavailable
		}

		stream.mode = mode
		stream.packageEntry = false
	}

	if !stream.packageEntry && !(stream.accum != nil && accumulatorBody(tmpl.Body, false)) && !ec.streamEnvelopeTemplate(ec.effectiveStylesheet(), tmpl, plan) {
		return ErrSourceStreamingUnavailable
	}

	return nil
}

func (ec *execContext) selectNodeTemplate(ctx context.Context, node xdm.Node, mode string) (*template, error) {
	// XTTE3100: typed="yes" mode rejects untyped nodes
	// XTTE3110: typed="no" mode rejects typed nodes
	if md := ec.lookupModeDef(mode); md != nil && (node.Type() == xdm.ElementNode || node.Type() == xdm.AttributeNode) {
		switch md.Typed {
		case lexicon.ValueYes, lexicon.ValueTrue, booleanDigitTrue, validationStrict, validationLax:
			if !ec.nodeIsTyped(node) {
				return nil, dynamicError(errCodeXTTE3100,
					"mode %q has typed=%q but node is untyped", mode, md.Typed)
			}
		case lexicon.ValueNo, lexicon.ValueFalse, booleanDigitFalse:
			if ec.nodeIsTyped(node) {
				return nil, dynamicError(errCodeXTTE3110,
					"mode %q has typed=%q but node is typed", mode, md.Typed)
			}
		}
	}

	return ec.findBestTemplate(ctx, node, mode)
}

// lookupModeDef returns the modeDef for the given mode name.
// Handles the mismatch where templates use "" for the unnamed mode
// but mode definitions are stored under "#default".
func (ec *execContext) lookupModeDef(mode string) *modeDef {
	modeDefs := ec.effectiveModeDefs()
	if md := modeDefs[mode]; md != nil {
		return md
	}

	if mode == "" {
		return modeDefs[modeDefault]
	}

	return nil
}

// nodeIsTyped identifies a typed element or attribute in the current view.
func (ec *execContext) nodeIsTyped(node xdm.Node) bool {
	annotation := ec.typeAnnotations[node]

	return annotation != "" && annotation != xdm.TypeUntyped && annotation != xdm.TypeUntypedAtomic
}

// findBestTemplate finds the highest-priority matching template for a node.
// Returns XTDE0540 when on-multiple-match="fail" and two templates match
// with equal priority and import precedence.
func (ec *execContext) findBestTemplate(ctx context.Context, node xdm.Node, mode string) (*template, error) {
	// Set currentNode to the candidate so current() works in pattern predicates
	savedCurrent := ec.currentNode

	ec.currentNode = node
	defer func() { ec.currentNode = savedCurrent }()

	best := ec.findFirstMatch(ctx, ec.activeModePackage().modeTemplates[mode], ec.activeModePackage().modeIndex[mode], node)

	// Also check #all mode templates that might not be registered in this mode
	if best == nil && ec.patternMatchErr == nil && mode != modeAll {
		best = ec.findFirstMatch(ctx, ec.activeModePackage().modeTemplates[modeAll], ec.activeModePackage().modeIndex[modeAll], node)
	}

	if err := ec.takePatternError(); err != nil {
		return nil, err
	}

	warnings := ec.modeWarnings(mode)
	if best == nil {
		if warnings != nil && warnings.WarnNoMatch.enabled {
			ec.onWarning(fmt.Sprintf("No user-defined template matches a node in mode %q", mode))
		}

		return nil, nil //nolint:nilnil // No matching template is an ordinary lookup miss.
	}

	fail := ec.onMultipleMatchFail(mode)
	warn := warnings != nil && warnings.WarnMultipleMatch.enabled

	if fail || warn {
		conflict := ec.hasConflictingMatch(ctx, node, mode, best)
		if err := ec.takePatternError(); err != nil {
			return nil, err
		}

		if conflict {
			if warn {
				ec.onWarning(fmt.Sprintf("Ambiguous rule match for a node in mode %q", mode))
			}

			if fail {
				return nil, dynamicError(errCodeXTDE0540,
					"ambiguous rule match for node %v in mode %q (on-multiple-match=fail)",
					node, mode)
			}
		}
	}

	return best, nil
}

func (ec *execContext) modeWarnings(mode string) *modeDef {
	if ec.onWarning == nil {
		return nil
	}

	return ec.lookupModeDef(mode)
}

// findFirstMatch returns the first template in the list that matches the
// node. idx is ec.activeModePackage().modeIndex for the same mode templates was drawn
// from; when non-nil the scan visits only the positions the dispatch index
// cannot rule out (dispatch_index.go candidates), in the same ascending order
// a plain scan would find them in. idx == nil (a mode list below
// templateIndexThreshold, or one Compile never indexed) falls back to
// scanning every template.
//
// Every probe in this scan targets the SAME node, so the node-scoped
// execContext fields that matchPattern would otherwise save and restore on
// every call (contextNode, currentNode, contextItem, inPatternMatch,
// regexGroups) are set once here instead, and each template is tested via
// matchPatternProbe, which only handles the fields that vary per pattern.
func (ec *execContext) findFirstMatch(ctx context.Context, templates []*template, idx *templateIndex, node xdm.Node) *template {
	if len(templates) == 0 {
		return nil
	}

	savedGroups := ec.regexGroups
	savedContext := ec.contextNode
	savedCurrent := ec.currentNode
	savedItem := ec.contextItem
	savedInPattern := ec.inPatternMatch
	ec.regexGroups = nil
	ec.contextNode = node
	ec.currentNode = node
	ec.contextItem = nil

	ec.inPatternMatch = true
	defer func() {
		ec.regexGroups = savedGroups
		ec.contextNode = savedContext
		ec.currentNode = savedCurrent
		ec.contextItem = savedItem
		ec.inPatternMatch = savedInPattern
	}()

	// A schema-element pattern also admits substitution group members,
	// so an index by the literal name cannot rule out these candidates.
	if idx != nil && !ec.usesSchemaPatterns() {
		cur := candidates(idx, node)
		for {
			pos, ok := cur.next()
			if !ok {
				return nil
			}

			tmpl := templates[pos]
			if ec.matchTemplatePattern(ctx, tmpl, node, true) {
				return tmpl
			}
		}
	}

	for _, tmpl := range templates {
		if ec.matchTemplatePattern(ctx, tmpl, node, true) {
			return tmpl
		}
	}

	return nil
}

// onMultipleMatchFail returns true when the effective on-multiple-match for
// the given mode is "fail".
func (ec *execContext) onMultipleMatchFail(mode string) bool {
	modeDefs := ec.effectiveModeDefs()
	if md := modeDefs[mode]; md != nil && md.OnMultipleMatch != "" {
		return md.OnMultipleMatch == onNoMatchFail
	}
	// The unnamed default mode is stored as "#default" but referenced as ""
	if mode == "" {
		if md := modeDefs[modeDefault]; md != nil && md.OnMultipleMatch != "" {
			return md.OnMultipleMatch == onNoMatchFail
		}
	}
	// Fall back to transform-time override (e.g. from W3C test dependency)
	if ec.transformConfig != nil && ec.transformConfig.onMultipleMatch != "" {
		return ec.transformConfig.onMultipleMatch == onNoMatchFail
	}

	return false
}

// hasConflictingMatch checks whether there is another template (besides best)
// that matches the same node with equal import precedence and priority.
func (ec *execContext) hasConflictingMatch(ctx context.Context, node xdm.Node, mode string, best *template) bool {
	if ec.hasConflictingMatchIn(ctx, ec.activeModePackage().modeTemplates[mode], ec.activeModePackage().modeIndex[mode], node, best) {
		return true
	}

	if mode != modeAll {
		return ec.hasConflictingMatchIn(ctx, ec.activeModePackage().modeTemplates[modeAll], ec.activeModePackage().modeIndex[modeAll], node, best)
	}

	return false
}

// hasConflictingMatchIn scans one mode-template list for a template
// conflicting with best. idx is that same mode's dispatch index (nil falls
// back to a plain scan). The index's candidate positions are a subsequence of
// the sorted list that preserves scan order, so classifyConflictCandidate's
// precedence/priority early-break stays sound over it: every position the
// index skips is one signatureAdmits ruled out, which — by
// TestDispatchIndexSignatureSoundness — cannot match the node at all, so it
// cannot be the conflict this check is looking for.
func (ec *execContext) hasConflictingMatchIn(ctx context.Context, templates []*template, idx *templateIndex, node xdm.Node, best *template) bool {
	if len(templates) == 0 {
		return false
	}

	savedGroups := ec.regexGroups
	savedContext := ec.contextNode
	savedCurrent := ec.currentNode
	savedItem := ec.contextItem
	savedInPattern := ec.inPatternMatch
	ec.regexGroups = nil
	ec.contextNode = node
	ec.currentNode = node
	ec.contextItem = nil

	ec.inPatternMatch = true
	defer func() {
		ec.regexGroups = savedGroups
		ec.contextNode = savedContext
		ec.currentNode = savedCurrent
		ec.contextItem = savedItem
		ec.inPatternMatch = savedInPattern
	}()

	if idx != nil && !ec.usesSchemaPatterns() {
		cur := candidates(idx, node)
		for {
			pos, ok := cur.next()
			if !ok {
				return false
			}

			switch classifyConflictCandidate(ctx, ec, templates[pos], best, node) {
			case conflictCandidateFound:
				return true
			case conflictCandidateStop:
				return false
			case conflictCandidateNone:
			}
		}
	}

	for _, tmpl := range templates {
		switch classifyConflictCandidate(ctx, ec, tmpl, best, node) {
		case conflictCandidateFound:
			return true
		case conflictCandidateStop:
			return false
		case conflictCandidateNone:
		}
	}

	return false
}

// findAtomicTemplate finds a template matching an atomic value.
// XSLT 3.0 patterns like ".[. instance of xs:integer]" can match atomic items.
func (ec *execContext) findAtomicTemplate(ctx context.Context, item xdm.Item, mode string) (*template, error) {
	var best *template

	templates := ec.activeModePackage().modeTemplates[mode]
	for _, tmpl := range templates {
		if tmpl.Match != nil && ec.matchAtomicTemplate(ctx, tmpl, item) {
			best = tmpl
			break
		}
	}

	if best == nil && ec.patternMatchErr == nil && mode != modeAll {
		for _, tmpl := range ec.activeModePackage().modeTemplates[modeAll] {
			if tmpl.Match != nil && ec.matchAtomicTemplate(ctx, tmpl, item) {
				best = tmpl
				break
			}
		}
	}

	if err := ec.takePatternError(); err != nil {
		return nil, err
	}

	warnings := ec.modeWarnings(mode)
	if best == nil {
		if warnings != nil && warnings.WarnNoMatch.enabled {
			ec.onWarning(fmt.Sprintf("No user-defined template matches a non-node item in mode %q", mode))
		}

		return nil, nil //nolint:nilnil // No matching template is an ordinary lookup miss.
	}

	fail := ec.onMultipleMatchFail(mode)
	warn := warnings != nil && warnings.WarnMultipleMatch.enabled

	if fail || warn {
		conflict := ec.hasConflictingAtomicMatch(ctx, item, mode, best)
		if err := ec.takePatternError(); err != nil {
			return nil, err
		}

		if conflict {
			if warn {
				ec.onWarning(fmt.Sprintf("Ambiguous rule match for a non-node item in mode %q", mode))
			}

			if fail {
				return nil, dynamicError(errCodeXTDE0540,
					"ambiguous rule match for atomic item in mode %q (on-multiple-match=fail)", mode)
			}
		}
	}

	return best, nil
}

// hasConflictingAtomicMatch checks whether there is another template (besides best)
// that matches the same atomic item with equal import precedence and priority.
func (ec *execContext) hasConflictingAtomicMatch(ctx context.Context, item xdm.Item, mode string, best *template) bool {
	check := func(templates []*template) bool {
		for _, tmpl := range templates {
			if tmpl == best {
				continue
			}

			if tmpl.ImportPrec < best.ImportPrec {
				return false
			}

			if tmpl.ImportPrec == best.ImportPrec && tmpl.Priority < best.Priority {
				return false
			}
			// Split union pattern branches share a non-zero splitOriginID; they
			// originate from the same rule and must not self-conflict.
			if tmpl.splitOriginID != nil && tmpl.splitOriginID == best.splitOriginID {
				continue
			}

			if tmpl.Match != nil && ec.matchAtomicTemplate(ctx, tmpl, item) {
				return true
			}
		}

		return false
	}
	if check(ec.activeModePackage().modeTemplates[mode]) {
		return true
	}

	if mode != modeAll {
		return check(ec.activeModePackage().modeTemplates[modeAll])
	}

	return false
}

func (ec *execContext) matchTemplatePattern(ctx context.Context, tmpl *template, node xdm.Node, probe bool) bool {
	if tmpl.Match == nil || ec.patternMatchErr != nil {
		return false
	}

	defer ec.pushPackage(tmpl.OwnerPackage)()

	typed := ec.usesSchemaPatterns()
	if probe {
		return tmpl.Match.matchPatternProbe(ctx, ec, node, typed)
	}

	return tmpl.Match.matchPattern(ctx, ec, node, typed)
}

func (ec *execContext) matchAtomicTemplate(ctx context.Context, tmpl *template, item xdm.Item) bool {
	if ec.patternMatchErr != nil {
		return false
	}
	defer ec.pushPackage(tmpl.OwnerPackage)()

	p := tmpl.Match
	defer p.pushStaticContext(ec).apply(ec)

	savedInPattern := ec.inPatternMatch

	ec.inPatternMatch = true
	defer func() { ec.inPatternMatch = savedInPattern }()

	for _, alt := range p.Alternatives {
		// variable reference patterns (e.g., match="$var") only match nodes,
		// never atomic items per XSLT 3.0 §5.5.3.
		if _, isVar := alt.expr.(xpath.VariableExpr); isVar {
			continue
		}

		compiled := alt.compiled
		if compiled == nil {
			var compErr error

			compiled, compErr = xpath.NewCompiler().CompileExpr(alt.expr)
			if compErr != nil {
				continue
			}
		}
		// Evaluate the pattern as a boolean predicate with the item as context.
		// A backwards-compatible pattern evaluates in XPath 1.0 compatibility mode.
		peval := ec.xpathEvaluator(ctx).ContextItem(item)
		if p.compat {
			peval = peval.XPath10Compat()
		}

		result, err := peval.Evaluate(ec.xpathContext(ctx), compiled, nil)
		if err != nil {
			if ec.recordPatternError(ctx, err) {
				return false
			}

			continue
		}
		// The pattern ".[. instance of xs:integer]" evaluates to the item
		// itself when matched, or empty when not. Check non-empty.
		if result.Sequence() != nil && xdm.SequenceLen(result.Sequence()) > 0 {
			return true
		}
	}

	return false
}

// withAbsentTemplateFocus applies xsl:context-item use="absent" to the
// parameters and body without losing the template's lexical context.
func (ec *execContext) withAbsentTemplateFocus() func() {
	node, current, item := ec.contextNode, ec.currentNode, ec.contextItem
	pos, size := ec.position, ec.size
	ec.contextNode, ec.currentNode, ec.contextItem = nil, nil, nil
	ec.position, ec.size = 0, 0
	restoreRule := ec.withoutTemplateRule()

	return func() {
		restoreRule()

		ec.contextNode, ec.currentNode, ec.contextItem = node, current, item
		ec.position, ec.size = pos, size
	}
}

func (ec *execContext) executeAtomicTemplate(ctx context.Context, tmpl *template, item xdm.Item, mode string, paramOverrides ...map[string]xdm.Sequence) error {
	defer ec.pushDeclarationBaseURI(tmpl.BaseURI)()
	defer ec.withDeclaredStreamability(ec.modeDeclaredStreamable(mode))()

	defer ec.pushPackage(tmpl.OwnerPackage)()

	savedContext := ec.contextNode
	savedCurrent := ec.currentNode
	savedMode := ec.currentMode
	savedItem := ec.contextItem
	ec.contextItem = item
	ec.contextNode = nil
	ec.currentNode = nil
	ec.currentMode = mode

	defer ec.withTemplateRule(tmpl)()
	defer func() {
		ec.contextNode = savedContext
		ec.currentNode = savedCurrent
		ec.currentMode = savedMode
		ec.contextItem = savedItem
	}()

	ec.pushVarScope()
	defer ec.popVarScope()

	if tmpl.ContextItemUse == ctxItemAbsent {
		defer ec.withAbsentTemplateFocus()()
	}

	if err := ec.checkContextItemType(tmpl); err != nil {
		return err
	}

	// Collect param overrides supplied by the caller (via xsl:with-param).
	var po map[string]xdm.Sequence
	if len(paramOverrides) > 0 {
		po = paramOverrides[0]
	}

	if err := ec.bindTemplateParams(ctx, tmpl.Params, po, func(p *param) (xdm.Sequence, error) {
		return ec.atomicTemplateParamDefault(ctx, p, ec.contextItem)
	}); err != nil {
		return err
	}

	if tmpl.As != "" {
		return ec.executeTemplateBodyWithAs(ctx, tmpl)
	}

	return ec.executeSequenceConstructor(ctx, tmpl.Body)
}

func (ec *execContext) executeTemplate(ctx context.Context, tmpl *template, node xdm.Node, mode string, params map[string]xdm.Sequence) error {
	restoreCopy, err := ec.withStreamRecordCopy(tmpl, node, mode)
	if err != nil {
		return err
	}

	defer restoreCopy()

	if tmpl.Match == nil || tmpl.As != "" || tmpl.OriginalTemplate != nil || ec.currentModePackage == nil {
		return ec.executeNodeTemplateBody(ctx, tmpl, node, mode, tmpl.Body, params)
	}

	return ec.executeTemplateRuleCalls(ctx, tmpl, node, mode, params)
}

func (ec *execContext) executeNodeTemplateBody(ctx context.Context, tmpl *template, node xdm.Node, mode string, body []instruction, params map[string]xdm.Sequence) error {
	defer ec.withDeclaredStreamability(ec.modeDeclaredStreamable(mode))()

	// The static base belongs to the rule and its instructions.
	defer ec.pushDeclarationBaseURI(tmpl.BaseURI)()

	if tmpl.Visibility == visAbstract {
		return dynamicError(errCodeXTDE3052, "abstract template %q was invoked without an implementation", tmpl.Name)
	}

	// If the template belongs to a package, switch function scope
	// so package-private functions are visible.
	savedFnsNS := ec.cachedFnsNS
	savedPackage := ec.currentPackage
	// Component bodies retain the scope of the package that declares them,
	// including overriding match rules without a named original.
	if tmpl.OwnerPackage != ec.currentPackage {
		ec.cachedFnsNS = nil
		ec.currentPackage = tmpl.OwnerPackage
	}

	defer func() {
		ec.cachedFnsNS = savedFnsNS
		ec.currentPackage = savedPackage
	}()

	// Save and restore context
	savedCurrent := ec.currentNode
	savedContext := ec.contextNode
	savedItem := ec.contextItem
	savedMode := ec.currentMode
	savedPos := ec.position
	savedSize := ec.size
	savedTunnel := ec.tunnelParams
	savedXPathDefaultNS := ec.xpathDefaultNS
	savedHasXPathDefaultNS := ec.hasXPathDefaultNS
	savedDefaultCollation := ec.defaultCollation
	// Track overriding template for xsl:original support
	savedOverridingTemplate := ec.overridingTemplate
	if tmpl.OriginalTemplate != nil {
		ec.overridingTemplate = tmpl
	}
	defer func() {
		ec.currentNode = savedCurrent
		ec.contextNode = savedContext
		ec.contextItem = savedItem
		ec.currentMode = savedMode
		ec.overridingTemplate = savedOverridingTemplate
		ec.xpathDefaultNS = savedXPathDefaultNS
		ec.hasXPathDefaultNS = savedHasXPathDefaultNS
		ec.defaultCollation = savedDefaultCollation
		ec.position = savedPos
		ec.size = savedSize
		ec.tunnelParams = savedTunnel
	}()

	ec.currentNode = node
	ec.contextNode = node
	ec.currentMode = mode

	defer ec.withTemplateRule(tmpl)()

	ec.xpathDefaultNS = tmpl.XPathDefaultNS

	ec.hasXPathDefaultNS = tmpl.XPathDefaultNS != ""
	if tmpl.DefaultCollation != "" {
		ec.defaultCollation = tmpl.DefaultCollation
	}
	// When entering a template with a node context, clear the atomic context
	// item so that next-match and other instructions use the node context,
	// and never a stale atomic value (e.g., from xsl:analyze-string).
	if node != nil {
		ec.contextItem = nil
	}
	// xsl:context-item use="absent": make the context item absent within the template body
	if tmpl.ContextItemUse == ctxItemAbsent {
		defer ec.withAbsentTemplateFocus()()
	}
	// XTTE0590: check context-item type constraint
	if err := ec.checkContextItemType(tmpl); err != nil {
		return err
	}

	// Template bodies have their own lexical scope. Caller locals are
	// evaluated when constructing arguments and cannot shadow globals here.
	savedVars := ec.localVars
	ec.localVars = nil

	ec.pushVarScope()
	defer func() {
		ec.popVarScope()
		ec.localVars = savedVars
	}()

	if err := ec.bindTemplateParams(ctx, tmpl.Params, params, func(p *param) (xdm.Sequence, error) {
		return ec.nodeTemplateParamDefault(ctx, p, ec.contextNode)
	}); err != nil {
		return err
	}

	if tmpl.As != "" {
		// template has return type constraint — capture output and validate
		return ec.executeTemplateBodyWithAs(ctx, tmpl)
	}

	return ec.executeSequenceConstructor(ctx, body)
}

func (ec *execContext) bindTemplateParams(ctx context.Context, params []*param, overrides map[string]xdm.Sequence, defaultValue func(*param) (xdm.Sequence, error)) error {
	for _, p := range params {
		val, fromCaller := ec.callerTemplateParam(p, overrides)
		if !fromCaller {
			if err := ec.missingTemplateParam(p); err != nil {
				return err
			}

			var err error

			val, err = defaultValue(p)
			if err != nil {
				return err
			}
		}

		checked, err := ec.checkTemplateParam(ctx, p, val, fromCaller)
		if err != nil {
			return err
		}

		ec.setVar(p.Name, checked)
	}

	return nil
}

func (ec *execContext) callerTemplateParam(p *param, overrides map[string]xdm.Sequence) (xdm.Sequence, bool) {
	if p.Tunnel {
		value, ok := ec.tunnelParams[p.Name]
		return value, ok
	}

	value, ok := overrides[p.Name]

	return value, ok
}

func (ec *execContext) checkTemplateParam(ctx context.Context, p *param, val xdm.Sequence, fromCaller bool) (xdm.Sequence, error) {
	if p.As == "" {
		return val, nil
	}

	code := ec.parameterDefaultErrorCode()
	if fromCaller {
		code = errCodeXTTE0590
	}

	savedNS, savedDefault, savedHas := ec.nsOverride, ec.xpathDefaultNS, ec.hasXPathDefaultNS

	ec.nsOverride, ec.xpathDefaultNS, ec.hasXPathDefaultNS = p.TypeNamespaces, p.XPathDefaultNS, p.HasXPathDefaultNS
	defer func() { ec.nsOverride, ec.xpathDefaultNS, ec.hasXPathDefaultNS = savedNS, savedDefault, savedHas }()

	return checkSequenceType(ctx, val, parseSequenceType(p.As), code, "param $"+p.Name, ec)
}

func (ec *execContext) parameterDefaultErrorCode() string {
	const (
		errCodeXTTE0600 = "XTTE0600"
	)

	if ec.stylesheet.processorLanguage() == processorXSLT20 {
		return errCodeXTTE0600
	}

	return errCodeXTTE0590
}

func (ec *execContext) missingTemplateParam(p *param) error {
	if !p.Required && !p.implicitlyMandatory() {
		return nil
	}

	code := errCodeXTDE0700
	if !p.Required && ec.stylesheet.processorLanguage() == processorXSLT20 {
		code = errCodeXTDE0610
	}

	return dynamicError(code, "required template parameter $%s was not supplied", p.Name)
}

func (ec *execContext) atomicTemplateParamDefault(ctx context.Context, p *param, item xdm.Item) (xdm.Sequence, error) {
	if p.Select != nil {
		result, err := ec.withCompat(ec.xpathEvaluator(ctx).ContextItem(item), p.Select).Evaluate(ec.xpathContext(ctx), p.Select, nil)
		if err != nil {
			return nil, err
		}

		return result.Sequence(), nil
	}

	return ec.templateParamBody(ctx, p)
}

func (ec *execContext) nodeTemplateParamDefault(ctx context.Context, p *param, node xdm.Node) (xdm.Sequence, error) {
	if p.Select != nil {
		result, err := ec.evalXPath(ctx, p.Select, node)
		if err != nil {
			return nil, err
		}

		return result.Sequence(), nil
	}

	return ec.templateParamBody(ctx, p)
}

func (ec *execContext) templateParamBody(ctx context.Context, p *param) (xdm.Sequence, error) {
	if len(p.Body) == 0 {
		if p.As == "" {
			return xdm.SingleString(""), nil
		}

		return xdm.EmptySequence(), nil
	}

	ec.temporaryOutputDepth++

	var (
		val xdm.Sequence
		err error
	)
	if p.As != "" {
		val, err = ec.evaluateBodyAsSequence(ctx, p.Body)
	} else {
		val, err = ec.evaluateBodyAsDocument(ctx, p.Body)
	}

	ec.temporaryOutputDepth--

	return val, err
}

// executeTemplateBodyWithAs runs the template body in capture mode,
// checks the result against the declared as type, then writes the
// validated items to the real output.
func (ec *execContext) executeTemplateBodyWithAs(ctx context.Context, tmpl *template) error {
	seq, err := ec.evaluateBodyAsSequence(ctx, tmpl.Body)
	if err != nil {
		return err
	}

	// Strip DOE marker PIs from the captured sequence before type checking.
	// DOE PIs are internal serialization markers that should be transparent
	// to the XSLT type system. Track which text node indices had DOE markers
	// so we can re-insert them when writing to the result tree.
	stripped, doeTextIndices := stripDOEMarkers(seq)

	st := parseSequenceType(tmpl.As)

	savedNS, savedDefault, savedHas := ec.nsOverride, ec.xpathDefaultNS, ec.hasXPathDefaultNS
	ec.nsOverride, ec.xpathDefaultNS, ec.hasXPathDefaultNS = tmpl.returnNamespaces, tmpl.returnDefaultNS, tmpl.hasReturnDefaultNS
	checked, err := checkSequenceType(ctx, stripped, st, errCodeXTTE0505, nameTemplate, ec)
	ec.nsOverride, ec.xpathDefaultNS, ec.hasXPathDefaultNS = savedNS, savedDefault, savedHas

	if err != nil {
		return err
	}

	// Capture the raw typed sequence when writing to the primary output
	// (outputStack depth == 1). This preserves atomic type information
	// that would otherwise be lost during serialization to text nodes.
	if len(ec.outputStack) == 1 {
		ec.rawResultSequence = checked
	}

	// Write the validated items to the real output.
	// When the output is in capture mode (e.g., inside key body or
	// variable evaluation), preserve atomic values directly so that
	// their XSD type is retained for typed comparisons.
	out := ec.currentOutput()

	// In a document-constructor frame at the document node, capture the whole
	// typed result as one ordered unit (behind a placeholder) so it keeps
	// document order with literal result elements; otherwise the nodes would
	// go to the DOM while atomics buffered to pendingItems, splitting the
	// stream and losing interleaving order.
	if out.captureItems && out.documentConstructor && out.current == out.doc {
		if xdm.SequenceLen(checked) > 0 {
			out.captureSequenceItems(xdm.Materialize(checked))
		}

		return nil
	}

	flattenArrays := tmpl.Name != "" && ec.stylesheet.processorLanguage() >= processorXSLT30 &&
		!out.captureItems && !out.sequenceMode && !ec.isItemOutputMethod()

	for i := range xdm.SequenceLen(checked) {
		item := checked.Get(i)
		if array, ok := item.(xdm.ArrayItem); ok && flattenArrays {
			if err := ec.writeTypedTemplateArray(ctx, out, array, 0); err != nil {
				return err
			}

			continue
		}

		switch v := item.(type) {
		case xdm.NodeItem:
			_, isDOE := doeTextIndices[i]
			if err := ec.writeTypedTemplateNode(v, out, isDOE); err != nil {
				return err
			}
		case xdm.AtomicValue:
			if err := ec.writeTypedTemplateAtomic(v, out); err != nil {
				return err
			}
		default:
			// Function items, maps, and arrays: capture when in
			// capture/sequence mode, otherwise error (they cannot
			// appear in the result tree).
			if out.captureItems || out.sequenceMode || ec.isItemOutputMethod() {
				out.pendingItems = append(out.pendingItems, item)
				out.noteOutput()
			} else {
				return dynamicError(errCodeXTDE0450,
					"cannot add a %T to the result tree", item)
			}
		}
	}

	return nil
}

// writeTypedTemplateArray expands members only when constructing complex
// content. Capture and item delivery retain the original array.
func (ec *execContext) writeTypedTemplateArray(ctx context.Context, out *outputFrame, array xdm.ArrayItem, depth int) error {
	if depth >= xpath.DepthLimit(ctx, maxRecursionDepth) {
		return xpath.ErrBudget
	}

	if err := xpath.Charge(ctx, array.Size()); err != nil {
		return err
	}

	for _, member := range array.MembersView() {
		for item := range xdm.SequenceItems(member) {
			if err := xpath.Charge(ctx, 1); err != nil {
				return err
			}

			var err error

			switch value := item.(type) {
			case xdm.NodeItem:
				err = ec.writeTypedTemplateNode(value, out, false)
			case xdm.AtomicValue:
				err = ec.writeTypedTemplateAtomic(value, out)
			case xdm.ArrayItem:
				err = ec.writeTypedTemplateArray(ctx, out, value, depth+1)
			default:
				return dynamicError(errCodeXTDE0450, "cannot add a %T to the result tree", item)
			}

			if err != nil {
				return err
			}
		}
	}

	return nil
}

func (ec *execContext) writeTypedTemplateNode(v xdm.NodeItem, out *outputFrame, isDOE bool) error {
	out.prevWasAtomic = false
	// Re-insert DOE markers when writing directly to the result tree
	// (not inside a variable/capture context). DOE is ignored when
	// writing to variables, attributes, or comments (XSLT 3.0 §20.1).
	// Re-insert DOE markers only when writing directly to the
	// final result tree. DOE is ignored in temporary output
	// states (variables, functions) and capture contexts
	// (comments, attributes, PIs) per XSLT 3.0 §20.1.
	emitDOE := isDOE && ec.temporaryOutputDepth == 0 && !out.captureItems && !out.sequenceMode
	if emitDOE {
		pi := ec.resultDoc.CreateDOEMarker(true)
		if err := ec.addNode(pi); err != nil {
			return err
		}
	}
	// Raw sequences retain identity; complex content copies the returned node
	// through the same namespace/attribute fixup path as xsl:sequence.
	if out.sequenceMode {
		if err := ec.addNode(v.Node); err != nil {
			return err
		}
	} else if !out.captureXSLSequence(xdm.ItemSlice{v}) {
		if _, err := ec.writeXSLSequenceNode(v.Node); err != nil {
			return err
		}
	}

	if emitDOE {
		piEnd := ec.resultDoc.CreateDOEMarker(false)
		if err := ec.addNode(piEnd); err != nil {
			return err
		}
	}

	return nil
}

func (ec *execContext) writeTypedTemplateAtomic(v xdm.AtomicValue, out *outputFrame) error {
	if out.captureItems {
		out.pendingItems = append(out.pendingItems, v)
		out.noteOutput()

		return nil
	}

	state := sequenceOutputState{prevWasAtomic: out.prevWasAtomic, prevHadOutput: out.prevHadOutput}
	if err := ec.writeXSLSequenceAtomic(out, &state, v); err != nil {
		return err
	}

	out.prevWasAtomic = state.prevWasAtomic
	out.prevHadOutput = state.prevHadOutput

	return nil
}

// classifyConflictCandidate applies hasConflictingMatchIn's per-candidate
// rules: skip best itself, stop once precedence/priority drops below best's,
// skip a sibling split from the same union rule (spec bug 30402, tracked by
// splitOriginID), and otherwise probe the pattern.
func classifyConflictCandidate(ctx context.Context, ec *execContext, tmpl, best *template, node xdm.Node) conflictCandidateResult {
	if tmpl == best {
		return conflictCandidateNone
	}

	if tmpl.ImportPrec < best.ImportPrec {
		return conflictCandidateStop
	}

	if tmpl.ImportPrec == best.ImportPrec && tmpl.Priority < best.Priority {
		return conflictCandidateStop
	}
	// Split union pattern branches originate from the same template rule and
	// should not be treated as conflicting with each other (spec bug 30402).
	// They carry a shared non-zero splitOriginID.
	if tmpl.splitOriginID != nil && tmpl.splitOriginID == best.splitOriginID {
		return conflictCandidateNone
	}

	if ec.matchTemplatePattern(ctx, tmpl, node, true) {
		return conflictCandidateFound
	}

	return conflictCandidateNone
}

// stripDOEMarkers removes disable-output-escaping / enable-output-escaping
// marker PIs from a sequence, returning the cleaned sequence and a map of
// indices (in the cleaned sequence) that had DOE markers around them.
func stripDOEMarkers(seq xdm.Sequence) (xdm.Sequence, map[int]struct{}) {
	doeIndices := map[int]struct{}{}
	result := make(xdm.ItemSlice, 0, xdm.SequenceLen(seq))
	doeActive := false

	for item := range xdm.SequenceItems(seq) {
		if ni, ok := item.(xdm.NodeItem); ok {
			switch xdm.DOEMarkerOf(ni.Node) {
			case tree.DOEStart:
				doeActive = true
				continue
			case tree.DOEEnd:
				doeActive = false
				continue
			}
		}

		if doeActive {
			doeIndices[len(result)] = struct{}{}
		}

		result = append(result, item)
	}

	return result, doeIndices
}
