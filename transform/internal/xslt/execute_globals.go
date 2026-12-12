// Derived from lestrrat-go/helium at 7362c0a70122a757780f4d0b545a9b370dead6ab.
// Copyright (c) 2015 lestrrat. MIT License; see licenses/MIT-helium.txt at the repository root.

package xslt

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/skarm/xmlsec/internal/transform/uripath"
	"github.com/skarm/xmlsec/internal/transform/xdm"
	"github.com/skarm/xmlsec/internal/transform/xpath"
)

// Private construction wrapper or provisional prefix; existing ownership and namespace fixup decide which names can reach a result.
const (
	temporaryOutputWrapper = "_tmp"
)

// Params with caller-provided values are set immediately; all others are
// evaluated on first access to support arbitrary declaration order.
func (ec *execContext) initGlobalVars(ctx context.Context, cfg *transformConfig) error {
	ec.transformConfig = cfg
	ec.globalVarDefs = make(map[string]*variable, len(ec.stylesheet.globalVars))
	ec.globalParamDefs = make(map[string]*param, len(ec.stylesheet.globalParams))
	ec.globalEvaluating = make(map[globalBinding]struct{})
	ec.globalValueCache = make(map[globalBinding]xdm.Sequence)

	// Register params — set immediately if caller provided a value
	for _, p := range ec.stylesheet.globalParams {
		if p.IsStatic {
			ec.globalVars[p.Name] = p.StaticValue
			ec.globalValueCache[p.binding()] = p.StaticValue

			continue
		}

		if cfg != nil {
			if cfg.sequenceParams != nil {
				if seq, ok := cfg.sequenceParams[p.Name]; ok {
					if p.As != "" {
						st := parseSequenceType(p.As)

						restore := ec.pushGlobalScope(p.binding())
						checked, err := checkSequenceType(ctx, seq, st, errCodeXTTE0590, "param $"+p.Name, ec)

						restore()

						if err != nil {
							return err
						}

						seq = checked
					}

					ec.globalVars[p.Name] = seq
					ec.globalValueCache[p.binding()] = seq

					continue
				}
			}
		}

		ec.globalParamDefs[p.Name] = p
	}

	// XTDE0050: required stylesheet parameters that were not supplied by
	// the caller must raise an error immediately, even if never referenced.
	for _, p := range ec.globalParamDefs {
		if p.Required || p.implicitlyMandatory() {
			return ec.missingGlobalParam(p)
		}
	}

	// Register variables for lazy evaluation
	for _, v := range ec.stylesheet.globalVars {
		ec.globalVarDefs[v.Name] = v
	}

	return nil
}

func (ec *execContext) missingGlobalParam(p *param) error {
	code := errCodeXTDE0050
	if ec.stylesheet.processorLanguage() == processorXSLT20 && !p.Required {
		code = errCodeXTDE0610
	}

	return dynamicError(code, "required stylesheet parameter $%s was not supplied", p.Name)
}

// validateGlobalContextItem checks the source document against the
// xsl:global-context-item declaration. Returns XTDE3086 when the declaration
// requires a context item but none is supplied, and XTTE0590 if the supplied
// source doesn't match the declared type.
func (ec *execContext) validateGlobalContextItem(ctx context.Context, source *xdm.Document) error {
	if err := validateUsedPackageGlobalContextItem(ec.stylesheet, map[*Stylesheet]struct{}{}); err != nil {
		return err
	}

	gci := ec.stylesheet.globalContextItem
	if gci == nil {
		return nil
	}
	// The item actually used as the global context item: when the global context
	// item is absent (use="absent", or fn:transform supplied neither a source-node
	// nor an explicit item) there is none; otherwise an explicit fn:transform
	// global-context-item (any item() — atomic/map/array/function or a node)
	// overrides the source document node, which is the last-resort default. This
	// is what must be type-checked against @as.
	var ctxItem xdm.Item

	switch {
	case ec.globalContextAbsent:
		ctxItem = nil
	case ec.globalContextItem != nil:
		ctxItem = ec.globalContextItem
	case source != nil:
		ctxItem = xdm.NodeItem{Node: source}
	}

	if ctxItem == nil {
		if gci.Use == ctxItemRequired {
			return dynamicError(errCodeXTDE3086, "global-context-item use=\"required\" but no global context item was supplied")
		}

		return nil
	}

	if gci.As == "" {
		return nil
	}
	// Validate the supplied global context item against the declared sequence
	// type using the namespace-aware type
	// machinery, so that prefixed element tests like
	// document-node(element(p:root)) compare both local name and namespace,
	// and never local name alone. Prefixes and the default element namespace
	// in the @as type must resolve against the namespace context of the
	// xsl:global-context-item declaration itself, not the runtime
	// stylesheet-wide context, so install the saved declaration-site context
	// for the duration of the check.
	savedNSOverride := ec.nsOverride
	savedXPathDefaultNS := ec.xpathDefaultNS
	savedHasXPathDefaultNS := ec.hasXPathDefaultNS
	ec.nsOverride = gci.Namespaces
	ec.xpathDefaultNS = gci.XPathDefaultNS

	ec.hasXPathDefaultNS = gci.HasXPathDefaultNS
	defer func() {
		ec.nsOverride = savedNSOverride
		ec.xpathDefaultNS = savedXPathDefaultNS
		ec.hasXPathDefaultNS = savedHasXPathDefaultNS
	}()

	st := parseSequenceType(gci.As)

	seq := xdm.ItemSlice{ctxItem}
	if _, err := checkSequenceType(ctx, seq, st, errCodeXTTE0590, "global-context-item", ec); err != nil {
		return err
	}

	return nil
}

// evaluateAllGlobals eagerly evaluates every pending global variable and
// parameter.  Errors raised here (e.g. FOAR0001 from division by zero in a
// global variable initializer) are returned to the caller so they become
// non-recoverable — they cannot be caught by xsl:try/xsl:catch.
func (ec *execContext) evaluateAllGlobals(ctx context.Context) error {
	for len(ec.globalParamDefs) > 0 || len(ec.globalVarDefs) > 0 {
		progress := false
		// Evaluate in sorted key order for deterministic temporary tree
		// creation order (see collectAllVars for rationale).
		for _, name := range slices.Sorted(maps.Keys(ec.globalParamDefs)) {
			p, ok := ec.globalParamDefs[name]
			if !ok || p.OwnerPackage != nil && p.OwnerPackage != ec.stylesheet {
				continue
			}

			if _, err := ec.evaluateGlobalParam(ctx, p); err != nil {
				return err
			}

			progress = true
		}

		for _, name := range slices.Sorted(maps.Keys(ec.globalVarDefs)) {
			v, ok := ec.globalVarDefs[name]
			if !ok {
				continue // already evaluated as a dependency
			}
			// Abstract variables have no implementation — skip eager
			// evaluation. They will raise XTDE3052 if actually referenced.
			// Also skip variables from used packages: they may reference
			// abstract components that have not been overridden, and should
			// only be evaluated when actually referenced (lazy semantics).
			if v.Visibility == visAbstract || v.OwnerPackage != nil && v.OwnerPackage != ec.stylesheet {
				continue
			}

			if _, err := ec.evaluateGlobalVar(ctx, v); err != nil {
				return err
			}

			progress = true
		}

		if !progress {
			break
		}
	}

	return nil
}

// invokeInitialFunction calls a named function as the transformation entry point.
func (ec *execContext) invokeInitialFunction(ctx context.Context, cfg *transformConfig) (*xdm.Document, error) {
	name := resolveQName(cfg.initialFunction, ec.stylesheet.namespaces)

	// Parse the Clark notation {uri}local into a QualifiedName
	var qn xpath.QualifiedName

	if strings.HasPrefix(name, "{") {
		if idx := strings.IndexByte(name, '}'); idx > 0 {
			qn = xpath.QualifiedName{URI: name[1:idx], Name: name[idx+1:]}
		}
	}

	if qn.Name == "" {
		qn = xpath.QualifiedName{Name: name}
	}

	fn := ec.findXSLFunctionByArity(qn, len(cfg.initialFunctionParams))
	if fn == nil {
		return nil, dynamicError(errCodeXTDE0041, "initial function %q not found", cfg.initialFunction)
	}

	if fn.Visibility != visPublic && fn.Visibility != visFinal {
		return nil, dynamicError(errCodeXTDE0041, "initial function %q is not public", cfg.initialFunction)
	}

	if len(cfg.initialFunctionParams) != len(fn.Params) {
		return nil, dynamicError(errCodeXTDE0041, "initial function %q expects %d parameters but %d were supplied", cfg.initialFunction, len(fn.Params), len(cfg.initialFunctionParams))
	}

	// Call the function
	userFunc := &xslUserFunc{def: fn, ec: ec}

	result, fnErr := userFunc.Call(ctx, cfg.initialFunctionParams)
	if fnErr != nil {
		return nil, fnErr
	}

	// Capture the raw XDM result for assert-type/assert-eq/etc.
	ec.rawResultSequence = result

	if err := ec.outputSequence(result); err != nil {
		return nil, err
	}

	return ec.resultDoc, nil
}

// globalSourceNode returns the source document context node used when
// evaluating global variables and params, or nil when the global context
// item is absent (XPDY0002).
func (ec *execContext) globalSourceNode() xdm.Node {
	if ec.currentPackage != nil && ec.currentPackage != ec.stylesheet {
		return nil
	}

	if ec.globalContextAbsent {
		return nil
	}

	if ni, ok := ec.globalContextItem.(xdm.NodeItem); ok {
		return normalizeNode(ni.Node)
	}

	if ec.globalContextItem != nil {
		// A non-node global context item (atomic/map/array/function) has no
		// context node; it is exposed via ec.contextItem instead.
		return nil
	}

	return normalizeNode(ec.sourceDoc)
}

func (ec *execContext) evaluateGlobalVar(ctx context.Context, v *variable) (xdm.Sequence, error) {
	return ec.evaluateGlobalBinding(ctx, v.binding())
}

func (ec *execContext) evaluateGlobalParam(ctx context.Context, p *param) (xdm.Sequence, error) {
	return ec.evaluateGlobalBinding(ctx, p.binding())
}

func (ec *execContext) evaluateGlobalBinding(ctx context.Context, binding globalBinding) (xdm.Sequence, error) {
	const (
		globalEvaluationDepthFallback = 128
	)

	if value, ok := ec.globalValueCache[binding]; ok {
		ec.publishGlobalValue(binding, value)
		return value, nil
	}

	if _, active := ec.globalEvaluating[binding]; active {
		return nil, dynamicErrorCause(errCodeXTDE0640, ErrCircularRef, "circular global declaration")
	}

	if err := xpath.Charge(ctx, 1); err != nil {
		return nil, err
	}

	if len(ec.globalEvaluating) >= xpath.DepthLimit(ctx, globalEvaluationDepthFallback) {
		return nil, xpath.ErrBudget
	}

	ctx = xpath.WithDynamicProperties(ctx, ec.dynamicProperties)

	ec.globalEvaluating[binding] = struct{}{}
	defer delete(ec.globalEvaluating, binding)
	// Resolve only dependencies while evaluating a global. Starting another
	// eager pass here retries unrelated declarations and can hide depth failures.
	savedCollecting := ec.collectingVars

	ec.collectingVars = true
	defer func() { ec.collectingVars = savedCollecting }()
	defer ec.pushGlobalScope(binding)()

	var (
		value xdm.Sequence
		err   error
	)
	if binding.variable != nil {
		value, err = ec.computeGlobalVar(ctx, binding.variable)
	} else {
		value, err = ec.computeGlobalParam(ctx, binding.param)
	}

	if err != nil {
		return nil, err
	}

	if ec.globalValueCache == nil {
		ec.globalValueCache = make(map[globalBinding]xdm.Sequence)
	}

	ec.globalValueCache[binding] = value
	ec.publishGlobalValue(binding, value)

	return value, nil
}

// Only the active declaration may publish a value under its symbolic name.
// Hidden originals and homonyms keep their own cached values without replacing it.
func (ec *execContext) publishGlobalValue(binding globalBinding, value xdm.Sequence) {
	var name string
	if binding.variable != nil {
		name = binding.variable.Name
		if active := ec.globalVarDefs[name]; active == nil || active.binding() != binding {
			return
		}

		delete(ec.globalVarDefs, name)
	} else {
		name = binding.param.Name
		if active := ec.globalParamDefs[name]; active == nil || active.binding() != binding {
			return
		}

		delete(ec.globalParamDefs, name)
	}

	ec.globalVars[name] = value
	ec.globalVarsGen++
}

// A global declaration cannot inherit a caller's locals, template rule or focus.
// Library globals have no global context item, including when the package declares one.
func (ec *execContext) pushGlobalScope(binding globalBinding) func() {
	var (
		owner      *Stylesheet
		original   globalBinding
		namespaces map[string]string
		defaultNS  string
		hasDefault bool
	)
	if v := binding.variable; v != nil {
		owner, original, namespaces, defaultNS, hasDefault = v.OwnerPackage, v.Original, v.TypeNamespaces, v.XPathDefaultNS, v.HasXPathDefaultNS
	} else {
		p := binding.param
		owner, original, namespaces, defaultNS, hasDefault = p.OwnerPackage, p.Original, p.TypeNamespaces, p.XPathDefaultNS, p.HasXPathDefaultNS
	}

	savedNS, savedDefault, savedHas := ec.nsOverride, ec.xpathDefaultNS, ec.hasXPathDefaultNS

	ec.nsOverride, ec.xpathDefaultNS, ec.hasXPathDefaultNS = namespaces, defaultNS, hasDefault
	if owner == nil {
		owner = ec.stylesheet
	}

	restorePackage := ec.pushPackage(owner)
	locals, tmpl, originalBefore := ec.localVars, ec.currentTemplate, ec.originalGlobal
	mode, modePackage := ec.currentMode, ec.currentModePackage
	node, current, item, pos, size := ec.contextNode, ec.currentNode, ec.contextItem, ec.position, ec.size
	outputURI := ec.currentOutputURI
	restoreGrouping := ec.pushAbsentGroupingContext()
	ec.currentOutputURI = ""
	ec.localVars, ec.currentTemplate, ec.originalGlobal = nil, nil, original
	ec.localVarsVer++
	ec.currentMode, ec.currentModePackage = "", nil

	ec.contextNode, ec.currentNode, ec.contextItem = ec.globalSourceNode(), ec.globalSourceNode(), nil
	if owner == ec.stylesheet && !ec.globalContextAbsent {
		ec.contextItem = ec.globalContextItem
	}

	ec.position, ec.size = 0, 0
	if ec.contextNode != nil || ec.contextItem != nil {
		ec.position, ec.size = 1, 1
	}

	return func() {
		ec.localVars, ec.currentTemplate, ec.originalGlobal = locals, tmpl, originalBefore
		ec.localVarsVer++
		ec.currentMode, ec.currentModePackage = mode, modePackage
		ec.contextNode, ec.currentNode, ec.contextItem, ec.position, ec.size = node, current, item, pos, size
		ec.currentOutputURI = outputURI

		restoreGrouping()

		ec.nsOverride, ec.xpathDefaultNS, ec.hasXPathDefaultNS = savedNS, savedDefault, savedHas

		restorePackage()
	}
}

// computeGlobalVar evaluates a global variable in its declaration scope.
func (ec *execContext) computeGlobalVar(ctx context.Context, v *variable) (xdm.Sequence, error) {
	var val xdm.Sequence

	ctx = withExecContext(ctx, ec)

	// Abstract variables have no implementation — raise XTDE3052.
	if v.Visibility == visAbstract {
		return nil, dynamicError(errCodeXTDE3052,
			"abstract variable $%s was invoked without being overridden", v.Name)
	}

	// Pin the static base URI to the variable's declaration site so that the
	// body (including any xsl:evaluate / unparsed-text within it) resolves
	// resources against the global's module base, never the caller's template
	// base — even when this global is first referenced lazily from a template
	// that carries its own xml:base. The override holds the declaration base
	// (module base + any xml:base override); the pinned flag prevents a fall-
	// through to currentTemplate when that base is empty.
	defer ec.pushDeclarationBaseURI(v.StaticBaseURI)()

	// Static variables use their pre-computed compile-time value.
	if v.StaticValue != nil {
		val = v.StaticValue
		return val, nil
	}

	if v.Select != nil {
		result, err := ec.evalXPath(ctx, v.Select, ec.globalSourceNode())
		if err != nil {
			return nil, fmt.Errorf("error evaluating global variable %q: %w", v.Name, err)
		}

		val = result.Sequence()
	} else if len(v.Body) > 0 {
		// Global variable body must evaluate with the source document as
		// context node, not whatever the current template context is. Save
		// and restore ec.contextNode so that XPath expressions inside the
		// body (e.g. value-of select="doc/a") resolve relative to "/".
		sourceNode := ec.globalSourceNode()
		savedCtx := ec.contextNode
		ec.contextNode = sourceNode
		ec.temporaryOutputDepth++

		var err error
		if v.As != "" {
			// With as attribute: evaluate as sequence constructor,
			// keeping each node as a separate item
			val, err = ec.evaluateBodyAsSequence(ctx, v.Body)
		} else {
			// No as: wrap in document node (temporary tree)
			val, err = ec.evaluateBodyAsDocument(ctx, v.Body)
		}

		ec.temporaryOutputDepth--
		ec.contextNode = savedCtx

		if err != nil {
			return nil, fmt.Errorf("error evaluating global variable %q body: %w", v.Name, err)
		}
	} else {
		// No select, no body (or empty body after whitespace stripping).
		// An explicit as retains the empty sequence constructor.
		if v.As != "" {
			val = nil
		} else {
			val = xdm.SingleString("")
		}
	}

	// Type check against the declared as type
	if v.As != "" {
		st := parseSequenceType(v.As)

		checked, err := checkSequenceType(ctx, val, st, errCodeXTTE0570, "variable $"+v.Name, ec)
		if err != nil {
			return nil, err
		}

		val = checked
	}

	return val, nil
}

// computeGlobalParam evaluates the declaration default in its global scope.
func (ec *execContext) computeGlobalParam(ctx context.Context, p *param) (xdm.Sequence, error) {
	if p.IsStatic {
		return p.StaticValue, nil
	}

	var val xdm.Sequence

	ctx = withExecContext(ctx, ec)

	// Pin the static base URI to the param's declaration site so that
	// static-base-uri() (and any xsl:evaluate / unparsed-text in the body)
	// resolves against the param's module base, never the caller's template
	// base. The override holds the declaration base (module base + any xml:base
	// override); the pinned flag prevents a fall-through to currentTemplate when
	// that base is empty.
	defer ec.pushDeclarationBaseURI(p.StaticBaseURI)()

	// XTDE0050: required stylesheet parameter not supplied by the caller.
	// If we reach here (not set in initGlobalVars), no external value was given.
	if p.Required || p.implicitlyMandatory() {
		return nil, ec.missingGlobalParam(p)
	}

	if p.Select != nil {
		result, err := ec.evalXPath(ctx, p.Select, ec.globalSourceNode())
		if err != nil {
			return nil, fmt.Errorf("error evaluating global param %q: %w", p.Name, err)
		}

		val = result.Sequence()
	} else if len(p.Body) > 0 {
		// Global param body must evaluate with the source document as
		// context node (same as the Select path above).
		sourceNode := ec.globalSourceNode()
		savedCtx := ec.contextNode
		ec.contextNode = sourceNode
		ec.temporaryOutputDepth++

		var err error
		if p.As != "" {
			// With as attribute: evaluate as sequence constructor,
			// keeping each node as a separate item
			val, err = ec.evaluateBodyAsSequence(ctx, p.Body)
		} else {
			// No as: wrap in document node (temporary tree)
			val, err = ec.evaluateBodyAsDocument(ctx, p.Body)
		}

		ec.temporaryOutputDepth--
		ec.contextNode = savedCtx

		if err != nil {
			return nil, fmt.Errorf("error evaluating global param %q body: %w", p.Name, err)
		}
	} else if p.As == "" {
		// XSLT 3.0: param with no select, no body, and no as attribute
		// defaults to a zero-length string.
		val = xdm.SingleString("")
	}
	// When as is specified but no select/body, val remains nil (empty sequence).
	// This is correct for as="T?" and as="T*" occurrence indicators.

	// Type check against the declared as type
	if p.As != "" {
		st := parseSequenceType(p.As)

		checked, err := checkSequenceType(ctx, val, st, ec.parameterDefaultErrorCode(), "param $"+p.Name, ec)
		if err != nil {
			return nil, err
		}

		val = checked
	}

	return val, nil
}

// evaluateBodyForAttr evaluates the body capturing each text fragment and
// atomic value as separate items in pendingItems. Consecutive atomics are
// NOT space-separated (itemSeparator=""); the caller controls the join
// separator via stringifySequenceWithSep. This preserves interleaving
// order between xsl:text and xsl:sequence output.
func (ec *execContext) evaluateBodyForAttr(ctx context.Context, body []instruction) (xdm.Sequence, error) {
	tmpDoc := xdm.NewDefaultDocument()

	tmpRoot, err := tmpDoc.CreateElement(temporaryOutputWrapper)
	if err != nil {
		return nil, err
	}

	if err := tmpDoc.AddChild(tmpRoot); err != nil {
		return nil, err
	}

	emptySep := ""
	frame := &outputFrame{
		doc:               tmpDoc,
		current:           tmpRoot,
		captureItems:      true,
		sequenceMode:      true,
		separateTextNodes: true,
		itemSeparator:     &emptySep,
	}

	ec.outputStack = append(ec.outputStack, frame)
	defer func() {
		ec.outputStack = ec.outputStack[:len(ec.outputStack)-1]
	}()

	if err := ec.executeSequenceConstructor(ctx, body); err != nil {
		return nil, err
	}

	if len(frame.pendingItems) > 0 {
		return frame.pendingItems, nil
	}

	return xdm.EmptySequence(), nil
}

// pushDeclarationBaseURI pins even an absent base to the declaration site.
func (ec *execContext) pushDeclarationBaseURI(base string) func() {
	previous, pinned := ec.staticBaseURIOverride, ec.staticBaseURIPinned
	ec.staticBaseURIOverride, ec.staticBaseURIPinned = base, true

	return func() { ec.staticBaseURIOverride, ec.staticBaseURIPinned = previous, pinned }
}

// effectiveStaticBaseURI returns the static base URI for the current
// execution context, considering xml:base overrides, template base URIs,
// and the stylesheet base URI.
func (ec *execContext) effectiveStaticBaseURI() string {
	if ec.staticBaseURIOverride != "" {
		return ec.staticBaseURIOverride
	}

	if ec.staticBaseURIPinned {
		// Evaluating a global variable/param body: the static base URI is
		// pinned to the declaration site (its module base) and must never fall
		// through to the currently-executing template's base URI NOR the using
		// stylesheet's base URI. The override already carries the declaration
		// base whenever it is known; an empty pinned base is authoritative (e.g.
		// a used package whose PackageResolver returns an empty base), so we
		// return "" and fall back to no ec.stylesheet.baseURI — falling
		// back would resolve the global's xsl:evaluate / unparsed-text against
		// the USING stylesheet, the very bug this pinning prevents.
		return ec.staticBaseURIOverride
	}

	if ec.currentTemplate != nil && ec.currentTemplate.BaseURI != "" {
		return ec.currentTemplate.BaseURI
	}

	return ec.stylesheet.baseURI
}

// evaluateBodyAsDocument executes instructions and wraps the result in a
// document node (temporary tree), as required by the XSLT spec for variables
// and params with content body and no select/as attributes.
func (ec *execContext) evaluateBodyAsDocument(ctx context.Context, body []instruction) (xdm.Sequence, error) {
	return ec.evaluateTrackedBodyAsDocument(ctx, body, nil)
}

func (ec *execContext) evaluateTrackedBodyAsDocument(ctx context.Context, body []instruction, tracked **xdm.Document) (xdm.Sequence, error) {
	tmpDoc := xdm.NewDefaultDocument()
	if tracked != nil {
		*tracked = tmpDoc
	}

	// Mark as internal so document-uri() returns empty for temporary trees.
	tmpDoc.SetProperties(tmpDoc.Properties() | xdm.DocInternal)
	// Set the document URL to the static base URI so that base-uri()
	// on constructed nodes returns the correct value.
	if baseURI := ec.effectiveStaticBaseURI(); baseURI != "" {
		tmpDoc.SetURL(baseURI)
	}

	frame := &outputFrame{doc: tmpDoc, current: tmpDoc, captureItems: true, documentConstructor: true}
	ec.outputStack = append(ec.outputStack, frame)

	// Temporarily set resultDoc to the temp document so that nodes
	// created by LREs and xsl:element belong to the correct document.
	// This ensures root() on those nodes returns tmpDoc, not the main result.
	savedResultDoc := ec.resultDoc

	ec.resultDoc = tmpDoc
	defer func() {
		ec.resultDoc = savedResultDoc
		ec.outputStack = ec.outputStack[:len(ec.outputStack)-1]
	}()

	if err := ec.executeSequenceConstructor(ctx, body); err != nil {
		return nil, err
	}

	// Per XSLT spec: in document-node context (variable/param without as),
	// node items from xsl:sequence are added as children of the document
	// node, while atomic items are converted to text nodes and added as
	// space-separated text. xsl:sequence output was marked in the DOM with
	// placeholder PIs (see execXSLSequence); resolve each placeholder in
	// document order so the constructed text/nodes interleave correctly with
	// the literal result elements already built into the tree.
	if len(frame.seqPlaceholders) > 0 {
		// If the body produced exactly one document node (e.g. via xsl:copy
		// or xsl:copy-of of a document) and there is no other content, use
		// that document directly. This preserves DTD information (unparsed
		// entities, notations) that would be lost if we atomized it.
		if first := tmpDoc.FirstChild(); first != nil && first.NextSibling() == nil {
			if items, ok := frame.seqPlaceholders[first]; ok {
				if seq, ok, err := ec.capturedInternalDocument(ctx, tmpDoc, items); err != nil {
					return nil, err
				} else if ok {
					return seq, nil
				}
			}
		}

		if err := ec.resolveSequencePlaceholders(ctx, tmpDoc, frame.seqPlaceholders); err != nil {
			return nil, err
		}
	}

	// Items captured outside xsl:sequence (e.g. xsl:copy / xsl:copy-of of a
	// document node, or attributes) are buffered in pendingItems and appended
	// after the DOM content, as before.
	if len(frame.pendingItems) > 0 {
		// If the body produced exactly one document node (e.g. via xsl:copy
		// or xsl:copy-of of a document) and the temporary doc has no DOM
		// children of its own, use that document directly. This preserves
		// DTD information (unparsed entities, notations) that would be lost
		// if we atomized the document into text.
		if len(frame.pendingItems) == 1 && tmpDoc.FirstChild() == nil {
			if seq, ok, err := ec.capturedInternalDocument(ctx, tmpDoc, frame.pendingItems); err != nil {
				return nil, err
			} else if ok {
				return seq, nil
			}
		}

		if err := ec.appendPendingDocumentItems(ctx, tmpDoc, frame.pendingItems); err != nil {
			return nil, err
		}
	}

	// XSLT spec §5.7.2: "After the result tree is constructed, any text node
	// in the tree whose string-value is zero-length is deleted."
	removeEmptyDocumentText(tmpDoc)

	return xdm.ItemSlice{xdm.NodeItem{Node: tmpDoc, ResultTreeFragment: ec.stylesheet.processorLanguage() == processorXSLT10}}, nil
}

// resolveSequencePlaceholders replaces the xsl:sequence placeholder PIs in the
// document tree (created by execXSLSequence in document-constructor mode) with
// the nodes/text produced by their buffered items, in document order. Atomic
// items are converted to text and consecutive atomics — whether from the same
// or adjacent xsl:sequence outputs — are separated by a single space, while any
// intervening node from a literal result element resets that adjacency.
func (ec *execContext) resolveSequencePlaceholders(ctx context.Context, tmpDoc *xdm.Document, placeholders map[xdm.Node]xdm.ItemSlice) error {
	run := documentAtomicRun{doc: tmpDoc, ec: ec}

	for child := tmpDoc.FirstChild(); child != nil; {
		next := child.NextSibling()

		items, isPlaceholder := placeholders[child]
		if !isPlaceholder {
			// A literal result node breaks the atomic adjacency run.
			run.prevAtomic = false
			child = next

			continue
		}

		replacement, err := run.appendItems(ctx, nil, items, 0)
		if err != nil {
			return err
		}

		// If this placeholder ends an atomic run and the following sibling is
		// not another placeholder, the run is complete: flush the text now so
		// it is spliced in at this position.
		if _, nextIsPlaceholder := placeholders[next]; !nextIsPlaceholder {
			if t := run.flush(); t != nil {
				replacement = append(replacement, t)
			}

			run.prevAtomic = false
		}

		if len(replacement) == 0 {
			xdm.UnlinkNode(child.(xdm.MutableNode)) //nolint:forcetypeassert // Tree child nodes implement MutableNode.
			child = next

			continue
		}

		if err := child.(xdm.MutableNode).Replace(replacement...); err != nil { //nolint:forcetypeassert // Tree child nodes implement MutableNode.
			return err
		}

		child = next
	}

	// XSLT result-tree construction merges adjacent text nodes into one. The
	// Replace splices above do not merge text across the splice boundary
	// (e.g. xsl:sequence text next to xsl:text output), so coalesce adjacent
	// text-node siblings now.
	return mergeDocumentText(tmpDoc)
}

// evaluateBodyAsSequence executes instructions and captures the result as a
// flat sequence of items. Unlike evaluateBody, this keeps each produced node
// (text, element, attribute, comment, PI) as a separate item without DOM
// merging. This is needed for variables/params with an "as" attribute, where
// the body is a sequence constructor per the XSLT spec.
func (ec *execContext) evaluateBodyAsSequence(ctx context.Context, body []instruction) (xdm.Sequence, error) {
	frame, err := ec.newSequenceOutput()
	if err != nil {
		return nil, err
	}

	defer ec.pushSequenceOutput(frame)()

	if err := ec.executeSequenceConstructor(ctx, body); err != nil {
		return nil, err
	}

	if len(frame.pendingItems) > 0 {
		return frame.pendingItems, nil
	}

	return xdm.EmptySequence(), nil
}

func (ec *execContext) newSequenceOutput() (*outputFrame, error) {
	tmpDoc := xdm.NewDefaultDocument()
	// Set the document URL to the static base URI so that element nodes
	// with xml:base can resolve against it (even when orphaned).
	if baseURI := ec.effectiveStaticBaseURI(); baseURI != "" {
		tmpDoc.SetURL(baseURI)
	}

	tmpRoot, err := tmpDoc.CreateElement(temporaryOutputWrapper)
	if err != nil {
		return nil, err
	}

	if err := tmpDoc.AddChild(tmpRoot); err != nil {
		return nil, err
	}

	// Use sequenceMode to capture all nodes as separate items
	return &outputFrame{doc: tmpDoc, current: tmpRoot, captureItems: true, sequenceMode: true}, nil
}

func (ec *execContext) pushSequenceOutput(frame *outputFrame) func() {
	ec.outputStack = append(ec.outputStack, frame)
	saved := ec.resultDoc

	ec.resultDoc = frame.doc

	return func() {
		ec.resultDoc = saved
		ec.outputStack = ec.outputStack[:len(ec.outputStack)-1]
	}
}

func validateUsedPackageGlobalContextItem(ss *Stylesheet, seen map[*Stylesheet]struct{}) error {
	if ss == nil {
		return nil
	}

	for _, pkg := range ss.usedPackages {
		if pkg == nil {
			continue
		}

		if _, ok := seen[pkg]; ok {
			continue
		}

		seen[pkg] = struct{}{}
		if pkg.globalContextItem != nil && pkg.globalContextItem.Use == ctxItemRequired {
			return dynamicError(errCodeXTTE0590, "library package declares xsl:global-context-item use=\"required\"")
		}

		if err := validateUsedPackageGlobalContextItem(pkg, seen); err != nil {
			return err
		}
	}

	return nil
}

// Copy the captured document, retaining its DTD metadata while giving the
// implicit document constructor fresh identity and its own static base URI.
func (ec *execContext) capturedInternalDocument(ctx context.Context, target *xdm.Document, items xdm.ItemSlice) (xdm.Sequence, bool, error) {
	if len(items) != 1 {
		return nil, false, nil
	}

	ni, ok := items[0].(xdm.NodeItem)
	if !ok {
		return nil, false, nil
	}

	doc, ok := ni.Node.(*xdm.Document)
	if !ok {
		return nil, false, nil
	}

	if err := xpath.ChargeTree(ctx, doc); err != nil {
		return nil, false, err
	}

	owned, err := xdm.CopyDoc(doc)
	if err != nil {
		return nil, false, err
	}

	owned.SetProperties(owned.Properties() | xdm.DocInternal)
	owned.SetURL(target.URL())
	ec.preserveTemporaryCopyAnnotations(doc, owned)

	return xdm.ItemSlice{xdm.NodeItem{Node: owned}}, true, nil
}

func (ec *execContext) appendPendingDocumentItems(ctx context.Context, doc *xdm.Document, items xdm.ItemSlice) error {
	run := documentAtomicRun{doc: doc, ec: ec}

	nodes, err := run.appendItems(ctx, nil, items, 0)
	if err != nil {
		return err
	}

	if text := run.flush(); text != nil {
		nodes = append(nodes, text)
	}

	for _, node := range nodes {
		if err := doc.AddChild(node); err != nil {
			return err
		}
	}

	return nil
}

func removeEmptyDocumentText(tmpDoc *xdm.Document) {
	for child := tmpDoc.FirstChild(); child != nil; {
		next := child.NextSibling()
		if child.Type() == xdm.TextNode && len(xdm.CharacterData(child)) == 0 {
			xdm.UnlinkNode(child.(xdm.MutableNode)) //nolint:forcetypeassert // Tree child nodes implement MutableNode.
		}

		child = next
	}
}

func mergeDocumentText(tmpDoc *xdm.Document) error {
	for child := tmpDoc.FirstChild(); child != nil; {
		next := child.NextSibling()
		if child.Type() == xdm.TextNode && next != nil && next.Type() == xdm.TextNode {
			if err := child.(xdm.MutableNode).AppendText(xdm.CharacterData(next)); err != nil { //nolint:forcetypeassert // Tree child nodes implement MutableNode.
				return err
			}

			xdm.UnlinkNode(next.(xdm.MutableNode)) //nolint:forcetypeassert // Tree child nodes implement MutableNode.

			continue
		}

		child = next
	}

	return nil
}

// ensureFileURI encodes an absolute native path and preserves existing URI references.
func ensureFileURI(path string) string {
	if uripath.IsAbsolutePath(path) {
		return uripath.FileURIFromPath(path)
	}

	return path
}

type documentAtomicRun struct {
	doc        *xdm.Document
	ec         *execContext
	text       strings.Builder
	prevAtomic bool
}

func (run *documentAtomicRun) flush() xdm.Node {
	if run.text.Len() == 0 {
		return nil
	}

	text := run.doc.CreateText(run.text.String())
	run.text.Reset()

	return text
}

func (run *documentAtomicRun) write(value xdm.AtomicValue) error {
	text, err := xpath.AtomicToString(value)
	if err != nil {
		return err
	}

	if run.prevAtomic {
		run.text.WriteByte(' ')
	}

	run.text.WriteString(text)
	run.prevAtomic = true

	return nil
}

// appendItems constructs complex content, reading array members in sequence
// order without materializing a flattened copy.
func (run *documentAtomicRun) appendItems(ctx context.Context, nodes []xdm.Node, items xdm.Sequence, depth int) ([]xdm.Node, error) {
	if depth > xpath.DepthLimit(ctx, maxRecursionDepth) {
		return nil, xpath.ErrBudget
	}

	for item := range xdm.SequenceItems(items) {
		if err := xpath.Charge(ctx, 1); err != nil {
			return nil, err
		}

		switch value := item.(type) {
		case xdm.NodeItem:
			if text := run.flush(); text != nil {
				nodes = append(nodes, text)
			}

			run.prevAtomic = false

			var err error

			nodes, err = run.appendSequenceNodeCopies(nodes, value.Node)
			if err != nil {
				return nil, err
			}
		case xdm.AtomicValue:
			if err := run.write(value); err != nil {
				return nil, err
			}
		case xdm.ArrayItem:
			if err := xpath.Charge(ctx, value.Size()); err != nil {
				return nil, err
			}

			for _, member := range value.MembersView() {
				var err error

				nodes, err = run.appendItems(ctx, nodes, member, depth+1)
				if err != nil {
					return nil, err
				}
			}
		default:
			return nil, dynamicError(errCodeXTDE0450, "cannot add a %T to the result tree", item)
		}
	}

	return nodes, nil
}

// Document-node sequence items contribute copies of their XDM children in order.
func (run *documentAtomicRun) appendSequenceNodeCopies(dst []xdm.Node, node xdm.Node) ([]xdm.Node, error) {
	if node.Type() == xdm.DocumentNode {
		for child := node.FirstChild(); child != nil; child = child.NextSibling() {
			if !xdm.IsXDMChild(child) {
				continue
			}

			copied, err := xdm.CopyNode(child, run.doc)
			if err != nil {
				return nil, err
			}

			dst = append(dst, copied)
			run.ec.preserveTemporaryCopyAnnotations(child, copied)
		}

		return dst, nil
	}

	copied, err := xdm.CopyNode(node, run.doc)
	if err != nil {
		return nil, err
	}

	run.ec.preserveTemporaryCopyAnnotations(node, copied)

	return append(dst, copied), nil
}

func (ec *execContext) preserveTemporaryCopyAnnotations(src, dst xdm.Node) {
	ec.deepTransferAnnotations(src, dst)

	if len(ec.preservedIDAnnotations) != 0 {
		ec.deepPreserveIDAnnotations(src, dst)
	}
}
