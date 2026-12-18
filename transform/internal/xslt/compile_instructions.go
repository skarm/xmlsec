// Derived from lestrrat-go/helium at 7362c0a70122a757780f4d0b545a9b370dead6ab.
// Copyright (c) 2015 lestrrat. MIT License; see licenses/MIT-helium.txt at the repository root.

package xslt

import (
	"context"
	"errors"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/transform/xdm"
	"github.com/skarm/xmlsec/internal/transform/xpath"
	"github.com/skarm/xmlsec/internal/xmlchar"
	"github.com/skarm/xmlsec/transform/internal/schematypes"
)

// Attribute predicates validate compile-time vocabulary without mutable tables.
func withParamAllowedAttrs(name string) bool {
	switch name {
	case xslAttrName, xslAttrSelect, nameAs, nameTunnel:
		return true
	default:
		return false
	}
}

func paramAllowedAttrs(name string) bool {
	switch name {
	case xslAttrName, xslAttrSelect, nameAs, xslAttrRequired, nameTunnel, nameStatic:
		return true
	default:
		return false
	}
}

func variableAllowedAttrs(name string) bool {
	switch name {
	case xslAttrName, xslAttrSelect, nameAs, nameStatic, xslAttrVisibility:
		return true
	default:
		return false
	}
}

func lreAllowedXSLTAttrs(name string) bool {
	switch name {
	case nameUseAttributeSets, nameExpandText, nameXPathDefaultNamespace, nameExcludeResultPrefixes,
		nameExtensionElementPrefixes, xslAttrVersion, lexicon.AttrType, nameValidation,
		nameDefaultCollation, nameDefaultMode, nameDefaultValidation, nameInheritNamespaces,
		xslAttrUseWhen:
		return true
	default:
		return false
	}
}

// validateBooleanAttr checks that a boolean attribute value is valid xs:boolean.
// Valid values are "yes", "no", "true", "false", "1", "0" (with optional whitespace).
// Returns XTSE0020 if the value is not valid.
func validateBooleanAttr(elemName, attrName, value string) error {
	if _, ok := parseXSDBool(value); !ok {
		return staticError(errCodeXTSE0020, "%q is not a valid value for %s/@%s", value, elemName, attrName)
	}

	return nil
}

func attributeNames(names ...string) func(string) bool {
	return func(name string) bool { return slices.Contains(names, name) }
}

// validateXSLTAttrs checks that an XSLT element has only allowed unprefixed attributes
// and no attributes in the XSLT namespace. Returns XTSE0090 for unknown attributes.
// Standard attributes (use-when, expand-text, etc.) are always allowed per XSLT 3.0 §3.5.
// In forwards-compatible mode (version > 3.0), unknown attributes are silently ignored
// per XSLT 3.0 §3.8.
func (c *compiler) validateXSLTAttrs(ctx context.Context, elem *xdm.Element, allowed func(string) bool) error {
	if c.stylesheet.processorLanguage() >= processorXSLT20 {
		if err := checkComponentNames(elem, c.stylesheet.processorLanguage()); err != nil {
			return err
		}
	}

	if err := c.checkDefaultModeAttribute(ctx, elem); err != nil {
		return err
	}

	fc := c.forwardsCompatible(c.effectiveVersion)
	if !fc {
		// Also check the element's own version attribute
		if elemVer := getAttr(elem, xslAttrVersion); elemVer != "" {
			fc = c.forwardsCompatible(elemVer)
		}
	}

	for _, attr := range elem.Attributes() {
		// Attributes in the XSLT namespace are not allowed on XSLT elements
		if attr.URI() == lexicon.NamespaceXSLT {
			if fc {
				continue
			}

			return staticError(errCodeXTSE0090,
				"attribute %q in the XSLT namespace is not allowed on xsl:%s", attr.LocalName(), elem.LocalName())
		}
		// Skip attributes in other (non-null) namespaces — those are extension attributes
		if attr.URI() != "" {
			continue
		}

		name := attr.LocalName()
		if name == nameDefaultValidation && c.stylesheet.schemaImportsEnabled {
			if err := checkDefaultValidation(attr.Value()); err != nil {
				return err
			}
		}
		// Shadow attributes (prefixed with _) are compile-time AVTs
		if isShadowAttributeName(name) {
			continue
		}

		if allowed(name) {
			continue
		}

		if xsltStandardAttrs(name) {
			continue
		}

		if fc {
			continue
		}

		return staticError(errCodeXTSE0090,
			"attribute %q is not allowed on xsl:%s", name, elem.LocalName())
	}

	return nil
}

// checkTypeAttrSchemaAware verifies that the type attribute is only used when
// the stylesheet has imported at least one schema, unless typeName resolves to
// a built-in XSD type (xs: / xsd: namespace). Returns XTSE0215 otherwise.
func (c *compiler) checkTypeAttrSchemaAware(_ context.Context, elemName, typeName string) error {
	if !c.stylesheet.schemaAware {
		if isBuiltinXSDTypeName(typeName, c.nsBindings) {
			return nil
		}

		return staticError(errCodeXTSE0215, "%s/@type requires a schema import (xsl:import-schema)", elemName)
	}

	resolved := resolveXSDTypeNameNS(typeName, c.nsBindings, c.xpathDefaultNS, c.hasXPathDefaultNS)
	if resolved == lexicon.XSUntypedAtomic {
		return nil
	}

	if resolved == lexicon.XSUntyped {
		if elemName == "xsl:attribute" {
			return staticError("XTSE1530", "xsl:attribute/@type %q must be a simple type", typeName)
		}

		return nil
	}

	name := schematypes.ExpandedName(resolved)

	info, found := c.stylesheet.typeValidationSchema(name).LookupType(name)
	if !found {
		return staticError("XTSE1520", "%s/@type %q is not an in-scope schema type", elemName, typeName)
	}

	if elemName == "xsl:attribute" && info.Complex {
		return staticError("XTSE1530", "xsl:attribute/@type %q must be a simple type", typeName)
	}

	return nil
}

func (c *compiler) compileInstruction(ctx context.Context, elem *xdm.Element) (instruction, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	// Push element-local namespace declarations into scope
	saved := c.pushElementNamespaces(ctx, elem)
	defer func() { c.nsBindings = saved }()

	include, err := c.instructionUseWhen(ctx, elem)
	if err != nil {
		return nil, err
	}

	if !include {
		return nil, nil //nolint:nilnil // use-when=false omits the instruction without a compilation error.
	}

	if err := c.prepareInstructionAttributes(ctx, elem); err != nil {
		return nil, err
	}

	if err := c.checkDefaultModeAttribute(ctx, elem); err != nil {
		return nil, err
	}

	// Handle version inheritance. On an XSLT element this is the unqualified
	// version attribute; on a literal result element it is xsl:version (an
	// unqualified version there is a result attribute, not an XSLT version).
	defer c.pushElementVersion(elem)()

	// Handle expand-text inheritance (check both unprefixed and xsl:-prefixed for LREs)
	savedExpandText := c.expandText

	if err := c.setInstructionExpandText(elem); err != nil {
		return nil, err
	}

	defer func() { c.expandText = savedExpandText }()

	// Handle per-instruction xpath-default-namespace
	// On XSLT elements: check unprefixed attribute.
	// On LREs: only check xsl:-prefixed (in XSLT namespace).
	savedXPathDefaultNS := c.xpathDefaultNS

	savedHasXPathDefaultNS := c.hasXPathDefaultNS
	hasLocalXPNS := c.setInstructionXPathDefaultNS(elem)

	defer func() {
		c.xpathDefaultNS = savedXPathDefaultNS
		c.hasXPathDefaultNS = savedHasXPathDefaultNS
	}()

	savedDefaultCollation := c.defaultCollation

	if err := c.setInstructionDefaultCollation(elem); err != nil {
		return nil, err
	}

	defer func() { c.defaultCollation = savedDefaultCollation }()

	restorePolicy, err := c.pushResultNamespacePolicy(elem)
	if err != nil {
		return nil, err
	}
	defer restorePolicy()

	inst, decorate, err := c.compileInstructionPayload(ctx, elem)
	if err != nil {
		return nil, err
	}

	if !decorate {
		return inst, nil
	}

	c.setInstructionXPathNS(ctx, inst, hasLocalXPNS)
	c.recordInstructionSource(elem, inst)
	// Wrap in collation scope if default-collation changed on this element.
	// This ensures the runtime ec.defaultCollation is set correctly for
	// XPath expressions evaluated by the wrapped instruction.
	if c.defaultCollation != savedDefaultCollation {
		inst = &collationScopeInst{
			DefaultCollation: c.defaultCollation,
			Inner:            inst,
		}
	}

	return inst, nil
}

// compileInstructionPayload distinguishes fallback instructions that return
// directly from normal instructions whose static context and source are recorded.
func (c *compiler) compileInstructionPayload(ctx context.Context, elem *xdm.Element) (instruction, bool, error) {
	if elem.URI() == lexicon.NamespaceXSLT {
		if c.stylesheet.processorLanguage() == processorXSLT10 {
			if _, known := lookupXSLT10Attribute(elem.LocalName()); !known {
				inst, err := c.compileForwardsCompat(ctx, elem)
				return inst, false, err
			}
		}

		if c.stylesheet.processorLanguage() == processorXSLT20 && unavailableInstruction(elem.LocalName(), processorXSLT20) && c.forwardsCompatible(c.effectiveVersion) {
			inst, err := c.compileForwardsCompat(ctx, elem)
			return inst, false, err
		}

		inst, err := c.compileXSLTInstruction(ctx, elem)

		return inst, true, err
	}

	if uri := elem.URI(); uri != "" && c.extensionURIs != nil {
		if _, isExt := c.extensionURIs[uri]; isExt {
			if c.stylesheet.supportsLegacySaxonOutput(uri, elem.LocalName()) {
				inst, err := c.compileResultDocument(ctx, elem)

				return inst, true, err
			}

			inst, err := c.compileFallback(ctx, elem)

			return inst, false, err
		}
	}

	inst, err := c.compileLiteralResultElement(ctx, elem)

	return inst, true, err
}

func (ss *Stylesheet) supportsLegacySaxonOutput(uri, local string) bool {
	return ss.legacyExtensions && ss.processorLanguage() >= processorXSLT20 &&
		uri == "http://icl.com/saxon" && local == nameOutput
}

func (c *compiler) instructionUseWhen(ctx context.Context, elem *xdm.Element) (bool, error) {
	if elem.URI() == lexicon.NamespaceXSLT {
		if value := getAttr(elem, xslAttrUseWhen); value != "" {
			return c.evaluateUseWhen(ctx, value)
		}
	} else if value, present := elem.GetAttributeNS(xslAttrUseWhen, lexicon.NamespaceXSLT); present {
		return c.evaluateUseWhen(ctx, value)
	}

	return true, nil
}

func (c *compiler) prepareInstructionAttributes(ctx context.Context, elem *xdm.Element) error {
	if elem.URI() != lexicon.NamespaceXSLT {
		return nil
	}

	if err := c.resolveShadowAttributes(ctx, elem); err != nil {
		return err
	}

	return c.validateKnownElementAttributes(ctx, elem)
}

// Validate the shared REC vocabulary at each compilation boundary, after
// use-when exclusion and shadow evaluation. Unknown future instructions retain
// their existing fallback path; unknown attributes obey forwards compatibility.
func (c *compiler) validateKnownElementAttributes(ctx context.Context, elem *xdm.Element) error {
	name := elem.LocalName()
	if name == lexicon.XSLTElementTransform {
		name = nameStylesheet
	}

	definition, known := lookupXSLTElement(name)
	if !known {
		return nil
	}

	if _, allowValidation := definition.attrs[nameValidation]; allowValidation {
		if _, allowType := definition.attrs[lexicon.AttrType]; allowType {
			if err := checkValidationTypeExclusive(elem, ""); err != nil {
				return err
			}
		}
	}

	return c.validateXSLTAttrs(ctx, elem, func(attribute string) bool {
		metadata, declared := definition.attrs[attribute]
		return declared && !metadata.removed30
	})
}

func (c *compiler) setInstructionExpandText(elem *xdm.Element) error {
	if et, hasET := elem.GetAttribute(nameExpandText); elem.URI() == lexicon.NamespaceXSLT && hasET {
		if v, ok := parseXSDBool(et); ok {
			c.expandText = v
		} else if elem.URI() == lexicon.NamespaceXSLT {
			// XTSE0020: invalid boolean value for expand-text on XSLT element
			return staticError(errCodeXTSE0020, "%q is not a valid value for xsl:%s/@expand-text", et, elem.LocalName())
		}
	} else if et, ok := elem.GetAttributeNS(nameExpandText, lexicon.NamespaceXSLT); ok {
		if v, ok := parseXSDBool(et); ok {
			c.expandText = v
		} else {
			// XTSE0020: invalid boolean value for xsl:expand-text on LRE
			return staticError(errCodeXTSE0020, "%q is not a valid value for xsl:expand-text", et)
		}
	}

	return nil
}

func (c *compiler) setInstructionXPathDefaultNS(elem *xdm.Element) bool {
	hasLocalXPNS := false

	if elem.URI() == lexicon.NamespaceXSLT {
		if xdn, ok := elem.GetAttribute(nameXPathDefaultNamespace); ok {
			c.xpathDefaultNS = xdn
			c.hasXPathDefaultNS = true
			hasLocalXPNS = true
		}
	} else if xdn, ok := elem.GetAttributeNS(nameXPathDefaultNamespace, lexicon.NamespaceXSLT); ok {
		c.xpathDefaultNS = xdn
		c.hasXPathDefaultNS = true
		hasLocalXPNS = true
	}

	return hasLocalXPNS
}

func (c *compiler) setInstructionDefaultCollation(elem *xdm.Element) error {
	collation, err := c.declarationDefaultCollation(elem)
	if err != nil {
		return err
	}

	c.defaultCollation = collation

	return nil
}

func (c *compiler) setInstructionExtensionURIs(elem *xdm.Element) {
	eep := getAttr(elem, nameExtensionElementPrefixes)

	if elem.URI() != lexicon.NamespaceXSLT {
		eep, _ = elem.GetAttributeNS(nameExtensionElementPrefixes, lexicon.NamespaceXSLT)
	}

	if eep == "" {
		return
	}

	newExtURIs := make(map[string]struct{})
	maps.Copy(newExtURIs, c.extensionURIs)

	for prefix := range strings.FieldsSeq(eep) {
		if prefix == lexicon.ModeDefault {
			prefix = ""
		}

		if uri := c.nsBindings[prefix]; uri != "" {
			newExtURIs[uri] = struct{}{}
		}
	}

	c.extensionURIs = newExtURIs
}

func (c *compiler) recordInstructionSource(elem *xdm.Element, inst instruction) {
	// Record source location for $err:line-number / $err:module in xsl:catch
	if si, ok := inst.(interface{ setSourceInfo(int, string, bool) }); ok {
		module := ""
		if doc := elem.OwnerDocument(); doc != nil {
			module = doc.URL()
		}

		si.setSourceInfo(elem.Line(), module, c.backwardsCompatible())
	}
	// Compute effective static base URI from xml:base on the stylesheet element.
	// This is set generically so that static-base-uri() returns the correct
	// value for any XSLT instruction or LRE that carries xml:base.
	if effectiveBase := stylesheetBaseURI(elem, c.baseURI, c.moduleRoot); effectiveBase != c.baseURI {
		if si, ok := inst.(interface{ getStaticBaseURI() string }); ok {
			// Only set if not already set by a specific compile function
			if si.getStaticBaseURI() == "" {
				if setter, ok2 := inst.(interface{ setStaticBaseURI(string) }); ok2 {
					setter.setStaticBaseURI(effectiveBase)
				}
			}
		}
	}
}

// setInstructionXPathNS stores the current xpath-default-namespace on
// instructions that embed xpathNS.
func (c *compiler) setInstructionXPathNS(_ context.Context, inst instruction, hasLocal bool) {
	set := func(ns *xpathNS) {
		ns.XPathDefaultNS = c.xpathDefaultNS
		// Mark as set when either explicitly declared locally or inherited non-empty
		ns.HasXPathDefaultNS = hasLocal || c.xpathDefaultNS != ""
		ns.HasLocalXPathDefaultNS = hasLocal
	}

	switch v := inst.(type) {
	case *applyTemplatesInst:
		set(&v.xpathNS)
	case *ifInst:
		set(&v.xpathNS)
	case *valueOfInst:
		set(&v.xpathNS)
	case *forEachInst:
		set(&v.xpathNS)
	case *chooseInst:
		set(&v.xpathNS)
	case *evaluateInst:
		set(&v.xpathNS)
	case *literalResultElement:
		set(&v.xpathNS)
	case *variableInst:
		set(&v.xpathNS)
		v.HasXPathDefaultNS = c.hasXPathDefaultNS
	}
}

// validateDescendantUseWhen recursively validates use-when XPath expressions
// on all descendant elements. This is used for elements like xsl:fallback whose
// children are not compiled but whose use-when expressions must still be
// syntactically valid per XSLT 3.0.
func (c *compiler) validateDescendantUseWhen(ctx context.Context, parent *xdm.Element) error {
	for child := range xdm.Children(parent) {
		childElem, ok := child.(*xdm.Element)
		if !ok {
			continue
		}
		// Check use-when on XSLT elements and xsl:use-when on LREs
		var uw string
		if childElem.URI() == lexicon.NamespaceXSLT {
			uw = getAttr(childElem, xslAttrUseWhen)
		} else {
			uw, _ = childElem.GetAttributeNS(xslAttrUseWhen, lexicon.NamespaceXSLT)
		}

		if uw != "" {
			if _, err := c.evaluateUseWhen(ctx, uw); err != nil {
				return err
			}
		}

		if err := c.validateDescendantUseWhen(ctx, childElem); err != nil {
			return err
		}
	}

	return nil
}

// evaluateUseWhen evaluates a use-when XPath expression at compile time.
// Returns (true, nil) to include the element, (false, nil) to exclude,
// or (false, error) to propagate a compile-time error.
// Provides XSLT static context functions: function-available, system-property,
// type-available, element-available per XSLT 3.0 §3.14.
func (c *compiler) evaluateUseWhen(ctx context.Context, expr string) (bool, error) {
	compiled, err := xpath.NewCompiler().Context(ctx).Language(c.stylesheet.xpathVersion(), c.xpathNamespaces(c.nsBindings)).Compile(expr)
	if err != nil {
		if failure := preserveControlFailure(ctx, err); failure != nil {
			return false, failure
		}

		code := lexicon.ErrXPST0003
		if detail, ok := errors.AsType[*xdm.Error](err); ok {
			code = detail.Code
		}

		return false, staticErrorCause(code, err,
			"invalid XPath expression in use-when: %s: %v", expr, err)
	}

	compiled = compiled.BindNamespaceContext(c.xpathNamespaces(c.nsBindings), c.nsBindings[""])

	eval := c.useWhenEvaluator(ctx)
	if c.stylesheet.processorLanguage() >= processorXSLT20 {
		if err := eval.ValidateExpression(ctx, compiled); err != nil {
			return false, err
		}
	}

	result, err := eval.Evaluate(ctx, compiled, nil)
	if err != nil {
		// Propagate all errors from use-when evaluation.
		// XSLT 3.0 spec requires static errors (XPST0003, XPST0008,
		// XPST0017, XPST0051, XPST0081) and dynamic errors to be reported.
		return false, err
	}

	b, err := result.EBV()
	if err != nil {
		return false, err
	}

	return b, nil
}

// pushElementNamespaces adds namespace declarations from elem to nsBindings
// and to the stylesheet's runtime namespace map. Returns previous nsBindings
// for restoring.
func (c *compiler) pushElementNamespaces(_ context.Context, elem *xdm.Element) map[string]string {
	nsList := elem.Namespaces()
	if len(nsList) == 0 {
		return c.nsBindings
	}

	saved := c.nsBindings
	newBindings := make(map[string]string, len(saved)+len(nsList))
	maps.Copy(newBindings, saved)

	for _, ns := range nsList {
		prefix := ns.Prefix()
		uri := ns.URI()
		newBindings[prefix] = uri
		// Also add to stylesheet namespaces for runtime XPath evaluation,
		// but only for prefixes not already declared at a higher scope.
		// Local redeclarations (e.g. xmlns:x="..." on a literal result
		// element inside a template) must not overwrite the top-level
		// stylesheet binding that user-defined functions are registered under.
		if _, exists := c.stylesheet.namespaces[prefix]; !exists {
			c.stylesheet.namespaces[prefix] = uri
		}
	}

	c.nsBindings = newBindings

	return saved
}

func (c *compiler) compileXSLTInstruction(ctx context.Context, elem *xdm.Element) (instruction, error) {
	switch elem.LocalName() {
	case lexicon.XSLTElementApplyTemplates, lexicon.XSLTElementCallTemplate, lexicon.XSLTElementIf, lexicon.XSLTElementChoose,
		lexicon.XSLTElementForEach, lexicon.XSLTElementVariable, lexicon.XSLTElementParam, lexicon.XSLTElementPerformSort,
		lexicon.XSLTElementNextMatch, lexicon.XSLTElementApplyImports, lexicon.XSLTElementImport, lexicon.XSLTElementInclude:
		return c.compileTemplateControlInstruction(ctx, elem)
	case lexicon.XSLTElementValueOf, lexicon.XSLTElementText, lexicon.XSLTElementElement, lexicon.XSLTElementAttribute,
		lexicon.XSLTElementComment, lexicon.XSLTElementProcessingInstruction, lexicon.XSLTElementCopy, lexicon.XSLTElementCopyOf,
		lexicon.XSLTElementNumber, lexicon.XSLTElementNamespace, lexicon.XSLTElementSequence, lexicon.XSLTElementDocument:
		return c.compileNodeInstruction(ctx, elem)
	case lexicon.XSLTElementMessage:
		return c.compileMessage(ctx, elem)
	case lexicon.XSLTElementResultDocument:
		return c.compileResultDocument(ctx, elem)
	case lexicon.XSLTElementWherePopulated:
		// xsl:where-populated: execute body and only include if non-empty
		body, err := c.compileChildren(ctx, elem)
		if err != nil {
			return nil, err
		}

		return &wherePopulatedInst{Body: body}, nil
	case lexicon.XSLTElementOnEmpty, lexicon.XSLTElementOnNonEmpty:
		return c.compileConditionalContent(ctx, elem)
	case lexicon.XSLTElementTry:
		return c.compileTry(ctx, elem)
	case lexicon.XSLTElementForEachGroup:
		return c.compileForEachGroup(ctx, elem)
	case lexicon.XSLTElementMap:
		return c.compileMap(ctx, elem)
	case lexicon.XSLTElementMapEntry:
		return c.compileMapEntry(ctx, elem)
	case lexicon.XSLTElementSort:
		// XTSE0010: xsl:sort is only allowed as a child of xsl:apply-templates,
		// xsl:for-each, xsl:for-each-group, or xsl:perform-sort.
		// Those instructions handle xsl:sort directly; if we reach here, xsl:sort
		// appears in an invalid context (e.g. inside xsl:template body or xsl:call-template).
		return nil, staticError(errCodeXTSE0010,
			"xsl:sort is not allowed in this position")
	case lexicon.XSLTElementFallback:
		// xsl:fallback is only activated when the parent is unrecognized;
		// when we reach here the parent was recognized, so skip.
		// But we still need to validate use-when XPath on descendant elements
		// since use-when is evaluated during static analysis (XPST0003).
		if err := c.validateDescendantUseWhen(ctx, elem); err != nil {
			return nil, err
		}

		return nil, nil //nolint:nilnil // The declaration is checked statically and emits no runtime instruction.
	case lexicon.XSLTElementContextItem:
		return nil, staticError(errCodeXTSE0010, "xsl:context-item is only allowed as the first child of xsl:template")
	case lexicon.XSLTElementAssert:
		return c.compileAssert(ctx, elem)
	case lexicon.XSLTElementAnalyzeString:
		return c.compileAnalyzeString(ctx, elem)
	case lexicon.XSLTElementEvaluate:
		if c.stylesheet.dynamicEvaluationDisabled {
			fallback, err := c.compileFallback(ctx, elem)
			if err != nil {
				return nil, err
			}

			fallback.ErrorCode = errCodeXTDE3175

			return fallback, nil
		}

		return c.compileEvaluate(ctx, elem)
	case lexicon.XSLTElementSourceDocument, lexicon.XSLTElementIterate, lexicon.XSLTElementFork, lexicon.XSLTElementBreak,
		lexicon.XSLTElementNextIteration, lexicon.XSLTElementMerge:
		return c.compileStreamingInstruction(ctx, elem)
	case lexicon.XSLTElementMergeSource:
		// xsl:merge-source must be a direct child of xsl:merge
		return nil, staticError(errCodeXTSE0010, "xsl:merge-source must be a direct child of xsl:merge")
	case lexicon.XSLTElementMergeAction:
		// xsl:merge-action must be a direct child of xsl:merge
		return nil, staticError(errCodeXTSE0010, "xsl:merge-action must be a direct child of xsl:merge")
	case lexicon.XSLTElementMergeKey:
		// xsl:merge-key must be a direct child of xsl:merge-source
		return nil, staticError(errCodeXTSE0010, "xsl:merge-key must be a direct child of xsl:merge-source")
	case lexicon.XSLTElementOnCompletion:
		// xsl:on-completion must be a direct child of xsl:iterate — if we reach
		// here, it was encountered outside that context.
		return nil, staticError(errCodeXTSE0010, "xsl:on-completion must be a direct child of xsl:iterate")
	default:
		return c.compileUnknownXSLTInstruction(ctx, elem)
	}
}

// compileConditionalContent shares select-or-constructor compilation for the
// two conditional output instructions while retaining their distinct behavior.
func (c *compiler) compileConditionalContent(ctx context.Context, elem *xdm.Element) (instruction, error) {
	var (
		selectExpr *xpath.Expression
		body       []instruction
		err        error
	)

	if selectAttr, present := elem.GetAttribute(xslAttrSelect); present {
		if hasSignificantChildren(elem) {
			return nil, staticError(errCodeXTSE3185, "xsl:%s with @select must not have content other than xsl:fallback", elem.LocalName())
		}

		selectExpr, err = c.compileXPath(selectAttr, c.nsBindings)
	} else {
		body, err = c.compileChildren(ctx, elem)
	}

	if err != nil {
		return nil, err
	}

	if elem.LocalName() == lexicon.XSLTElementOnEmpty {
		return &onEmptyInst{Select: selectExpr, Body: body}, nil
	}

	return &onNonEmptyInst{Select: selectExpr, Body: body}, nil
}

func (c *compiler) compileNodeInstruction(ctx context.Context, elem *xdm.Element) (instruction, error) {
	switch elem.LocalName() {
	case lexicon.XSLTElementValueOf:
		return c.compileValueOf(ctx, elem)
	case lexicon.XSLTElementText:
		return c.compileText(ctx, elem)
	case lexicon.XSLTElementElement:
		return c.compileElement(ctx, elem)
	case lexicon.XSLTElementAttribute:
		return c.compileAttribute(ctx, elem)
	case lexicon.XSLTElementComment:
		return c.compileComment(ctx, elem)
	case lexicon.XSLTElementProcessingInstruction:
		return c.compilePI(ctx, elem)
	case lexicon.XSLTElementCopy:
		return c.compileCopy(ctx, elem)
	case lexicon.XSLTElementCopyOf:
		return c.compileCopyOf(ctx, elem)
	case lexicon.XSLTElementNumber:
		return c.compileNumber(ctx, elem)
	case lexicon.XSLTElementNamespace:
		return c.compileNamespace(ctx, elem)
	case lexicon.XSLTElementSequence:
		return c.compileSequence(ctx, elem)
	case lexicon.XSLTElementDocument:
		return c.compileDocument(ctx, elem)
	default:
		return c.compileUnknownXSLTInstruction(ctx, elem)
	}
}

func (c *compiler) compileTemplateControlInstruction(ctx context.Context, elem *xdm.Element) (instruction, error) {
	switch elem.LocalName() {
	case lexicon.XSLTElementApplyTemplates:
		return c.compileApplyTemplates(ctx, elem)
	case lexicon.XSLTElementCallTemplate:
		return c.compileCallTemplate(ctx, elem)
	case lexicon.XSLTElementIf:
		return c.compileIf(ctx, elem)
	case lexicon.XSLTElementChoose:
		return c.compileChoose(ctx, elem)
	case lexicon.XSLTElementForEach:
		return c.compileForEach(ctx, elem)
	case lexicon.XSLTElementVariable:
		return c.compileLocalVariable(ctx, elem)
	case lexicon.XSLTElementInclude:
		return nil, staticError(errCodeXTSE0170, "xsl:include must be a top-level declaration")
	case lexicon.XSLTElementImport:
		return nil, staticError(errCodeXTSE0190, "xsl:import must be a top-level declaration")
	case lexicon.XSLTElementParam:
		// XTSE0010: xsl:param is only allowed at the top of xsl:template,
		// xsl:function, or xsl:iterate. If we reach here, it means
		// xsl:param appears in a general sequence constructor context.
		return nil, staticError(errCodeXTSE0010,
			"xsl:param is not allowed in this position; it must appear at the start of xsl:template, xsl:function, or xsl:iterate")
	case lexicon.XSLTElementPerformSort:
		return c.compilePerformSort(ctx, elem)
	case lexicon.XSLTElementNextMatch:
		return c.compileNextMatch(ctx, elem)
	case lexicon.XSLTElementApplyImports:
		return c.compileApplyImports(ctx, elem)
	default:
		return c.compileUnknownXSLTInstruction(ctx, elem)
	}
}

func (c *compiler) compileStreamingInstruction(ctx context.Context, elem *xdm.Element) (instruction, error) {
	switch elem.LocalName() {
	case lexicon.XSLTElementSourceDocument:
		return c.compileSourceDocument(ctx, elem)
	case lexicon.XSLTElementIterate:
		return c.compileIterate(ctx, elem)
	case lexicon.XSLTElementFork:
		return c.compileFork(ctx, elem)
	case lexicon.XSLTElementBreak:
		return c.compileBreak(ctx, elem)
	case lexicon.XSLTElementNextIteration:
		return c.compileNextIteration(ctx, elem)
	case lexicon.XSLTElementMerge:
		return c.compileMerge(ctx, elem)
	default:
		return c.compileUnknownXSLTInstruction(ctx, elem)
	}
}

func (c *compiler) compileUnknownXSLTInstruction(ctx context.Context, elem *xdm.Element) (instruction, error) {
	// Forwards-compatible processing (XSLT 3.0 §3.8): if the effective
	// version > 3.0, unknown instructions are allowed and
	// xsl:fallback children are used at runtime.
	if c.forwardsCompatible(c.effectiveVersion) {
		return c.compileForwardsCompat(ctx, elem)
	}

	return nil, staticError(errCodeXTSE0010, "unknown XSLT instruction xsl:%s", elem.LocalName())
}

func (c *compiler) compileResultDocument(ctx context.Context, elem *xdm.Element) (instruction, error) {
	inst := &resultDocumentInst{}

	if href, present := elem.GetAttribute(lexicon.AttrHref); present {
		avt, err := c.compileAVT(href, c.nsBindings)
		if err != nil {
			return nil, err
		}

		inst.Href = avt
	}

	if err := validateResultDocumentOutputAttrs(elem); err != nil {
		return nil, err
	}

	if err := c.compileResultDocumentFormat(elem, inst); err != nil {
		return nil, err
	}

	inst.Method = getAttr(elem, lexicon.SerializationMethod)
	if is, present := elem.GetAttribute(lexicon.SerializationItemSeparator); present {
		inst.ItemSeparatorSet = true
		// item-separator="#absent" means explicitly absent (use default, blocks format inheritance)
		if is != itemSeparatorAbsentToken {
			avt, err := c.compileAVT(is, c.nsBindings)
			if err != nil {
				return nil, err
			}

			inst.ItemSeparator = avt
		}
	}

	if v := getAttr(elem, nameValidation); v != "" {
		if err := validateValidationAttr("xsl:result-document", v); err != nil {
			return nil, err
		}

		inst.Validation = c.validationMode(v)
	}

	if typeAttr := getAttr(elem, lexicon.AttrType); typeAttr != "" {
		inst.TypeName = resolveXSDTypeNameNS(typeAttr, c.nsBindings, c.xpathDefaultNS, c.hasXPathDefaultNS)
	}

	if ucm := getAttr(elem, lexicon.SerializationUseCharacterMaps); ucm != "" {
		for n := range strings.FieldsSeq(ucm) {
			inst.UseCharacterMaps = append(inst.UseCharacterMaps, resolveQName(n, c.nsBindings))
		}
	}

	if err := c.compileResultDocumentOutputAVTs(elem, inst); err != nil {
		return nil, err
	}

	if err := c.compileResultDocumentParameters(ctx, elem, inst); err != nil {
		return nil, err
	}

	if si := getAttr(elem, lexicon.SerializationSuppressIndentation); si != "" {
		names := strings.Fields(si)

		resolved := make([]string, len(names))
		for i, n := range names {
			resolved[i] = resolveQName(n, c.nsBindings)
		}

		inst.SuppressIndentation = resolved
	}

	body, err := c.compileChildren(ctx, elem)
	if err != nil {
		return nil, err
	}

	inst.Body = body
	inst.NSBindings = c.nsBindings

	return inst, nil
}

func (c *compiler) compileResultDocumentFormat(elem *xdm.Element, inst *resultDocumentInst) error {
	format, present := elem.GetAttribute(nameFormat)
	if !present {
		return nil
	}

	if !strings.ContainsAny(format, "{}") {
		format = strings.Trim(format, lexicon.XMLWhitespace)
		if format == "" {
			return staticError(errCodeXTDE1460, "xsl:result-document format must be a non-empty EQName")
		}

		if prefix, _, prefixed := strings.Cut(format, ":"); prefixed && xmlchar.IsValidQName(format) {
			if _, bound := resolvePrefixWithXML(prefix, nsResolverFromMap(c.nsBindings)); !bound {
				return staticError(errCodeXTSE0280, "prefix %q in result-document format has no namespace binding", prefix)
			}
		}

		inst.Format = format

		return nil
	}

	avt, err := c.compileAVT(format, c.nsBindings)
	if err != nil {
		return err
	}

	inst.FormatAVT = avt

	return nil
}

func (c *compiler) compileResultDocumentOutputAVTs(elem *xdm.Element, inst *resultDocumentInst) error {
	// Compile serialization parameter AVTs.
	for _, sp := range []struct {
		attr string
		dst  **avt
	}{
		{nameOutputVersion, &inst.OutputVersion},
		{lexicon.SerializationEncoding, &inst.Encoding},
		{lexicon.SerializationIndent, &inst.Indent},
		{lexicon.SerializationOmitXMLDeclaration, &inst.OmitXMLDeclaration},
		{lexicon.SerializationStandalone, &inst.Standalone},
		{lexicon.SerializationDoctypeSystem, &inst.DoctypeSystem},
		{lexicon.SerializationDoctypePublic, &inst.DoctypePublic},
		{lexicon.SerializationCDATASectionElements, &inst.CDATASectionElements},
		{lexicon.SerializationByteOrderMark, &inst.ByteOrderMark},
		{lexicon.SerializationMediaType, &inst.MediaType},
		{lexicon.SerializationHTMLVersion, &inst.HTMLVersion},
		{lexicon.SerializationIncludeContentType, &inst.IncludeContentType},
		{lexicon.SerializationAllowDuplicateNames, &inst.AllowDuplicateNames},
		{lexicon.SerializationUndeclarePrefixes, &inst.UndeclarePrefixes},
		{lexicon.SerializationEscapeURIAttributes, &inst.EscapeURIAttributes},
		{lexicon.SerializationJSONNodeOutputMethod, &inst.JSONNodeOutputMethodAVT},
		{lexicon.SerializationNormalizationForm, &inst.NormalizationForm},
		{lexicon.SerializationBuildTree, &inst.BuildTree},
	} {
		if v := getAttr(elem, sp.attr); v != "" {
			avt, err := c.compileAVT(v, c.nsBindings)
			if err != nil {
				return err
			}

			*sp.dst = avt
		}
	}
	// method attribute as avt (complements the static Method field)
	if v := getAttr(elem, lexicon.SerializationMethod); v != "" {
		avt, err := c.compileAVT(v, c.nsBindings)
		if err != nil {
			return err
		}

		inst.MethodAVT = avt
	}

	return nil
}

func (c *compiler) compileResultDocumentParameters(ctx context.Context, elem *xdm.Element, inst *resultDocumentInst) error {
	if pd, present := elem.GetAttribute(lexicon.SerializationParameterDocument); present {
		if strings.ContainsAny(pd, "{}") {
			avt, err := c.compileAVT(pd, c.nsBindings)
			if err != nil {
				return err
			}

			inst.ParameterDocAVT = avt
		} else {
			// Static parameter-document: load at compile time
			outDef := &OutputDef{}
			baseURI := stylesheetBaseURI(elem, c.baseURI, c.moduleRoot)

			_, presence, err := c.loadParameterDocument(ctx, outDef, baseURI, pd, false)
			if err != nil {
				return err
			}

			inst.ParameterDocOutputDef = outDef
			inst.ParameterDocPresence = presence
			// If the parameter-document sets the method, use it as the
			// compile-time method so isItemOutputMethod works.
			if outDef.Method != "" && inst.Method == "" {
				inst.Method = outDef.Method
			}
		}
	}

	return nil
}

// compileForwardsCompat requires fallback for an unknown XSLT instruction,
// including unreachable instructions (XSLT 2.0 §3.9 and XSLT 3.0 §3.10).
// XSLT 1.0 retains its dynamic failure when no fallback is instantiated.
func (c *compiler) compileForwardsCompat(ctx context.Context, elem *xdm.Element) (*fallbackInst, error) {
	inst, err := c.compileFallback(ctx, elem)
	if err != nil {
		return nil, err
	}

	if !inst.HasFallback && c.stylesheet.processorLanguage() >= processorXSLT20 {
		return nil, staticError(errCodeXTSE0010, "unknown XSLT instruction xsl:%s has no xsl:fallback", elem.LocalName())
	}

	return inst, nil
}

// Extension instructions and disabled xsl:evaluate defer a missing fallback
// error until evaluation. An empty xsl:fallback is still a valid fallback.
func (c *compiler) compileFallback(ctx context.Context, elem *xdm.Element) (*fallbackInst, error) {
	inst := &fallbackInst{
		Name: "xsl:" + elem.LocalName(),
	}
	for child := range xdm.Children(elem) {
		childElem, ok := child.(*xdm.Element)
		if !ok {
			continue
		}

		if childElem.URI() == lexicon.NamespaceXSLT && childElem.LocalName() == lexicon.XSLTElementFallback {
			body, include, err := c.compileFallbackBody(ctx, childElem)
			if err != nil {
				return nil, err
			}

			if !include {
				continue
			}

			inst.HasFallback = true

			inst.Body = append(inst.Body, body...)
		}
	}

	return inst, nil
}

// Structural fallback elements have the same inherited static context as other
// sequence constructors, even though they are not dispatched as instructions.
func (c *compiler) compileFallbackBody(ctx context.Context, elem *xdm.Element) ([]instruction, bool, error) {
	if len(elem.Namespaces()) > 0 {
		if err := xpath.Charge(ctx, len(c.nsBindings)+len(elem.Namespaces())); err != nil {
			return nil, false, err
		}
	}

	savedNamespaces := c.pushElementNamespaces(ctx, elem)
	defer func() { c.nsBindings = savedNamespaces }()

	include, err := c.instructionUseWhen(ctx, elem)
	if err != nil || !include {
		return nil, include, err
	}

	if err := c.prepareInstructionAttributes(ctx, elem); err != nil {
		return nil, false, err
	}

	_, restore := c.pushFlowClauseTextContext(elem)
	defer restore()

	if err := c.setInstructionExpandText(elem); err != nil {
		return nil, false, err
	}

	collation, extensions := c.defaultCollation, c.extensionURIs
	defer func() { c.defaultCollation, c.extensionURIs = collation, extensions }()

	if err := c.setInstructionDefaultCollation(elem); err != nil {
		return nil, false, err
	}

	c.setInstructionExtensionURIs(elem)

	if err := c.checkDefaultModeAttribute(ctx, elem); err != nil {
		return nil, false, err
	}

	body, err := c.compileChildren(ctx, elem)
	if err != nil {
		return nil, false, err
	}

	var block instruction = &fallbackInst{Name: "xsl:fallback", HasFallback: true, Body: body}
	c.recordInstructionSource(elem, block)

	if c.defaultCollation != collation {
		block = &collationScopeInst{DefaultCollation: c.defaultCollation, Inner: block}
	}

	return []instruction{block}, true, nil
}

// Validate direct sequence members before compiling their expressions.
// xsl:iterate consumes its own on-completion clause separately. Do not
// descend into extension payloads, inactive fallback or nested iterates.
func (c *compiler) validateSequenceMembers(parent *xdm.Element) error {
	if c.stylesheet.processorLanguage() < processorXSLT30 {
		return nil
	}

	for child := range xdm.Children(parent) {
		elem, ok := child.(*xdm.Element)
		if !ok || elem.URI() != lexicon.NamespaceXSLT {
			continue
		}

		switch elem.LocalName() {
		case lexicon.XSLTElementTemplate, lexicon.XSLTElementOnCompletion:
			return staticError(errCodeXTSE0010, "xsl:%s cannot appear in the sequence constructor of %s", elem.LocalName(), parent.Name())
		}
	}

	return nil
}

func (c *compiler) compileChildren(ctx context.Context, parent *xdm.Element) ([]instruction, error) {
	restorePolicy, err := c.pushResultNamespacePolicy(parent)
	if err != nil {
		return nil, err
	}
	defer restorePolicy()

	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// The parent's own version governs its content (§3.10). For an instruction
	// compiled via compileInstruction this is already in effect (redundant, same
	// value); for a structural child compiled directly by its parent loop
	// (xsl:otherwise, xsl:matching-substring, xsl:merge-action, xsl:fallback, …)
	// this is where its version takes effect, so a local version < 2.0 makes its
	// body backwards-compatible.
	defer c.pushElementVersion(parent)()

	// Structural clauses also supply the expand-text setting for their body.
	savedExpandText := c.expandText
	if err := c.setInstructionExpandText(parent); err != nil {
		return nil, err
	}
	defer func() { c.expandText = savedExpandText }()

	if err := c.validateSequenceMembers(parent); err != nil {
		return nil, err
	}

	state := &sequenceConstructorState{}

	for child := parent.FirstChild(); child != nil; child = child.NextSibling() {
		switch value := child.(type) {
		case *xdm.Element:
			inst, err := c.compileInstruction(ctx, value)
			if err != nil {
				return nil, err
			}

			if inst != nil {
				if err := state.add(inst); err != nil {
					return nil, err
				}
			}
		case *xdm.Text, *xdm.CDATASection:
			text, last := collectAdjacentStylesheetText(child)
			child = last

			if c.shouldStripText(ctx, text) {
				continue
			}

			if err := state.checkPosition(); err != nil {
				return nil, err
			}

			inst, err := c.compileLiteralTextAt(child, text)
			if err != nil {
				return nil, err
			}

			state.body = append(state.body, inst)
		}
	}

	return state.body, nil
}

func (c *compiler) compileLiteralText(text string) (*literalTextInst, error) {
	inst := &literalTextInst{Value: text}
	if c.expandText && strings.ContainsAny(text, "{}") {
		avt, err := c.compileAVT(text, c.nsBindings)
		if err != nil {
			return nil, err
		}

		inst.TVT = avt
	}

	return inst, nil
}

// compileBindingValue enforces the shared select/body rules for local variables
// and with-param bindings, before compiling either representation.
func (c *compiler) compileBindingValue(ctx context.Context, elem *xdm.Element, kind, name string) (*xpath.Expression, []instruction, error) {
	if selectAttr, present := elem.GetAttribute(xslAttrSelect); present {
		if err := c.validateEmptyElement(ctx, elem, kind); err != nil {
			return nil, nil, staticError(errCodeXTSE0620, "%s %q has both @select and content", kind, name)
		}

		expr, err := c.compileXPath(selectAttr, c.nsBindings)

		return expr, nil, err
	}

	body, err := c.compileChildren(ctx, elem)

	return nil, body, err
}

func (c *compiler) compileLocalVariable(ctx context.Context, elem *xdm.Element) (*variableInst, error) {
	name := getAttr(elem, xslAttrName)
	if name == "" {
		return nil, staticError(errCodeXTSE0010, "xsl:variable requires name attribute")
	}

	if err := c.checkQNamePrefix(ctx, name, "xsl:variable"); err != nil {
		return nil, err
	}

	asAttr := c.resolveAsType(ctx, getAttr(elem, nameAs))
	if err := c.validateAsSequenceType(ctx, elem, asAttr, "xsl:variable "+name); err != nil {
		return nil, err
	}

	expanded := resolveQName(name, c.nsBindings)
	if c.stylesheet.processorLanguage() == processorXSLT10 {
		// Section 11.5 forbids shadowing another local, including a
		// template parameter. Globals may be shadowed, so omit them.
		scope := variableScopeChecker{names: make(map[*xdm.Element]string)}

		visible, err := scope.visible(ctx, pendingVariableReference{node: elem, name: expanded})
		if err != nil {
			return nil, err
		}

		if visible {
			return nil, staticError(errCodeXTSE0010, "XSLT 1.0 local binding %q shadows another local binding", name)
		}
	}

	inst := &variableInst{
		Name: expanded,
		As:   asAttr,
	}
	if asAttr != "" {
		inst.TypeNamespaces = inScopeNamespaces(elem)
		if err := xpath.Charge(ctx, len(inst.TypeNamespaces)); err != nil {
			return nil, err
		}
	}

	// Capture xml:base for static base URI override during body/select evaluation.
	effectiveBase := stylesheetBaseURI(elem, c.baseURI, c.moduleRoot)
	if effectiveBase != c.baseURI {
		inst.StaticBaseURI = effectiveBase
	}

	selectExpr, body, err := c.compileBindingValue(ctx, elem, "xsl:variable", name)
	if err != nil {
		return nil, err
	}

	inst.Select = selectExpr
	inst.Body = body

	return inst, nil
}

func (c *compiler) compileMessage(ctx context.Context, elem *xdm.Element) (*messageInst, error) {
	inst := &messageInst{}

	if selectAttr, present := elem.GetAttribute(xslAttrSelect); present {
		expr, err := c.compileXPath(selectAttr, c.nsBindings)
		if err != nil {
			return nil, err
		}

		inst.Select = expr
	}
	// XSLT 3.0: both select and body content are allowed
	body, err := c.compileChildren(ctx, elem)
	if err != nil {
		return nil, err
	}

	inst.Body = body

	if termAttr, present := elem.GetAttribute(nameTerminate); present {
		avt, err := c.compileAVT(termAttr, c.nsBindings)
		if err != nil {
			return nil, err
		}
		// Validate literal values using the selected processor edition.
		if sv, ok := avt.staticValue(); ok {
			if _, valid := parseMessageTerminate(sv, c.stylesheet.processorLanguage() >= processorXSLT30); !valid {
				return nil, staticError(errCodeXTSE0020, "%q is not a valid value for xsl:message/@terminate", sv)
			}
		}

		inst.Terminate = avt
	}

	if errorCodeAttr, present := elem.GetAttribute(nameErrorCode); present {
		avt, err := c.compileMessageErrorCode(errorCodeAttr)
		if err != nil {
			return nil, err
		}

		inst.ErrorCode = avt
		inst.ErrorNamespaces = maps.Clone(c.nsBindings)
	}

	return inst, nil
}

// Literal prefixed QNames still require a declaration under XSLT 3.0 §5.1.1.
// Lexically invalid error codes retain the message-specific dynamic fallback.
func (c *compiler) compileMessageErrorCode(value string) (*avt, error) {
	code, err := c.compileAVT(value, c.nsBindings)
	if err != nil {
		return nil, err
	}

	if literal, known := code.staticValue(); known {
		literal = strings.Trim(literal, lexicon.XMLWhitespace)
		if xmlchar.IsValidQName(literal) {
			if prefix, _, prefixed := strings.Cut(literal, ":"); prefixed && c.nsBindings[prefix] == "" {
				return nil, staticError(errCodeXTSE0280, "undeclared error-code prefix %q", prefix)
			}
		}
	}

	return code, nil
}

func (c *compiler) compileMap(ctx context.Context, elem *xdm.Element) (*mapInst, error) {
	body, err := c.compileChildren(ctx, elem)
	if err != nil {
		return nil, err
	}

	return &mapInst{Body: body}, nil
}

func (c *compiler) compileMapEntry(ctx context.Context, elem *xdm.Element) (*mapEntryInst, error) {
	inst := &mapEntryInst{}

	keyAttr, hasKey := elem.GetAttribute(keyLocalName)
	if hasKey {
		expr, err := c.compileXPath(keyAttr, c.nsBindings)
		if err != nil {
			return nil, err
		}

		inst.Key = expr
	} else {
		return nil, staticError(errCodeXTSE0010, "xsl:map-entry requires key attribute")
	}

	selectAttr, hasSelect := elem.GetAttribute(xslAttrSelect)

	hasBody := hasSignificantChildren(elem)
	if hasSelect && hasBody {
		return nil, staticError(errCodeXTSE3280, "xsl:map-entry must not have both a select attribute and a sequence constructor body")
	}

	if hasSelect {
		expr, err := c.compileXPath(selectAttr, c.nsBindings)
		if err != nil {
			return nil, err
		}

		inst.Select = expr
	} else {
		body, err := c.compileChildren(ctx, elem)
		if err != nil {
			return nil, err
		}

		inst.Body = body
	}

	return inst, nil
}

// compileAssert compiles xsl:assert.
// Required attribute: test.
// Optional attributes: select, error-code.
// The body provides the error message if no select attribute is present.
func (c *compiler) compileAssert(ctx context.Context, elem *xdm.Element) (instruction, error) {
	testAttr, hasTest := elem.GetAttribute(lexicon.AttrTest)
	if !hasTest {
		return nil, staticError(errCodeXTSE0010, "xsl:assert requires a test attribute")
	}

	testExpr, err := c.compileXPath(testAttr, c.nsBindings)
	if err != nil {
		return nil, err
	}

	inst := &assertInst{Test: testExpr}

	// xpath-default-namespace
	if xdn := getAttr(elem, nameXPathDefaultNamespace); xdn != "" {
		inst.XPathDefaultNS = xdn
		inst.HasXPathDefaultNS = true
	}

	// error-code attribute
	if ec, present := elem.GetAttribute(nameErrorCode); present {
		code, err := c.compileMessageErrorCode(ec)
		if err != nil {
			return nil, err
		}

		inst.ErrorCode = code
		inst.ErrorNamespaces = maps.Clone(c.nsBindings)
	}

	// select attribute
	if sel, present := elem.GetAttribute(xslAttrSelect); present {
		selExpr, err := c.compileXPath(sel, c.nsBindings)
		if err != nil {
			return nil, err
		}

		inst.Select = selExpr
	}

	// Compile body (error message content)
	body, err := c.compileChildren(ctx, elem)
	if err != nil {
		return nil, err
	}

	inst.Body = body

	return inst, nil
}

// xsltStandardAttrs reports attributes permitted on every XSLT element.
func xsltStandardAttrs(name string) bool {
	switch name {
	case nameDefaultCollation, nameDefaultMode, nameDefaultValidation, nameExcludeResultPrefixes,
		nameExpandText, nameExtensionElementPrefixes, xslAttrUseWhen, nameXPathDefaultNamespace,
		xslAttrVersion:
		return true
	default:
		return false
	}
}

// isBuiltinXSDTypeName reports whether typeName refers to the built-in XSD
// namespace (http://www.w3.org/2001/XMLSchema). It recognises the conventional
// xs: and xsd: prefixes directly, and also resolves any other prefix via ns.
func isBuiltinXSDTypeName(typeName string, ns map[string]string) bool {
	if strings.HasPrefix(typeName, lexicon.PrefixXS+":") || strings.HasPrefix(typeName, lexicon.PrefixXSD+":") {
		return true
	}

	prefix, _, ok := strings.Cut(typeName, ":")
	if !ok {
		return false
	}

	uri, ok := ns[prefix]

	return ok && uri == lexicon.NamespaceXSD
}

func useWhenFunctionAvailable(ctx context.Context, args []xdm.Sequence, processor int) (xdm.Sequence, error) {
	name, err := introspectionArgumentName(ctx, args, xpath.NSFn, errCodeXTDE1400, processor)
	if err != nil {
		return nil, err
	}

	arity, valid := functionAvailableArity(args)
	if !valid {
		return xdm.SingleBoolean(false), nil
	}

	if function := xpath.FnRegisteredFunction(ctx, name.URI, name.Local); function != nil {
		return xdm.SingleBoolean(functionAvailableAtArity(function, arity)), nil
	}

	if name.URI == xpath.NSFn {
		switch name.Local {
		case fnNameFunctionAvailable, funcSystemProperty, fnNameTypeAvailable, fnNameElementAvailable:
			return xdm.SingleBoolean(xsltFunctionAcceptsArity(name.Local, arity) || arity < 0), nil
		case funcAvailableSystemProperties:
			return xdm.SingleBoolean(processor >= processorXSLT30 && (arity < 0 || arity == 0)), nil
		}
	}

	version := xpathProfile31
	if processor == processorXSLT20 {
		version = xpathProfile20
	}

	if processor == processorXSLT10 {
		version = xpathProfile10
	}

	return xdm.SingleBoolean(xpath.BuiltinFunctionAvailable(version, name.URI, name.Local, arity)), nil
}

// validateValidationAttr checks that the validation attribute value is one of
// the four legal values. Returns XTSE0020 for invalid values.
func validateValidationAttr(elemName, validation string) error {
	switch validation {
	case validationStrict, validationLax, validationPreserve, validationStrip:
		return nil
	default:
		return staticError(errCodeXTSE0020, "invalid value %q for %s/@validation: must be strict, lax, preserve, or strip", validation, elemName)
	}
}

func validateResultDocumentOutputAttrs(elem *xdm.Element) error {
	// Validate html-version: must be a decimal number if present and not an avt
	if hv := getAttr(elem, lexicon.SerializationHTMLVersion); hv != "" {
		if !strings.ContainsAny(hv, "{}") {
			if _, err := strconv.ParseFloat(hv, float64ParseBits); err != nil {
				return staticError(errCodeXTSE0020, "%q is not a valid value for xsl:result-document/@html-version", hv)
			}
		}
	}
	// Validate boolean output attributes on xsl:result-document.
	for _, boolAttr := range []string{
		lexicon.SerializationAllowDuplicateNames, lexicon.SerializationBuildTree, lexicon.SerializationByteOrderMark, lexicon.SerializationEscapeURIAttributes,
		lexicon.SerializationIncludeContentType, lexicon.SerializationIndent, lexicon.SerializationOmitXMLDeclaration, lexicon.SerializationUndeclarePrefixes,
	} {
		if v := getAttr(elem, boolAttr); v != "" {
			if !strings.ContainsAny(v, "{}") {
				if _, ok := parseXSDBool(v); !ok {
					return staticError(lexicon.ErrSEPM0016, "%q is not a valid value for xsl:result-document/@%s", v, boolAttr)
				}
			}
		}
	}
	// Validate standalone on xsl:result-document.
	if v := getAttr(elem, lexicon.SerializationStandalone); v != "" {
		if !strings.ContainsAny(v, "{}") {
			sv := strings.TrimSpace(v)
			switch sv {
			case lexicon.ValueYes, lexicon.ValueNo, lexicon.ValueOmit, lexicon.ValueTrue, lexicon.ValueFalse, booleanDigitTrue, booleanDigitFalse:
				// valid
			default:
				return staticError(lexicon.ErrSEPM0016, "%q is not a valid value for xsl:result-document/@standalone", v)
			}
		}
	}

	return nil
}

// collectAdjacentStylesheetText merges text/CDATA across comments and PIs,
// returning the final consumed text node for the caller's sibling traversal.
func collectAdjacentStylesheetText(first xdm.Node) (string, xdm.Node) {
	var buf strings.Builder
	buf.WriteString(xdm.CharacterData(first))
	last := first

	for next := first.NextSibling(); next != nil; next = next.NextSibling() {
		switch next.Type() {
		case xdm.CommentNode, xdm.ProcessingInstructionNode:
			continue
		case xdm.TextNode, xdm.CDATASectionNode:
			buf.WriteString(xdm.CharacterData(next))
			last = next
		default:
			return buf.String(), last
		}
	}

	return buf.String(), last
}

func checkValidationTypeExclusive(elem *xdm.Element, attributeNS string) error {
	_, validation := elem.GetAttributeNS(nameValidation, attributeNS)

	_, typeName := elem.GetAttributeNS(lexicon.AttrType, attributeNS)
	if validation && typeName {
		return staticError(errCodeXTSE1505, "%s: validation and type attributes are mutually exclusive", elem.Name())
	}

	return nil
}

func checkDefaultValidation(value string) error {
	if value == validationPreserve || value == validationStrip {
		return nil
	}

	return staticError(errCodeXTSE0020, "default-validation=%q must be preserve or strip", value)
}

type sequenceConstructorState struct {
	body          []instruction
	sawTerminator bool
	sawOnEmpty    bool
}

func (state *sequenceConstructorState) checkPosition() error {
	if state.sawTerminator {
		return staticError(errCodeXTSE3120, "no instruction may follow xsl:break or xsl:next-iteration")
	}

	if state.sawOnEmpty {
		return staticError(errCodeXTSE0010, "xsl:on-empty must be the last instruction in a sequence constructor")
	}

	return nil
}

func (state *sequenceConstructorState) add(inst instruction) error {
	if err := state.checkPosition(); err != nil {
		return err
	}

	state.body = append(state.body, inst)

	// Retain lexical collation scopes in the body, but classify the instruction
	// they contain when enforcing sequence-constructor ordering.
	for {
		scope, wrapped := inst.(*collationScopeInst)
		if !wrapped {
			break
		}

		inst = scope.Inner
	}

	switch inst.(type) {
	case *breakInst, *nextIterationInst:
		state.sawTerminator = true
	case *onEmptyInst:
		state.sawOnEmpty = true
	}

	return nil
}
