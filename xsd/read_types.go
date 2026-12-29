// Derived from github.com/lestrrat-go/helium v0.12.0. Copyright (c) 2015 lestrrat.
// MIT License; see licenses/MIT-helium.txt at the repository root.

package xsd

import (
	"context"
	"fmt"
	"maps"

	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/transform/pattern"
	"github.com/skarm/xmlsec/internal/transform/xdm"
	"github.com/skarm/xmlsec/internal/transform/xdm/lexical"
)

func (c *compiler) parseNamedComplexType(ctx context.Context, elem *xdm.Element) error {
	component := globalComplexTypeComponent(collapsedAttr(elem, attrName))

	name, ok, err := c.readRequiredTopLevelNCName(ctx, elem, "xsd: named complexType missing name", component, true)
	if err != nil || !ok {
		return err
	}

	qn := schemaQName{Local: name, NS: c.schema.targetNamespace}

	// Check for a duplicate global type BEFORE parsing the body, so a rejected
	// component leaves no stale refs/state behind that would produce unrelated
	// follow-on errors. An xs:redefine override that was validated and consumed
	// by the redefine loop is pre-authorized and skips the report.
	if _, exists := c.schema.types[qn]; exists && !c.redefineConsumed(redefineKindComplexType, qn) {
		c.reportDuplicateComponent(ctx, elem, "complexType", "A global type definition", qn)
		return nil
	}

	td, err := c.parseComplexType(ctx, elem, false)
	if err != nil {
		return err
	}

	td.Name = qn
	td.Abstract = c.readBooleanAttr(ctx, elem, attrAbstract)

	// Parse final attribute with schema default.
	if hasAttr(elem, attrFinal) {
		td.Final = parseElemFinalFlags(getAttr(elem, attrFinal))
		td.FinalSet = true
	} else {
		td.Final = c.schema.finalDefault & (finalExtension | finalRestriction)
	}

	c.recordTypeDefSource(td, elem.Line(), false, elem.LocalName())
	c.typeKinds[td.Name] = redefineKindComplexType
	c.schema.types[td.Name] = td

	return nil
}

func (c *compiler) parseNamedSimpleType(ctx context.Context, elem *xdm.Element) error {
	name, ok, err := c.readRequiredTopLevelNCName(ctx, elem, "xsd: named simpleType missing name", componentLocalSimpleType, true)
	if err != nil || !ok {
		return err
	}

	qn := schemaQName{Local: name, NS: c.schema.targetNamespace}

	// Check for a duplicate global type BEFORE parsing the body, so a rejected
	// component leaves no stale refs/state behind that would produce unrelated
	// follow-on errors. An xs:redefine override that was validated and consumed
	// by the redefine loop is pre-authorized and skips the report.
	if _, exists := c.schema.types[qn]; exists && !c.redefineConsumed(redefineKindSimpleType, qn) {
		c.reportDuplicateComponent(ctx, elem, "simpleType", "A global type definition", qn)
		return nil
	}

	td, err := c.parseSimpleType(ctx, elem, false)
	if err != nil {
		return err
	}

	td.Name = qn

	// Parse final attribute with schema default.
	if hasAttr(elem, attrFinal) {
		td.Final = parseFinalFlags(getAttr(elem, attrFinal))
		td.FinalSet = true
	} else {
		// XSD 1.1 (spec bug 2074): "extension" is a valid member of a simple
		// type's {final}, so finalDefault="extension" reaches a simple type and
		// blocks a simpleContent extension of it. XSD 1.0 masks extension out.
		mask := finalRestriction | finalList | finalUnion
		if c.version == Version11 {
			mask |= finalExtension
		}

		td.Final = c.schema.finalDefault & mask
	}

	c.recordTypeDefSource(td, elem.Line(), false, elem.LocalName())
	c.typeKinds[td.Name] = redefineKindSimpleType
	c.schema.types[td.Name] = td

	return nil
}

func (c *compiler) recordAttrGroupRef(td *typeDefinition, qn schemaQName, src attrGroupRefUseSource) {
	c.attrGroupRefs[td] = append(c.attrGroupRefs[td], qn)
	c.attrGroupRefUseSources[td] = append(c.attrGroupRefUseSources[td], src)
}

func (c *compiler) parseComplexType(ctx context.Context, elem *xdm.Element, local bool) (*typeDefinition, error) {
	td := &typeDefinition{IsComplex: true}
	c.recordTypeDefSource(td, elem.Line(), true, elem.LocalName())

	component := componentLocalComplexType
	if !local {
		component = globalComplexTypeComponent(collapsedAttr(elem, attrName))
	}

	// A LOCAL (anonymous/inline) xs:complexType — one whose parent is an element
	// or an xs:alternative — must NOT carry a @name (XSD Structures §3.4.2:
	// localComplexType has no {name}). Only a top-level complexType (child of
	// xs:schema/xs:redefine/xs:override) is named. Version-independent XSD rule;
	// report-and-continue so the body still parses. The prohibition fires only for a
	// GENUINELY-PRESENT (collapse-non-empty) @name (via ncnameCompanionUsable); a
	// present-but-collapse-empty @name (""/whitespace-only, xs:NCName collapses) is
	// instead the one invalid-NCName value diagnostic with no "must not have a name"
	// secondary, so present-empty ≡ whitespace-only.
	if local && c.filename != "" && c.ncnameCompanionUsable(ctx, elem, elemComplexType) {
		c.schemaError(ctx, schemaComponentError(c.diagSource(), elem.Line(),
			elem.LocalName(), component,
			"A local complexType definition must not have a 'name' attribute."))
	}

	// The @block and @final attributes on a complexType are both of type
	// (#all | List of (extension | restriction)) (XSD Structures §3.4.2). Neither
	// admits 'substitution' (that value belongs to element declarations only), nor
	// 'list'/'union' (simpleType only), so any such token is a schema-representation
	// error. isValidFinal encodes exactly the {extension, restriction} set. This is
	// a version-independent XSD rule (enforced in both XSD 1.0 and 1.1). Presence is
	// detected with hasAttr so an explicit empty value (a valid empty list) is not
	// mistaken for a bad one.
	if c.filename != "" {
		for _, ba := range []string{attrBlock, attrFinal} {
			if hasAttr(elem, ba) {
				if v := getAttr(elem, ba); !isValidFinal(v) {
					c.schemaError(ctx, schemaComponentError(c.diagSource(), elem.Line(),
						elem.LocalName(), component,
						"The value '"+v+"' of attribute '"+ba+"' is not valid. Expected is '(#all | List of (extension | restriction))'."))
				}
			}
		}
	}

	// The complex type's {prohibited substitutions} (block): the @block value
	// (only present on a top-level complexType) folded with the schema-level
	// blockDefault, masked to {extension, restriction} (substitution belongs to
	// element declarations). cvc-elt.4.3 unions this with the element's block when
	// checking an xsi:type derivation. Version-independent; a type silent on block
	// (including every anonymous complexType) picks up blockDefault.
	if hasAttr(elem, attrBlock) {
		td.Block = parseBlockFlags(getAttr(elem, attrBlock)) & (blockExtension | blockRestriction)
		td.BlockSet = true
	} else {
		td.Block = c.schema.blockDefault & (blockExtension | blockRestriction)
	}

	if c.readBooleanAttr(ctx, elem, "mixed") {
		td.ContentType = contentTypeMixed
	}

	defaultAttrsApply := c.version == Version11
	if c.version == Version11 {
		if hasAttr(elem, attrDefaultAttrsApply) {
			defaultAttrsApply = c.readBooleanAttr(ctx, elem, attrDefaultAttrsApply)
		}
	}

	if err := c.readComplexTypeChildren(ctx, elem, td, component); err != nil {
		return nil, err
	}

	// XSD 1.1: capture the schema-level <xs:defaultOpenContent> active in this
	// type's OWN document for resolveOpenContent to apply, but only when the type
	// has no explicit <xs:openContent> (default open content is per-document and
	// suppressed by an explicit openContent, including mode="none").
	if c.version == Version11 && !td.openContentExplicit {
		td.pendingDefaultOpenContent = c.defaultOpenContent
	}

	// If no content model and not mixed, ContentTypeEmpty is the default (no children).
	// Attribute declarations do not change the content type.
	if defaultAttrsApply && c.schema.defaultAttrsSet {
		c.recordAttrGroupRef(td, c.schema.defaultAttributes, c.schema.defaultAttrsSrc)
	}

	return td, nil
}

func (c *compiler) readComplexTypeChildren(ctx context.Context, elem *xdm.Element, td *typeDefinition, component string) error {
	// XSD 3.4.2: the content of an xs:complexType is one of:
	//   - a single simpleContent OR complexContent, OR
	//   - an optional model-group particle (sequence|choice|all|group)
	//     followed by attribute uses.
	// These two forms are mutually exclusive, and at most one model-group
	// particle / content-model wrapper may appear. Track what we have seen so
	// a schema that supplies a second model group (silently overwriting the
	// first) or mixes a particle with simple/complexContent is rejected rather
	// than accepting the last-seen child.
	var state complexTypeBody

	report := func(ce *xdm.Element, what string) {
		if c.filename == "" {
			return
		}

		c.schemaError(ctx, schemaComponentError(c.diagSource(), ce.Line(),
			elem.LocalName(), component, what))
	}

	for child := range xdm.Children(elem) {
		if child.Type() != xdm.ElementNode {
			continue
		}

		ce, ok := xdm.AsNode[*xdm.Element](child)
		if !ok {
			continue
		}

		if !isXSDElement(ce, elemAnnotation) {
			state.sawNonAnnotation = true
		}

		if isSchemaModelParticle(ce) {
			if message := state.modelParticleOrderError(ce.LocalName()); message != "" {
				report(ce, message)

				continue
			}

			state.contentModelChild = ce.LocalName()
		}

		if err := c.readComplexTypeChild(ctx, ce, td, &state, report, component); err != nil {
			return err
		}
	}

	return nil
}

type complexTypeBody struct {
	contentModelChild, contentWrapperChild        string
	directAttrChild                               string
	anyAttributeSeen, assertSeen, openContentSeen bool
	annotationSeen, sawNonAnnotation              bool
}

func isSchemaModelParticle(elem *xdm.Element) bool {
	if elem.URI() != lexicon.NamespaceXSD {
		return false
	}

	switch elem.LocalName() {
	case elemSequence, elemChoice, elemAll, elemGroup:
		return true
	default:
		return false
	}
}

func (state *complexTypeBody) modelParticleOrderError(name string) string {
	switch {
	case state.contentWrapperChild != "":
		return fmt.Sprintf("The content model particle '%s' is not allowed together with '%s'.", name, state.contentWrapperChild)
	case state.directAttrChild != "":
		return fmt.Sprintf("The content model particle '%s' must appear before the attribute declaration '%s'.", name, state.directAttrChild)
	case state.contentModelChild != "":
		return fmt.Sprintf("A complex type definition must not have more than one content model particle (found '%s' after '%s').", name, state.contentModelChild)
	case state.assertSeen:
		return fmt.Sprintf("The content model particle '%s' must appear before the assertion 'assert'.", name)
	default:
		return ""
	}
}

func (c *compiler) readComplexTypeChild(ctx context.Context, ce *xdm.Element, td *typeDefinition, state *complexTypeBody, report func(*xdm.Element, string), component string) error {
	switch {
	case isXSDElement(ce, elemSequence), isXSDElement(ce, elemChoice), isXSDElement(ce, elemAll), isXSDElement(ce, elemGroup):
		return c.readTypeModelParticle(ctx, ce, td)
	case isXSDElement(ce, elemComplexContent), isXSDElement(ce, elemSimpleContent):
		return c.readComplexTypeWrapper(ctx, ce, td, state, report, component)
	case isXSDElement(ce, elemAttribute), isXSDElement(ce, elemAttributeGroup), isXSDElement(ce, elemAnyAttribute):
		c.readDirectComplexTypeAttribute(ctx, ce, td, state, report)
	case isXSDElement(ce, elemAssert) && c.version == Version11:
		// XSD 1.1: xs:assert is the optional final content of a complex type,
		// after the attribute uses and anyAttribute wildcard. It belongs to the
		// non-wrapper branch, so a wrapper sibling (simple/complexContent) excludes
		// it — assertions for wrapped content belong INSIDE the derivation body.
		if state.contentWrapperChild != "" {
			report(ce, fmt.Sprintf("The assertion '%s' is not allowed together with '%s'; an assertion for wrapped content belongs inside the 'restriction' or 'extension'.", ce.LocalName(), state.contentWrapperChild))
			return nil
		}

		state.assertSeen = true

		if a := c.parseAssertion(ctx, ce, elemAssert); a != nil {
			td.Assertions = append(td.Assertions, a)
		}
	case isXSDElement(ce, elemOpenContent) && c.version == Version11:
		// At most one openContent per complex type.
		if state.openContentSeen {
			report(ce, "A complex type definition must not have more than one 'openContent'.")
			return nil
		}
		// The direct complexType grammar is a CHOICE: either a simpleContent/
		// complexContent WRAPPER, or the (openContent?, particle?, attrs,
		// anyAttribute?, assert*) branch — never both. An openContent alongside a
		// wrapper mixes the two branches and is rejected.
		if state.contentWrapperChild != "" {
			report(ce, fmt.Sprintf("The 'openContent' is not allowed together with '%s'.", state.contentWrapperChild))
			return nil
		}

		if msg := openContentOrderViolation(state.contentModelChild, state.directAttrChild, state.anyAttributeSeen, state.assertSeen); msg != "" {
			report(ce, msg)
			return nil
		}

		state.openContentSeen = true
		td.openContentExplicit = true
		td.OpenContent = c.parseOpenContent(ctx, ce)
	case isXSDElement(ce, elemAnnotation):
		// annotation is permitted (collected elsewhere). The direct complexType
		// grammar is (annotation?, ...), so at most one AND it must be the FIRST
		// child — a SECOND annotation or one AFTER any content is a schema error.
		// This is a version-INDEPENDENT XSD rule (enforced in both 1.0 and 1.1).
		if state.annotationSeen {
			report(ce, "A complex type definition must not have more than one 'annotation'.")
		} else if state.sawNonAnnotation {
			report(ce, "An 'annotation' must be the first child of a 'complexType'.")
		}

		state.annotationSeen = true
	default:
		// XSD 3.4.2: the direct complexType content model admits only annotation,
		// simpleContent, complexContent, a model-group particle
		// (group|all|sequence|choice), attribute, attributeGroup and anyAttribute,
		// plus openContent and assert in 1.1. Any other child is a schema error in
		// both versions. The assert/openContent cases above are 1.1-gated, so in 1.0
		// they reach here and are reported (1.0 §2.4 requires the §3 XML
		// representation, which has neither element).
		report(ce, fmt.Sprintf("The element '%s' is not allowed as a child of a 'complexType'.", ce.LocalName()))
	}

	return nil
}

func (c *compiler) readComplexTypeWrapper(ctx context.Context, ce *xdm.Element, td *typeDefinition, state *complexTypeBody, report func(*xdm.Element, string), component string) error {
	if state.contentModelChild != "" {
		report(ce, fmt.Sprintf("The wrapper '%s' is not allowed together with the content model particle '%s'.", ce.LocalName(), state.contentModelChild))
		return nil
	}

	if state.directAttrChild != "" {
		report(ce, fmt.Sprintf("The wrapper '%s' is not allowed together with the attribute declaration '%s'; attributes must be declared inside the wrapper's restriction or extension.", ce.LocalName(), state.directAttrChild))
		return nil
	}

	if state.contentWrapperChild != "" {
		report(ce, fmt.Sprintf("A complex type definition must not have more than one of 'simpleContent' or 'complexContent' (found '%s' after '%s').", ce.LocalName(), state.contentWrapperChild))
		return nil
	}

	if state.openContentSeen {
		report(ce, fmt.Sprintf("The wrapper '%s' is not allowed together with 'openContent'.", ce.LocalName()))
		return nil
	}
	// The direct grammar is a CHOICE: a wrapper OR the non-wrapper branch
	// (openContent?, particle?, attrs, anyAttribute?, assert*) — never both. An
	// xs:assert belongs INSIDE the derivation body, not as a wrapper sibling.
	// assertSeen is 1.1-only, so this never affects XSD 1.0.
	if state.assertSeen {
		report(ce, fmt.Sprintf("The wrapper '%s' is not allowed together with the assertion 'assert'.", ce.LocalName()))
		return nil
	}

	state.contentWrapperChild = ce.LocalName()
	if isXSDElement(ce, elemComplexContent) {
		return c.parseComplexContent(ctx, ce, td, component)
	}

	c.parseSimpleContent(ctx, ce, td, component)

	return nil
}

func (c *compiler) readDirectComplexTypeAttribute(ctx context.Context, ce *xdm.Element, td *typeDefinition, state *complexTypeBody, report func(*xdm.Element, string)) {
	if isXSDElement(ce, elemAnyAttribute) {
		c.readDirectComplexTypeWildcard(ctx, ce, td, state, report)

		return
	}

	if state.contentWrapperChild != "" {
		report(ce, fmt.Sprintf("The attribute declaration '%s' is not allowed together with '%s'; attributes must be declared inside the wrapper's restriction or extension.", ce.LocalName(), state.contentWrapperChild))
		return
	}

	if state.anyAttributeSeen {
		report(ce, fmt.Sprintf("The attribute declaration '%s' must appear before the attribute wildcard 'anyAttribute'.", ce.LocalName()))
		return
	}

	if state.assertSeen {
		report(ce, fmt.Sprintf("The attribute declaration '%s' must appear before the assertion 'assert'.", ce.LocalName()))
		return
	}

	if state.directAttrChild == "" {
		state.directAttrChild = ce.LocalName()
	}

	c.readTypeAttributeUse(ctx, ce, td)
}

func (c *compiler) readDirectComplexTypeWildcard(ctx context.Context, ce *xdm.Element, td *typeDefinition, state *complexTypeBody, report func(*xdm.Element, string)) {
	if state.contentWrapperChild != "" {
		report(ce, fmt.Sprintf("The attribute wildcard '%s' is not allowed together with '%s'; the wildcard must be declared inside the wrapper's restriction or extension.", ce.LocalName(), state.contentWrapperChild))
		return
	}

	if state.anyAttributeSeen {
		report(ce, fmt.Sprintf("A complex type definition must not have more than one attribute wildcard (found a second '%s').", ce.LocalName()))
		return
	}

	if state.assertSeen {
		report(ce, fmt.Sprintf("The attribute wildcard '%s' must appear before the assertion 'assert'.", ce.LocalName()))
		return
	}

	if state.directAttrChild == "" {
		state.directAttrChild = ce.LocalName()
	}

	state.anyAttributeSeen = true
	td.AnyAttribute = c.readWildcard(ctx, ce)
}

func (c *compiler) readTypeModelParticle(ctx context.Context, ce *xdm.Element, td *typeDefinition) error {
	if isXSDElement(ce, elemGroup) {
		if !c.checkContentModelGroupRef(ctx, ce) {
			return nil
		}

		ref := getAttr(ce, attrRef)
		// checkContentModelGroupRef returned true, so 'ref' is PRESENT (a missing
		// ref would have failed the check). Dispatch on presence so a present-empty
		// ref="" resolves through resolveQName (reported as an invalid empty QName).
		if hasAttr(ce, attrRef) {
			c.validateOccursAttrs(ctx, ce)
			placeholderMin, placeholderMax := parseParticleOccurs(ce)
			placeholder := &modelGroup{MinOccurs: placeholderMin, MaxOccurs: placeholderMax}
			qn := c.resolveQName(ctx, ce, attrRef, ref)
			c.groupRefs[placeholder] = qn
			// Direct reference: this group ref is the sole top-level particle
			// of the complex type's content, so a resolved 'all' model group
			// is permitted here (subject to maxOccurs == 1).
			c.groupRefSources[placeholder] = groupRefSource{
				line:         ce.Line(),
				local:        ce.LocalName(),
				nested:       false,
				maxOccursRaw: getAttr(ce, attrMaxOccurs),
				source:       c.diagSource(),
			}

			td.ContentModel = placeholder
			if td.ContentType != contentTypeMixed {
				td.ContentType = contentTypeElementOnly
			}
		}

		return nil
	}

	kind := compositorSequence

	switch ce.LocalName() {
	case elemChoice:
		kind = compositorChoice
	case elemAll:
		kind = compositorAll
	}

	content, err := c.parseModelGroup(ctx, ce, kind)
	if err != nil {
		return err
	}

	td.ContentModel = content
	if td.ContentType != contentTypeMixed {
		td.ContentType = contentTypeElementOnly
	}

	return nil
}

func (c *compiler) readTypeAttributeUse(ctx context.Context, ce *xdm.Element, td *typeDefinition) {
	if isXSDElement(ce, elemAttribute) {
		td.Attributes = append(td.Attributes, c.parseAttributeUse(ctx, ce))

		return
	}

	c.checkAttrGroupRef(ctx, ce)

	if hasAttr(ce, attrRef) {
		qn := c.resolveQName(ctx, ce, attrRef, getAttr(ce, attrRef))
		c.recordAttrGroupRef(td, qn, attrGroupRefUseSource{
			line:      ce.Line(),
			elemLocal: ce.LocalName(),
			attr:      attrRef,
			source:    c.diagSource(),
		})
	}
}

func (c *compiler) parseComplexContent(ctx context.Context, elem *xdm.Element, td *typeDefinition, component string) error {
	// XSD 1.1: <xs:complexContent> may carry its own @mixed. The effective
	// mixedness is complexType/@mixed OR complexContent/@mixed; if BOTH are present
	// and disagree it is a schema error (a complexType mixed="true" with
	// complexContent mixed="false"). At entry td.ContentType==Mixed iff the enclosing
	// complexType set mixed="true". Set mixedness BEFORE parsing the derivation so the
	// model-group handlers (which set ElementOnly only when not already Mixed) keep it.
	// <xs:complexContent>/@mixed is a version-INDEPENDENT part of the XSD data model
	// (§3.4.2), so it is honored in both 1.0 and 1.1.
	if hasAttr(elem, "mixed") {
		ccMixed := c.readBooleanAttr(ctx, elem, "mixed")

		ctMixed := td.ContentType == contentTypeMixed
		if ctMixed && !ccMixed && c.filename != "" {
			c.schemaError(ctx, schemaComponentError(c.diagSource(), elem.Line(),
				elem.LocalName(), component,
				"The 'mixed' attribute on 'complexType' and 'complexContent' must not conflict."))
		}

		if ccMixed {
			td.ContentType = contentTypeMixed
		}
	}
	// XSD 3.4.2: the <xs:complexContent> content model is (annotation?, (restriction
	// | extension)). This grammar is version-INDEPENDENT — exactly one derivation,
	// an annotation only before it, nothing else — so parseDerivationWrapper enforces
	// it in both XSD 1.0 and 1.1. For a VALID wrapper (one derivation) the dispatch
	// is identical to the old lenient loop; only zero/second/stray/trailing children
	// (all invalid per the spec) are now rejected instead of silently tolerated.
	return c.parseDerivationWrapper(ctx, elem, component, func(ce *xdm.Element, kind derivationKind) error {
		if kind == derivationRestriction {
			return c.parseRestriction(ctx, ce, td, component)
		}

		return c.parseExtension(ctx, ce, td, component)
	})
}

// parseDerivationWrapper enforces the schema-for-schemas content model
// (annotation?, (restriction | extension)) shared by <xs:complexContent> and
// <xs:simpleContent>: an optional leading annotation, then EXACTLY ONE restriction
// or extension, and nothing else. A second derivation, a missing derivation, an
// annotation AFTER the derivation, or any other stray child is a schema error. The
// single derivation is handed to dispatch (with its kind). This grammar is
// version-INDEPENDENT (§3.4.2), so BOTH XSD 1.0 and 1.1 route through this helper;
// for a valid wrapper (one derivation) the dispatch is identical to the old lenient
// loops, so only the invalid forms are newly rejected in 1.0. Centralizing it keeps
// the complexContent and simpleContent wrappers from diverging.
func (c *compiler) parseDerivationWrapper(ctx context.Context, wrapper *xdm.Element, component string, dispatch func(ce *xdm.Element, kind derivationKind) error) error {
	report := func(ce *xdm.Element, what string) {
		if c.filename == "" {
			return
		}

		c.schemaError(ctx, schemaComponentError(c.diagSource(), ce.Line(),
			wrapper.LocalName(), component, what))
	}

	var (
		derivationSeen bool
		annotationSeen bool
	)

	for child := range xdm.Children(wrapper) {
		if child.Type() != xdm.ElementNode {
			continue
		}

		ce, ok := xdm.AsNode[*xdm.Element](child)
		if !ok {
			continue
		}

		switch {
		case isXSDElement(ce, elemAnnotation):
			if derivationSeen {
				report(ce, fmt.Sprintf("An 'annotation' in '%s' must appear before the 'restriction' or 'extension'.", wrapper.LocalName()))
			} else if annotationSeen {
				report(ce, fmt.Sprintf("A '%s' must not have more than one 'annotation'.", wrapper.LocalName()))
			}

			annotationSeen = true

			continue
		case isXSDElement(ce, elemRestriction), isXSDElement(ce, elemExtension):
			if derivationSeen {
				report(ce, fmt.Sprintf("A '%s' must have exactly one 'restriction' or 'extension' (found a second '%s').", wrapper.LocalName(), ce.LocalName()))
				continue
			}

			derivationSeen = true

			kind := derivationRestriction
			if isXSDElement(ce, elemExtension) {
				kind = derivationExtension
			}

			if err := dispatch(ce, kind); err != nil {
				return err
			}
		default:
			report(ce, fmt.Sprintf("The element '%s' is not allowed in '%s'; only 'restriction' or 'extension' is permitted.", ce.LocalName(), wrapper.LocalName()))
		}
	}

	if !derivationSeen {
		report(wrapper, fmt.Sprintf("A '%s' must have exactly one 'restriction' or 'extension'.", wrapper.LocalName()))
	}

	return nil
}

func (c *compiler) parseRestriction(ctx context.Context, elem *xdm.Element, td *typeDefinition, component string) error {
	td.Derivation = derivationRestriction
	c.recordDerivationBaseRef(ctx, elem, td)

	return c.parseComplexContentDerivationBody(ctx, elem, td, derivationRestriction, component)
}

func (c *compiler) parseExtension(ctx context.Context, elem *xdm.Element, td *typeDefinition, component string) error {
	td.Derivation = derivationExtension
	c.recordDerivationBaseRef(ctx, elem, td)

	return c.parseComplexContentDerivationBody(ctx, elem, td, derivationExtension, component)
}

// recordDerivationBaseRef resolves the @base reference of a complexContent
// restriction/extension and records the type ref. Shared by parseRestriction and
// parseExtension.
func (c *compiler) recordDerivationBaseRef(ctx context.Context, elem *xdm.Element, td *typeDefinition) {
	// @base is an xs:QName: dispatch on PRESENCE via resolveQNameRef so a
	// PRESENT-but-empty base="" (or whitespace-only) is reported once as an invalid
	// QName, not silently treated as an absent (inline-derivation) base.
	qn, ok := c.resolveQNameRef(ctx, elem, attrBase)
	if !ok {
		return
	}

	c.typeRefs[td] = qn
	c.markChameleonEligible(td, elem, getAttr(elem, attrBase))
}

// parseComplexContentDerivationBody parses the children of an <xs:restriction> or
// <xs:extension> under <xs:complexContent> (or a bare complexType derivation),
// shared by parseRestriction/parseExtension so the two cannot diverge. kind selects
// the restriction-vs-extension behavior (an extension warns+skips a pointless
// use="prohibited" attribute). Common ordering/cardinality checks (single model group,
// model group before attributes, attribute before anyAttribute, single
// anyAttribute, annotation first/at-most-one, nothing after the trailing assert*,
// reject stray children) run in BOTH XSD 1.0 and 1.1. openContent/assert are 1.1
// constructs (their cases stay Version11-gated) so a 1.0 schema carrying one is a
// stray child, which is genuinely invalid in 1.0.
func (c *compiler) parseComplexContentDerivationBody(ctx context.Context, elem *xdm.Element, td *typeDefinition, kind derivationKind, component string) error {
	var state complexTypeBody

	reportOrder := func(ce *xdm.Element, what string) {
		if c.filename == "" {
			return
		}

		c.schemaError(ctx, schemaComponentError(c.diagSource(), ce.Line(),
			elem.LocalName(), component, what))
	}

	for child := range xdm.Children(elem) {
		if child.Type() != xdm.ElementNode {
			continue
		}

		ce, ok := xdm.AsNode[*xdm.Element](child)
		if !ok {
			continue
		}
		// annotation: at most one, and (1.1) must be the first child. Parsed
		// elsewhere; ignored here in every version.
		if isXSDElement(ce, elemAnnotation) {
			if state.annotationSeen {
				reportOrder(ce, fmt.Sprintf("A '%s' must not have more than one 'annotation'.", elem.LocalName()))
			} else if state.sawNonAnnotation {
				reportOrder(ce, fmt.Sprintf("An 'annotation' must be the first child of a '%s'.", elem.LocalName()))
			}

			state.annotationSeen = true

			continue
		}

		state.sawNonAnnotation = true

		if isSchemaModelParticle(ce) {
			if message := state.modelParticleOrderError(ce.LocalName()); message != "" {
				reportOrder(ce, message)

				continue
			}

			state.contentModelChild = ce.LocalName()
		}

		if state.directAttrChild == "" && isSchemaAttributeParticle(ce) {
			state.directAttrChild = ce.LocalName()
		}

		if err := c.readComplexDerivationChild(ctx, elem, ce, td, &state, reportOrder, kind); err != nil {
			return err
		}
	}

	// XSD 1.1 Appendix A, complexRestrictionType: the optional branch
	// is (openContent?, typeDefParticle). Only extension allows the
	// particle to be absent when openContent is present.
	if kind == derivationRestriction && state.openContentSeen && state.contentModelChild == "" {
		reportOrder(elem, "An 'openContent' in a restriction must be followed by a group, all, choice or sequence.")
	}

	return nil
}

func isSchemaAttributeParticle(elem *xdm.Element) bool {
	if elem.URI() != lexicon.NamespaceXSD {
		return false
	}

	switch elem.LocalName() {
	case elemAttribute, elemAttributeGroup, elemAnyAttribute:
		return true
	default:
		return false
	}
}

func (c *compiler) readComplexDerivationChild(ctx context.Context, elem, ce *xdm.Element, td *typeDefinition, state *complexTypeBody, report func(*xdm.Element, string), kind derivationKind) error {
	switch {
	case isXSDElement(ce, elemSequence), isXSDElement(ce, elemChoice), isXSDElement(ce, elemAll), isXSDElement(ce, elemGroup):
		return c.readTypeModelParticle(ctx, ce, td)
	case isXSDElement(ce, elemAttribute), isXSDElement(ce, elemAttributeGroup):
		if state.anyAttributeSeen {
			report(ce, fmt.Sprintf("The attribute declaration '%s' must appear before the attribute wildcard 'anyAttribute'.", ce.LocalName()))
			return nil
		}

		if state.assertSeen {
			report(ce, fmt.Sprintf("The attribute declaration '%s' must appear before the assertion 'assert'.", ce.LocalName()))
			return nil
		}

		c.readDerivedAttributeUse(ctx, ce, td, kind)
	case isXSDElement(ce, elemAnyAttribute):
		if state.anyAttributeSeen {
			report(ce, fmt.Sprintf("A complex type definition must not have more than one attribute wildcard (found a second '%s').", ce.LocalName()))
			return nil
		}

		if state.assertSeen {
			report(ce, fmt.Sprintf("The attribute wildcard '%s' must appear before the assertion 'assert'.", ce.LocalName()))
			return nil
		}

		state.anyAttributeSeen = true
		td.AnyAttribute = c.readWildcard(ctx, ce)
	case isXSDElement(ce, elemAssert) && c.version == Version11:
		state.assertSeen = true

		if a := c.parseAssertion(ctx, ce, elemAssert); a != nil {
			td.Assertions = append(td.Assertions, a)
		}
	case isXSDElement(ce, elemOpenContent) && c.version == Version11:
		if state.openContentSeen {
			report(ce, "A complex type definition must not have more than one 'openContent'.")
			return nil
		}

		if msg := openContentOrderViolation(state.contentModelChild, state.directAttrChild, state.anyAttributeSeen, state.assertSeen); msg != "" {
			report(ce, msg)
			return nil
		}

		state.openContentSeen = true
		td.openContentExplicit = true
		td.OpenContent = c.parseOpenContent(ctx, ce)
	default:
		report(ce, fmt.Sprintf("The element '%s' is not allowed in a '%s' derivation.", ce.LocalName(), elem.LocalName()))
	}

	return nil
}

func (c *compiler) readDerivedAttributeUse(ctx context.Context, ce *xdm.Element, td *typeDefinition, kind derivationKind) {
	if kind == derivationExtension && getAttr(ce, attrUse) == attrValProhibited {
		// XSD 1.1 Attribute Declaration Representation OK: a prohibited
		// attribute use must not carry a 'fixed' value constraint. The
		// prohibited use is otherwise warned+skipped below, so this check
		// (mirroring checkAttributeUse) is what enforces the constraint on
		// the extension path. Gated on Version11 so XSD 1.0 stays byte-identical.
		if c.version == Version11 && hasAttr(ce, attrFixed) {
			c.schemaError(ctx, schemaParserError(c.diagSource(), ce.Line(), ce.LocalName(), "attribute",
				"The attribute 'fixed' is not allowed when the value of the attribute 'use' is 'prohibited'."))
		}

		if c.filename != "" {
			c.errorHandler.Handle(ctx, newLeveledError(schemaParserWarning(c.filename, ce.Line(), ce.LocalName(), "attribute",
				"Skipping attribute use prohibition, since it is pointless when extending a type."), warningLevel))
		}

		return
	}

	c.readTypeAttributeUse(ctx, ce, td)
}

func (c *compiler) parseSimpleContent(ctx context.Context, elem *xdm.Element, td *typeDefinition, component string) {
	td.ContentType = contentTypeSimple
	td.IsSimpleContent = true
	// XSD 3.4.2: the <xs:simpleContent> content model is (annotation?, (restriction
	// | extension)). This grammar is version-INDEPENDENT and shares parseDerivationWrapper
	// with complexContent so the two cannot diverge — exactly one derivation, an
	// annotation only before it, nothing else (e.g. a direct trailing <xs:openContent>
	// is rejected). For a VALID wrapper (one derivation) the dispatch is identical to
	// the old lenient loop; only zero/second/stray/trailing children are now rejected.
	_ = c.parseDerivationWrapper(ctx, elem, component, func(ce *xdm.Element, kind derivationKind) error {
		c.dispatchSimpleContentDerivation(ctx, ce, td, kind, component)
		return nil
	})
}

// dispatchSimpleContentDerivation resolves the base reference of a simpleContent
// restriction/extension and parses its attribute children. Shared by the XSD 1.0
// lenient loop and the XSD 1.1 strict wrapper so both behave identically once a
// derivation is selected.
func (c *compiler) dispatchSimpleContentDerivation(ctx context.Context, ce *xdm.Element, td *typeDefinition, kind derivationKind, component string) {
	// @base is an xs:QName: dispatch on PRESENCE via resolveQNameRef so a
	// PRESENT-but-empty base="" (or whitespace-only) is reported once as an invalid
	// QName, not silently treated as absent.
	if qn, ok := c.resolveQNameRef(ctx, ce, attrBase); ok {
		c.typeRefs[td] = qn
		c.markChameleonEligible(td, ce, getAttr(ce, attrBase))
	}

	td.Derivation = kind
	c.parseSimpleContentChildren(ctx, ce, td, kind, component)
}

// isSimpleTypeFacetElement reports whether localName names an XSD constraining
// facet (valid inside an <xs:restriction> of a simple type / simpleContent). The
// facet VALUES themselves are parsed by parseFacets; this drives only the
// simpleType / simpleContent restriction-body child-order/cardinality grammar
// check. v11 selects XSD 1.1: xs:assertion and xs:explicitTimezone are 1.1-only
// facets (parseFacets silently ignores them under 1.0), so in 1.0 they are NOT
// recognized as facets and fall through to the stray-XSD-child rejection.
func isSimpleTypeFacetElement(localName string, v11 bool) bool {
	switch localName {
	case facetMinExclusive, facetMinInclusive, facetMaxExclusive, facetMaxInclusive,
		facetTotalDigits, facetFractionDigits, facetLengthName, facetMinLength, facetMaxLength,
		facetEnumeration, facetWhiteSpace, facetPattern:
		return true
	case elemAssertion, elemExplicitTimezone:
		return v11
	}

	return false
}

// derivationKindName returns "restriction" or "extension" for diagnostics.
func derivationKindName(kind derivationKind) string {
	if kind == derivationExtension {
		return "extension"
	}

	return "restriction"
}

// parseSimpleContentChildren parses attribute/attributeGroup children within
// a simpleContent extension or restriction element. kind selects whether the
// derivation is an extension or a restriction; on an EXTENSION a prohibited
// attribute use (use="prohibited") is pointless and is warned+skipped, matching
// complexContent xs:extension (parseExtension), so it does not propagate and
// wrongly block an attribute the base wildcard would otherwise admit.
func (c *compiler) parseSimpleContentChildren(ctx context.Context, derivation *xdm.Element, td *typeDefinition, kind derivationKind, component string) {
	// XSD 3.4.2 simpleContent derivation body content models:
	//   restriction: (annotation?, simpleType?, facet*, (attribute|attributeGroup)*,
	//                 anyAttribute?, assert*)
	//   extension:   (annotation?, (attribute|attributeGroup)*, anyAttribute?, assert*)
	// The simpleType/facets themselves are parsed below (parseSimpleContentRestriction
	// Type / parseFacets); here we only enforce ORDER and CARDINALITY. This body
	// grammar is version-INDEPENDENT, so the checks (attribute-before-anyAttribute,
	// single-anyAttribute, annotation first/at-most-one, simpleType at-most-one and
	// before facets, facets/simpleType only in restriction, attributes after facets,
	// nothing after the trailing assert*, reject strays) run in BOTH XSD 1.0 and 1.1.
	// assert is a 1.1 construct (its case stays Version11-gated), so in 1.0 it is a
	// stray child — genuinely invalid.
	strict := true
	isRestriction := kind == derivationRestriction

	var state simpleContentBody

	reportOrder := func(ae *xdm.Element, what string) {
		if c.filename == "" {
			return
		}

		c.schemaError(ctx, schemaComponentError(c.diagSource(), ae.Line(),
			derivation.LocalName(), component, what))
	}

	for child := range xdm.Children(derivation) {
		if child.Type() != xdm.ElementNode {
			continue
		}

		ae, ok := xdm.AsNode[*xdm.Element](child)
		if !ok {
			continue
		}

		if isXSDElement(ae, elemAnnotation) {
			if strict {
				if state.annotationSeen {
					reportOrder(ae, fmt.Sprintf("A 'simpleContent' %s must not have more than one 'annotation'.", derivationKindName(kind)))
				} else if state.sawNonAnnotation {
					reportOrder(ae, "An 'annotation' must be the first child of a 'simpleContent' derivation.")
				}

				state.annotationSeen = true
			}

			continue
		}

		state.sawNonAnnotation = true

		c.readSimpleContentChild(ctx, ae, td, kind, isRestriction, &state, reportOrder)
	}

	// Record whether a simpleContent RESTRICTION carried a nested <xs:simpleType>
	// child (src-ct.2 clause 2.3); consumed by checkSimpleContentBase. Version-
	// independent: the base-kind constraint holds in both XSD 1.0 and 1.1.
	if kind == derivationRestriction && state.simpleTypeSeen {
		td.scHasSimpleTypeChild = true
	}

	// A simpleContent RESTRICTION narrows the base content type via a nested
	// <xs:simpleType> OR direct facets. Capture the resulting effective content
	// simple type. In XSD 1.1 validateSimpleContent checks the instance text against
	// the narrowed type (e.g. an enumeration or a restriction to xs:float). In BOTH
	// versions the synthetic type is recorded in typeDefSources (by
	// parseSimpleContentRestrictionType), so checkFacetConsistency runs its facet
	// applicability / value-against-base checks — a direct facet that is inapplicable
	// to the base content type (e.g. minLength on a restriction of xs:anySimpleType)
	// is a schema error in 1.0 as well as 1.1.
	if kind == derivationRestriction {
		td.ContentSimpleType = c.parseSimpleContentRestrictionType(ctx, derivation, td)
	}
}

type simpleContentBody struct {
	complexTypeBody
	simpleTypeSeen, facetSeen bool
}

func (c *compiler) readSimpleContentChild(ctx context.Context, ae *xdm.Element, td *typeDefinition, kind derivationKind, isRestriction bool, state *simpleContentBody, reportOrder func(*xdm.Element, string)) {
	switch {
	case isXSDElement(ae, elemSimpleType):
		// Parsed by parseSimpleContentRestrictionType below; only enforce order.
		switch {
		case !isRestriction:
			reportOrder(ae, "A 'simpleType' is not allowed in a 'simpleContent' extension.")
		case state.simpleTypeSeen:
			reportOrder(ae, "A 'simpleContent' restriction must not have more than one 'simpleType'.")
		case state.facetSeen || state.directAttrChild != "" || state.anyAttributeSeen || state.assertSeen:
			reportOrder(ae, "The 'simpleType' must appear before any facet, attribute, or assertion.")
		}

		state.simpleTypeSeen = true
	case ae.URI() == lexicon.NamespaceXSD && isSimpleTypeFacetElement(ae.LocalName(), c.version == Version11):
		// Parsed by parseFacets below; only enforce order.
		switch {
		case !isRestriction:
			reportOrder(ae, fmt.Sprintf("The facet '%s' is not allowed in a 'simpleContent' extension.", ae.LocalName()))
		case state.directAttrChild != "" || state.anyAttributeSeen || state.assertSeen:
			reportOrder(ae, fmt.Sprintf("The facet '%s' must appear before any attribute or assertion.", ae.LocalName()))
		}

		state.facetSeen = true
	case isXSDElement(ae, elemAttribute), isXSDElement(ae, elemAttributeGroup):
		if state.anyAttributeSeen {
			reportOrder(ae, fmt.Sprintf("The attribute declaration '%s' must appear before the attribute wildcard 'anyAttribute'.", ae.LocalName()))
			return
		}

		if state.assertSeen {
			reportOrder(ae, fmt.Sprintf("The attribute declaration '%s' must appear before the assertion 'assert'.", ae.LocalName()))
			return
		}

		if state.directAttrChild == "" {
			state.directAttrChild = ae.LocalName()
		}

		c.readDerivedAttributeUse(ctx, ae, td, kind)
	case isXSDElement(ae, elemAnyAttribute):
		if state.anyAttributeSeen {
			reportOrder(ae, fmt.Sprintf("A complex type definition must not have more than one attribute wildcard (found a second '%s').", ae.LocalName()))
			return
		}

		if state.assertSeen {
			reportOrder(ae, fmt.Sprintf("The attribute wildcard '%s' must appear before the assertion 'assert'.", ae.LocalName()))
			return
		}

		state.anyAttributeSeen = true
		td.AnyAttribute = c.readWildcard(ctx, ae)
	case isXSDElement(ae, elemAssert) && c.version == Version11:
		// XSD 1.1 xs:assert on a complexType with simpleContent. The assert is
		// evaluated against the element after content validation, with $value
		// bound to the element's typed simple value (see checkAssertions).
		state.assertSeen = true

		if a := c.parseAssertion(ctx, ae, elemAssert); a != nil {
			td.Assertions = append(td.Assertions, a)
		}
	case isXSDElement(ae, elemOpenContent) && c.version == Version11:
		// xs:openContent is not permitted in simpleContent: a simple-content type
		// has NO element content for open content to apply to. The direct
		// complexType grammar already rejects an openContent sibling of a
		// simpleContent/complexContent wrapper; this rejects it INSIDE the wrapper.
		reportOrder(ae, "The 'openContent' is not allowed in a 'simpleContent' derivation.")
	default:
		reportOrder(ae, fmt.Sprintf("The element '%s' is not allowed in a 'simpleContent' derivation.", ae.LocalName()))
	}
}

// parseSimpleContentRestrictionType derives the effective content simple type of
// a simpleContent <xs:restriction>. A nested <xs:simpleType> defines the base;
// the restriction's DIRECT facet children (siblings of that simpleType) further
// constrain it — both must compose. So:
//   - inline simpleType only → that simpleType;
//   - inline simpleType + direct facets → a restriction of the inline type
//     carrying those sibling facets (so both sets apply);
//   - direct facets only → a restriction of the base content type (BaseType =
//     the owning complex type, whose base chain resolves to the builtin base);
//   - neither → nil (the restriction inherits the base content type unchanged).
func (c *compiler) parseSimpleContentRestrictionType(ctx context.Context, derivation *xdm.Element, owner *typeDefinition) *typeDefinition {
	var inline *typeDefinition

	for child := range xdm.Children(derivation) {
		if child.Type() != xdm.ElementNode {
			continue
		}

		ce, ok := xdm.AsNode[*xdm.Element](child)
		if !ok {
			continue
		}

		if isXSDElement(ce, elemSimpleType) {
			st, err := c.parseSimpleType(ctx, ce, true)
			if err == nil {
				inline = st
			}

			break
		}
	}
	// Direct facet children (xs:enumeration, xs:length, …) of the restriction.
	// parseFacets ignores the nested <xs:simpleType> (not a facet element), so
	// these are exactly the sibling facets.
	fs := c.parseFacets(ctx, derivation)

	switch {
	case inline != nil && fs == nil:
		return inline
	case inline != nil:
		// Compose: restrict the inline type with the sibling facets.
		syn := &typeDefinition{
			ContentType: contentTypeSimple,
			Derivation:  derivationRestriction,
			BaseType:    inline,
			Facets:      fs,
		}
		// Record the synthetic type so checkFacetConsistency runs its facet
		// applicability / value-against-base checks (an inapplicable sibling facet,
		// e.g. xs:minInclusive on an xs:string base, must be rejected at compile).
		c.recordTypeDefSource(syn, derivation.Line(), true, elemSimpleType)

		return syn
	case fs != nil:
		syn := &typeDefinition{
			ContentType: contentTypeSimple,
			Derivation:  derivationRestriction,
			BaseType:    owner,
			Facets:      fs,
			// This synthetic content simple type deliberately bases on the owning
			// simpleContent COMPLEX type (its base chain resolves to the builtin
			// content base). It is a compiler artifact, not a source-level simpleType
			// restriction, so the simple-type kind check must not flag its complex base.
			syntheticComplexBase: true,
		}
		c.recordTypeDefSource(syn, derivation.Line(), true, elemSimpleType)

		return syn
	default:
		return nil
	}
}

func (c *compiler) parseSimpleType(ctx context.Context, elem *xdm.Element, local bool) (*typeDefinition, error) {
	td := &typeDefinition{
		ContentType: contentTypeSimple,
	}

	// Record source info for this type as a local (anonymous/inline) simple
	// type. parseNamedSimpleType overwrites this with isLocal:false after the
	// name is assigned. Recording it here ensures reportUnresolvedTypeRef can
	// fire for unresolved base/itemType/memberTypes references inside inline
	// simpleTypes, not just top-level named ones.
	c.recordTypeDefSource(td, elem.Line(), true, elem.LocalName())

	// A LOCAL (anonymous/inline) xs:simpleType — one whose parent is a
	// restriction/list/union, an element, an attribute, or an xs:alternative —
	// must NOT carry a @name (XSD Structures §3.14.2: {name} is absent). Only a
	// top-level simpleType (child of xs:schema/xs:redefine/xs:override) is named.
	// Version-independent XSD rule; report-and-continue so the body still parses. The
	// prohibition fires only for a GENUINELY-PRESENT (collapse-non-empty) @name (via
	// ncnameCompanionUsable); a present-but-collapse-empty @name (""/whitespace-only,
	// xs:NCName collapses) is instead the one invalid-NCName value diagnostic with no
	// "must not have a name" secondary, so present-empty ≡ whitespace-only.
	if local && c.filename != "" && c.ncnameCompanionUsable(ctx, elem, elemSimpleType) {
		c.schemaError(ctx, schemaComponentError(c.diagSource(), elem.Line(),
			elem.LocalName(), componentLocalSimpleType,
			"A local simpleType definition must not have a 'name' attribute."))
	}

	// XSD Structures §3.14.2: the content of an xs:simpleType is
	//   (annotation?, (restriction | list | union)).
	// Enforce that ordering and cardinality — at most one annotation and it must
	// be first, exactly one of restriction/list/union, and no other children.
	// This is a version-INDEPENDENT schema-representation rule, so it runs in
	// BOTH XSD 1.0 and 1.1. Report-and-continue so a valid derivation still
	// parses; a second/mis-ordered derivation is reported and skipped.
	var annotationSeen bool // an xs:annotation has been seen (at most one)

	var sawNonAnnotation bool // a non-annotation child has been seen (annotation must be first)

	var derivationChild string // local name of the restriction/list/union already parsed

	reportSTErr := func(line int, msg string) {
		if c.filename == "" {
			return
		}

		c.schemaError(ctx, schemaComponentError(c.diagSource(), line,
			elem.LocalName(), componentLocalSimpleType, msg))
	}

	for child := range xdm.Children(elem) {
		if child.Type() != xdm.ElementNode {
			continue
		}

		ce, ok := xdm.AsNode[*xdm.Element](child)
		if !ok {
			continue
		}

		if isXSDElement(ce, elemAnnotation) {
			if annotationSeen {
				reportSTErr(ce.Line(), "A simple type definition must not have more than one annotation.")
				continue
			}

			if sawNonAnnotation {
				reportSTErr(ce.Line(), "The annotation must appear before the restriction, list, or union.")
				continue
			}

			annotationSeen = true

			continue
		}

		isDerivation := isXSDElement(ce, elemRestriction) || isXSDElement(ce, elemList) || isXSDElement(ce, elemUnion)
		if !isDerivation {
			sawNonAnnotation = true

			if ce.URI() == lexicon.NamespaceXSD {
				reportSTErr(ce.Line(), fmt.Sprintf("The element '%s' is not allowed as a child of a simpleType; expected one of annotation, restriction, list, or union.", ce.LocalName()))
			}

			continue
		}

		sawNonAnnotation = true

		if derivationChild != "" {
			reportSTErr(ce.Line(), fmt.Sprintf("A simple type definition must have exactly one of restriction, list, or union (found '%s' after '%s').", ce.LocalName(), derivationChild))
			continue
		}

		derivationChild = ce.LocalName()
		if err := c.readSimpleTypeDerivation(ctx, elem, ce, td); err != nil {
			return nil, err
		}
	}

	if derivationChild == "" {
		reportSTErr(elem.Line(), "A simple type definition must have one of restriction, list, or union.")
	}

	return td, nil
}

func (c *compiler) readSimpleTypeDerivation(ctx context.Context, elem, ce *xdm.Element, td *typeDefinition) error {
	c.checkSimpleTypeDerivationBody(ctx, elem, ce)

	switch ce.LocalName() {
	case elemRestriction:
		return c.readSimpleTypeRestriction(ctx, ce, td)
	case elemList:
		return c.readSimpleTypeList(ctx, ce, td)
	case elemUnion:
		return c.readSimpleTypeUnion(ctx, ce, td)
	}

	return nil
}

func (c *compiler) readSimpleTypeRestriction(ctx context.Context, ce *xdm.Element, td *typeDefinition) error {
	// xs:restriction/@base is an xs:QName: dispatch on PRESENCE. A PRESENT-but-empty
	// base="" (or a whitespace-only base="   ") is an invalid (empty) QName, reported
	// by resolveQName, not silently treated as an absent @base that falls through to
	// an inline <xs:simpleType> child.
	if hasAttr(ce, attrBase) {
		baseRef := getAttr(ce, attrBase)
		qn := c.resolveQName(ctx, ce, attrBase, baseRef)
		c.typeRefs[td] = qn
		c.markChameleonEligible(td, ce, baseRef)
	} else {
		// Look for inline <simpleType> child as the base type.
		for gc := range xdm.Children(ce) {
			if gc.Type() != xdm.ElementNode {
				continue
			}

			gce, ok := xdm.AsNode[*xdm.Element](gc)
			if !ok {
				continue
			}

			if isXSDElement(gce, elemSimpleType) {
				baseTD, err := c.parseSimpleType(ctx, gce, true)
				if err != nil {
					return err
				}

				td.BaseType = baseTD

				break
			}
		}
	}

	td.Derivation = derivationRestriction
	td.Facets = c.parseFacets(ctx, ce)

	return nil
}

func (c *compiler) readSimpleTypeList(ctx context.Context, ce *xdm.Element, td *typeDefinition) error {
	td.Variety = typeVarietyList
	itemRef := getAttr(ce, attrItemType)
	// A PRESENT-but-empty / whitespace-only itemType is already reported with a
	// list-specific diagnostic by checkSimpleTypeDerivationBody, so gate the
	// resolveQName call on the COLLAPSED value being non-empty to avoid a second
	// (invalid-QName) diagnostic for the same value.
	if lexical.NormalizeWhiteSpace(itemRef, lexical.WhiteSpaceCollapse) != "" {
		qn := c.resolveQName(ctx, ce, attrItemType, itemRef)
		c.itemTypeRefs[td] = qn
		c.markChameleonEligible(td, ce, itemRef)
	} else {
		// Look for inline <simpleType> child as the item type.
		for gc := range xdm.Children(ce) {
			if gc.Type() != xdm.ElementNode {
				continue
			}

			gce, ok := xdm.AsNode[*xdm.Element](gc)
			if !ok {
				continue
			}

			if isXSDElement(gce, elemSimpleType) {
				itemTD, err := c.parseSimpleType(ctx, gce, true)
				if err != nil {
					return err
				}

				td.ItemType = itemTD

				break
			}
		}
	}

	return nil
}

func (c *compiler) readSimpleTypeUnion(ctx context.Context, ce *xdm.Element, td *typeDefinition) error {
	td.Variety = typeVarietyUnion
	// Parse memberTypes (a whitespace-collapsed LIST of xs:QName). Dispatch on
	// PRESENCE: a PRESENT-but-empty memberTypes="" (or whitespace-only) is not a
	// valid QName list, so it is reported once here (the same empty-report as
	// resolveQNameListRef), tokenizing to no empty set. A
	// non-empty list resolves per token, each carrying its OWN chameleon
	// eligibility (which resolveQNameListRef's plain []QName cannot convey), so
	// the tokens are resolved inline instead of through that reader.
	if hasAttr(ce, attrMemberTypes) {
		collapsed := lexical.NormalizeWhiteSpace(getAttr(ce, attrMemberTypes), lexical.WhiteSpaceCollapse)
		if collapsed == "" {
			c.reportInvalidQNameValue(ctx, ce, attrMemberTypes, collapsed)
		} else {
			for _, ref := range lexical.XSDFields(collapsed) {
				qn := c.resolveQName(ctx, ce, attrMemberTypes, ref)
				c.unionMemberRefs = append(c.unionMemberRefs, unionMemberRef{
					owner:             td,
					name:              qn,
					chameleonEligible: refChameleonEligible(ce, ref),
				})
			}
		}
	}
	// Parse inline <simpleType> children.
	for gc := range xdm.Children(ce) {
		if gc.Type() != xdm.ElementNode {
			continue
		}

		gce, ok := xdm.AsNode[*xdm.Element](gc)
		if !ok {
			continue
		}

		if isXSDElement(gce, elemSimpleType) {
			memberTD, err := c.parseSimpleType(ctx, gce, true)
			if err != nil {
				return err
			}

			td.MemberTypes = append(td.MemberTypes, memberTD)
		}
	}

	return nil
}

// checkSimpleTypeDerivationBody enforces the schema-representation content model
// of an xs:restriction/xs:list/xs:union that is the derivation child of an
// xs:simpleType (XSD Structures §3.14.2/§3.15.2/§3.16.2):
//
//	restriction: (annotation?, (simpleType?, facet*))  — base attr XOR simpleType child
//	list:        (annotation?, simpleType?)            — itemType attr XOR simpleType child
//	union:       (annotation?, simpleType*)            — memberTypes attr and/or simpleType children
//
// It reports (does not abort) ordering/cardinality violations, stray XSD-namespace
// children, an empty itemType attribute, and the base/itemType-vs-simpleType and
// missing-source constraints. Version-INDEPENDENT: runs in both XSD 1.0 and 1.1.
// owner is the enclosing xs:simpleType (used for the diagnostic element name).
func (c *compiler) checkSimpleTypeDerivationBody(ctx context.Context, owner, deriv *xdm.Element) {
	if c.filename == "" {
		return
	}

	kind := deriv.LocalName()
	report := func(line int, msg string) {
		c.schemaError(ctx, schemaComponentError(c.diagSource(), line,
			owner.LocalName(), componentLocalSimpleType, msg))
	}

	isRestriction := kind == elemRestriction
	isList := kind == elemList
	isUnion := kind == elemUnion

	hasBase := hasAttr(deriv, attrBase)
	hasItemType := hasAttr(deriv, attrItemType)
	// PRESENCE, not non-emptiness: a PRESENT-but-empty memberTypes="" satisfies the
	// union grammar's "memberTypes or a simpleType child" requirement here, and its
	// invalid (empty) QName-list value is reported once by the memberTypes parse loop
	// — so the two do not double-report the same present-empty attribute.
	hasMemberTypes := hasAttr(deriv, attrMemberTypes)

	// The base/itemType-vs-simpleType MUTUAL-EXCLUSION fires only for a GENUINELY-
	// PRESENT (collapse-non-empty) @base/@itemType. A present-but-collapse-empty value
	// (""/whitespace-only — both xs:QName, whiteSpace fixed "collapse") is an invalid
	// (empty) QName reported ONCE as its own value diagnostic (base by resolveQName at
	// the store site, itemType by the empty-itemType check below), so it must NOT also
	// trigger the structural "must not have both …" secondary — present-empty stays
	// symmetric with whitespace-only. The missing-source checks keep the plain
	// hasBase/hasItemType PRESENCE gate, so a present-empty base/itemType still counts
	// as a base/itemType source and does not fire "must have a base or a simpleType child".
	baseUsable := hasBase && collapsedAttr(deriv, attrBase) != ""
	itemTypeUsable := hasItemType && collapsedAttr(deriv, attrItemType) != ""

	// An empty itemType attribute is not a valid xs:QName (it must name the list's
	// item type). getAttr treats absent and empty identically, so the empty case
	// is only reachable via hasAttr.
	if isList && hasItemType && lexical.NormalizeWhiteSpace(getAttr(deriv, attrItemType), lexical.WhiteSpaceCollapse) == "" {
		report(deriv.Line(), "The 'itemType' attribute of a list must be a valid QName; it must not be empty.")
	}

	simpleTypeSeen := c.checkSimpleDerivationChildren(deriv, baseUsable, itemTypeUsable, report)

	switch {
	case isRestriction && !hasBase && !simpleTypeSeen:
		report(deriv.Line(), "A restriction must have either a 'base' attribute or a simpleType child.")
	case isList && !hasItemType && !simpleTypeSeen:
		report(deriv.Line(), "A list must have either an 'itemType' attribute or a simpleType child.")
	case isUnion && !hasMemberTypes && !simpleTypeSeen:
		report(deriv.Line(), "A union must have a 'memberTypes' attribute or at least one simpleType child.")
	}
}

func (c *compiler) checkSimpleDerivationChildren(deriv *xdm.Element, baseUsable, itemTypeUsable bool, report func(int, string)) bool {
	kind := deriv.LocalName()

	var (
		annotationSeen   bool
		sawNonAnnotation bool
		simpleTypeSeen   bool
		facetSeen        bool
	)

	for child := range xdm.Children(deriv) {
		if child.Type() != xdm.ElementNode {
			continue
		}

		ce, ok := xdm.AsNode[*xdm.Element](child)
		if !ok {
			continue
		}

		if isXSDElement(ce, elemAnnotation) {
			if annotationSeen {
				report(ce.Line(), fmt.Sprintf("A '%s' must not have more than one annotation.", kind))
				continue
			}

			if sawNonAnnotation {
				report(ce.Line(), fmt.Sprintf("The annotation must be the first child of a '%s'.", kind))
			}

			annotationSeen = true

			continue
		}

		if isXSDElement(ce, elemSimpleType) {
			sawNonAnnotation = true

			if simpleTypeSeen && kind != elemUnion {
				report(ce.Line(), fmt.Sprintf("A '%s' must not have more than one simpleType child.", kind))
				continue
			}

			reportSimpleDerivationTypeOrder(ce.Line(), kind, facetSeen, baseUsable, itemTypeUsable, report)

			simpleTypeSeen = true

			continue
		}

		if kind == elemRestriction && ce.URI() == lexicon.NamespaceXSD && isSimpleTypeFacetElement(ce.LocalName(), c.version == Version11) {
			sawNonAnnotation = true
			facetSeen = true

			continue
		}

		sawNonAnnotation = true

		if ce.URI() == lexicon.NamespaceXSD {
			report(ce.Line(), fmt.Sprintf("The element '%s' is not allowed as a child of a '%s'.", ce.LocalName(), kind))
		}
	}

	return simpleTypeSeen
}

func reportSimpleDerivationTypeOrder(line int, kind string, facetSeen, baseUsable, itemTypeUsable bool, report func(int, string)) {
	if kind == elemRestriction && facetSeen {
		report(line, "The simpleType child of a restriction must appear before the facets.")
	}

	if kind == elemRestriction && baseUsable {
		report(line, "A restriction must not have both a 'base' attribute and a simpleType child.")
	}

	if kind == elemList && itemTypeUsable {
		report(line, "A list must not have both an 'itemType' attribute and a simpleType child.")
	}
}

// parseFacets extracts facet constraints from an xs:restriction element.
func (c *compiler) parseFacets(ctx context.Context, restriction *xdm.Element) *facetSet {
	var fs *facetSet

	seenSingletonFacets := make(map[string]struct{})
	duplicateSingletonFacet := func(elem *xdm.Element, name string) bool {
		if _, ok := seenSingletonFacets[name]; !ok {
			seenSingletonFacets[name] = struct{}{}
			return false
		}

		c.schemaError(ctx, schemaParserError(c.filename, elem.Line(),
			elem.LocalName(), elem.LocalName(),
			fmt.Sprintf("It is an error for the facet '%s' to be specified more than once on the same type definition.", name)))

		return true
	}

	for child := range xdm.Children(restriction) {
		if child.Type() != xdm.ElementNode {
			continue
		}

		ce, ok := xdm.AsNode[*xdm.Element](child)
		if !ok {
			continue
		}

		if ce.URI() != lexicon.NamespaceXSD {
			continue
		}

		fs = c.readFacet(ctx, ce, fs, duplicateSingletonFacet)
	}

	return fs
}

func (c *compiler) readFacet(ctx context.Context, elem *xdm.Element, fs *facetSet, duplicate func(*xdm.Element, string) bool) *facetSet {
	name := elem.LocalName()
	if !isSimpleTypeFacetElement(name, c.version == Version11) {
		return fs
	}

	value, present := elem.GetAttributeNS(attrValue, "")
	if c.version == Version11 && !present && name != elemAssertion {
		c.schemaError(ctx, schemaParserError(c.diagSource(), elem.Line(), name, name,
			"The attribute 'value' is required but missing."))

		return fs
	}

	switch name {
	case elemAssertion:
		if assertion := c.parseAssertion(ctx, elem, elemAssertion); assertion != nil {
			if fs == nil {
				fs = &facetSet{}
			}

			fs.Assertions = append(fs.Assertions, assertion)
		}

		return fs
	case facetPattern, facetEnumeration:
		// Both facets permit multiple values in one restriction step.
	default:
		if duplicate(elem, name) {
			return fs
		}
	}

	if typ := numericFacetType(name); typ != "" {
		if !c.validateNumericFacetValue(ctx, elem, value, typ) {
			return fs
		}

		if fs == nil {
			fs = &facetSet{}
		}

		fs.setNumericFacet(name, parseOccurs(lexical.NormalizeWhiteSpace(value, lexical.WhiteSpaceCollapse)))

		return fs
	}

	if fs == nil {
		fs = &facetSet{}
	}

	c.readLexicalFacet(ctx, elem, name, value, fs)

	return fs
}

func numericFacetType(name string) string {
	switch name {
	case facetTotalDigits:
		return lexicon.TypePositiveInteger
	case facetLengthName, facetMinLength, facetMaxLength, facetFractionDigits:
		return lexicon.TypeNonNegativeInteger
	default:
		return ""
	}
}

func (fs *facetSet) setNumericFacet(name string, n int) {
	switch name {
	case facetTotalDigits:
		fs.TotalDigits = &n
	case facetLengthName:
		fs.Length = &n
	case facetMinLength:
		fs.MinLength = &n
	case facetMaxLength:
		fs.MaxLength = &n
	case facetFractionDigits:
		fs.FractionDigits = &n
	}
}

func (c *compiler) readLexicalFacet(ctx context.Context, ce *xdm.Element, name, val string, fs *facetSet) {
	switch name {
	case facetEnumeration:
		fs.Enumeration = append(fs.Enumeration, val)
		nsCtx := xdm.LexicalNamespaceBindings(ce)
		nsCopy := make(map[string]string, len(nsCtx))
		maps.Copy(nsCopy, nsCtx)
		fs.EnumerationNS = append(fs.EnumerationNS, nsCopy)
	case facetMinInclusive:
		fs.MinInclusive = &val
		fs.MinInclusiveFixed = c.readFacetFixed(ctx, ce)
		fs.MinInclusiveNS = captureFacetNS(ce)
	case facetMaxInclusive:
		fs.MaxInclusive = &val
		fs.MaxInclusiveFixed = c.readFacetFixed(ctx, ce)
		fs.MaxInclusiveNS = captureFacetNS(ce)
	case facetMinExclusive:
		fs.MinExclusive = &val
		fs.MinExclusiveFixed = c.readFacetFixed(ctx, ce)
		fs.MinExclusiveNS = captureFacetNS(ce)
	case facetMaxExclusive:
		fs.MaxExclusive = &val
		fs.MaxExclusiveFixed = c.readFacetFixed(ctx, ce)
		fs.MaxExclusiveNS = captureFacetNS(ce)
	case facetWhiteSpace:
		fs.WhiteSpace = &val
	case elemExplicitTimezone:
		val = lexical.NormalizeWhiteSpace(val, lexical.WhiteSpaceCollapse)
		switch val {
		case attrValOptional, attrValProhibited, attrValRequired:
			fs.ExplicitTimezone = &val
			fs.ExplicitTimezoneFixed = c.readFacetFixed(ctx, ce)
		default:
			c.schemaError(ctx, schemaParserError(c.filename, ce.Line(),
				ce.LocalName(), elemExplicitTimezone,
				fmt.Sprintf("The value '%s' is not a valid value for the 'explicitTimezone' facet.", val)))
		}
	case facetPattern:
		// Multiple patterns in the same restriction step are alternatives.
		// Keep the compiled programs aligned with their source patterns.
		fs.Patterns = append(fs.Patterns, val)

		re, rerr := c.compilePattern(val)
		if rerr != nil {
			c.schemaError(ctx, schemaParserError(c.filename, ce.Line(),
				ce.LocalName(), facetPattern,
				fmt.Sprintf("The value '%s' is not a valid regular expression: %s.", val, rerr)))
		}

		fs.compiledPatterns = append(fs.compiledPatterns, re)
	}
}

// validateNumericFacetValue reports whether a length-family or digit facet's
// @value is a valid instance of its required built-in integer type: per XSD
// §3.16 (and the schema-for-schemas) the {value} of length/minLength/maxLength
// and fractionDigits is an xs:nonNegativeInteger and that of totalDigits is an
// xs:positiveInteger. A lexically invalid value — "1e2", "-1", "a", "" or
// totalDigits="0" — puts the schema in error (parseOccurs would otherwise
// silently collapse it to a bogus 0, turning the constraint into a no-op). The
// value is whitespace-collapsed first (these types have whiteSpace="collapse").
// On failure it reports a schema error and returns false so the caller skips
// recording the facet; this XSD 1.0 rule runs in both 1.0 and 1.1 mode.
func (c *compiler) validateNumericFacetValue(ctx context.Context, ce *xdm.Element, raw, builtinLocal string) bool {
	if validateBuiltinValue(lexical.NormalizeWhiteSpace(raw, lexical.WhiteSpaceCollapse), builtinLocal, c.version) == nil {
		return true
	}

	c.schemaError(ctx, schemaParserError(c.filename, ce.Line(), ce.LocalName(), ce.LocalName(),
		fmt.Sprintf("The value '%s' is not a valid value of the type 'xs:%s'.", raw, builtinLocal)))

	return false
}

func (c *compiler) readFacetFixed(ctx context.Context, elem *xdm.Element) bool {
	if !hasAttr(elem, attrFixed) {
		return false
	}

	v, ok := parseSchemaBool(getAttr(elem, attrFixed))
	if ok {
		return v
	}

	msg := fmt.Sprintf("'%s' is not a valid value of the atomic type 'xs:boolean'.", lexical.NormalizeWhiteSpace(getAttr(elem, attrFixed), lexical.WhiteSpaceCollapse))
	c.schemaError(ctx, schemaParserErrorAttr(c.filename, elem.Line(),
		elem.LocalName(), elem.LocalName(), attrFixed, msg))

	return false
}

// captureFacetNS records the in-scope namespace bindings at a single range-facet
// element so a namespace-sensitive bound value (e.g. a prefixed xs:QName) can be
// resolved later when that specific bound is validated against its base type.
// Each range facet captures its OWN context because sibling facets in the same
// <xs:restriction> may declare different prefixes; the bound must be resolved
// with the prefixes in scope at its own element, not a shared snapshot.
func captureFacetNS(ce *xdm.Element) map[string]string {
	nsCtx := xdm.LexicalNamespaceBindings(ce)
	nsCopy := make(map[string]string, len(nsCtx))
	maps.Copy(nsCopy, nsCtx)

	return nsCopy
}

func (c *compiler) compilePattern(source string) (*pattern.Program, error) {
	if c.legacyPatternClasses {
		return pattern.CompileLegacyClassPattern(source)
	}

	return pattern.CompileSchemaPattern(source, c.version == Version11)
}
