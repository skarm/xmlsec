// Derived from github.com/lestrrat-go/helium v0.12.0. Copyright (c) 2015 lestrrat.
// MIT License; see licenses/MIT-helium.txt at the repository root.

package xsd

import (
	"context"
	"fmt"

	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/transform/xdm"
)

func (c *compiler) parseNamedGroup(ctx context.Context, elem *xdm.Element) error {
	name, ok, err := c.readRequiredTopLevelNCName(ctx, elem, "xsd: named group missing name", "group", false)
	if err != nil || !ok {
		return err
	}

	// A named model group DEFINITION (§3.7.2) has only the id and name attributes;
	// minOccurs/maxOccurs belong exclusively to the model group REFERENCE (particle)
	// form (§3.8.2). A definition carrying either is a schema-representation error.
	// This is a version-INDEPENDENT XSD rule and does not affect a group reference,
	// which is parsed elsewhere and legitimately admits the occurrence attributes.
	if c.filename != "" {
		for _, occ := range []string{attrMinOccurs, attrMaxOccurs} {
			if hasAttr(elem, occ) {
				c.schemaError(ctx, schemaParserErrorAttr(c.diagSource(), elem.Line(),
					elem.LocalName(), "group", occ,
					"Attribute '"+occ+"' is not allowed on a model group definition."))
			}
		}
	}

	qn := schemaQName{Local: name, NS: c.schema.targetNamespace}

	// Check for a duplicate model group BEFORE parsing the compositor body, so a
	// rejected component records no group references that would produce unrelated
	// follow-on errors. An xs:redefine override that was validated and consumed
	// by the redefine loop is pre-authorized and skips the report.
	if _, exists := c.schema.groups[qn]; exists && !c.redefineConsumed(redefineKindGroup, qn) {
		c.reportDuplicateComponent(ctx, elem, "group", "A global model group definition", qn)
		return nil
	}

	// A named model group definition has the content model (annotation?, (all |
	// choice | sequence)) per XSD Structures §3.7.2: exactly one model group child
	// (sequence, choice, or all), at most one annotation which must PRECEDE the
	// model group, and no other element children. This is a version-INDEPENDENT
	// schema-representation rule, enforced in both XSD 1.0 and 1.1.
	reportGrammar := func(ce *xdm.Element, msg string) {
		c.schemaError(ctx, schemaParserError(c.diagSource(), ce.Line(), ce.LocalName(), "group", msg))
	}

	var mgSeen, annotSeen, hadGrammarError bool

	for child := range xdm.Children(elem) {
		if child.Type() != xdm.ElementNode {
			continue
		}

		ce, ok := xdm.AsNode[*xdm.Element](child)
		if !ok {
			continue
		}

		var compositor modelGroupKind

		switch {
		case isXSDElement(ce, elemSequence):
			compositor = compositorSequence
		case isXSDElement(ce, elemChoice):
			compositor = compositorChoice
		case isXSDElement(ce, elemAll):
			compositor = compositorAll
		case isXSDElement(ce, elemAnnotation):
			switch {
			case annotSeen:
				reportGrammar(ce, "A model group definition must not have more than one annotation.")

				hadGrammarError = true
			case mgSeen:
				reportGrammar(ce, "The annotation must appear before the model group ('all', 'choice' or 'sequence').")

				hadGrammarError = true
			}

			annotSeen = true

			continue
		default:
			reportGrammar(ce, fmt.Sprintf("The content of a model group definition is restricted to (annotation?, (all | choice | sequence)); '%s' is not allowed.", ce.LocalName()))

			hadGrammarError = true

			continue
		}

		if mgSeen {
			reportGrammar(ce, "A model group definition must contain exactly one model group ('all', 'choice' or 'sequence').")

			hadGrammarError = true

			continue
		}

		mgSeen = true

		c.checkNamedGroupOccurs(ctx, ce, compositor)

		mg, err := c.parseModelGroup(ctx, ce, compositor)
		if err != nil {
			return err
		}

		c.schema.groups[qn] = mg
		// Record the declaring source so cos-element-consistent can be run over
		// standalone named groups (those no complex type references). The
		// declaring file is the include file when inside an include/redefine,
		// else this compiler's filename (mirroring IDConstraint.Source).
		source := c.filename
		if c.includeFile != "" {
			source = c.includeFile
		}

		c.groupSources[qn] = groupSource{line: elem.Line(), source: source}
	}
	// The model group child is REQUIRED. A group carrying only an annotation (or
	// only stray children) is invalid; suppress the duplicate diagnostic when a
	// stray/misplaced child already produced a grammar error on this group.
	if !mgSeen && !hadGrammarError {
		reportGrammar(elem, "A model group definition must contain exactly one model group ('all', 'choice' or 'sequence').")
	}

	return nil
}

func (c *compiler) checkNamedGroupOccurs(ctx context.Context, ce *xdm.Element, compositor modelGroupKind) {
	// The model group child of a named group DEFINITION uses the schema-for-
	// schemas "simpleExplicitGroup" (choice/sequence) / named-group "all"
	// content model, which does NOT admit minOccurs/maxOccurs — unlike the
	// inline "explicitGroup" particle and the model group REFERENCE form,
	// which both do carry them (§3.7.2/§3.8.2). A child all/choice/sequence
	// carrying either is a schema-representation error; report-and-continue so
	// the group still compiles. Version-INDEPENDENT XSD rule.
	if c.filename != "" {
		compElem := elemSequence

		switch compositor {
		case compositorChoice:
			compElem = elemChoice
		case compositorAll:
			compElem = elemAll
		}

		for _, occ := range []string{attrMinOccurs, attrMaxOccurs} {
			if hasAttr(ce, occ) {
				c.schemaError(ctx, schemaParserErrorAttr(c.diagSource(), ce.Line(),
					ce.LocalName(), compElem, occ,
					"Attribute '"+occ+"' is not allowed on the model group of a model group definition."))
			}
		}
	}
}

func (c *compiler) parseNamedAttributeGroup(ctx context.Context, elem *xdm.Element) error {
	name, ok, err := c.readRequiredTopLevelNCName(ctx, elem, "xsd: named attributeGroup missing name", "attributeGroup", false)
	if err != nil || !ok {
		return err
	}

	qn := schemaQName{Local: name, NS: c.schema.targetNamespace}
	// An xs:redefine override that was validated and consumed by the redefine
	// loop is pre-authorized and skips the report.
	if _, exists := c.schema.attrGroups[qn]; exists && !c.redefineConsumed(redefineKindAttrGroup, qn) {
		c.reportDuplicateComponent(ctx, elem, "attributeGroup", "A global attribute group definition", qn)
		return nil
	}

	var state namedAttributeGroupBody

	reportAfterWildcard := func(ce *xdm.Element) {
		c.schemaError(ctx, schemaParserError(c.diagSource(), ce.Line(), ce.LocalName(), "attributeGroup",
			fmt.Sprintf("The attribute declaration '%s' must appear before the attribute wildcard 'anyAttribute'.", ce.LocalName())))
	}

	for child := range xdm.Children(elem) {
		if child.Type() != xdm.ElementNode {
			continue
		}

		ce, ok := xdm.AsNode[*xdm.Element](child)
		if !ok {
			continue
		}
		// annotation? — at most one (checkAnnotations), and it must precede the
		// attribute uses. An annotation appearing AFTER any content particle
		// violates the (annotation?, ((attribute | attributeGroup)*, anyAttribute?))
		// content model. Version-INDEPENDENT XSD rule (§3.6.2).
		if ce.URI() != lexicon.NamespaceXSD {
			continue
		}

		c.readNamedAttributeGroupChild(ctx, ce, qn, &state, reportAfterWildcard)
	}

	c.schema.attrGroups[qn] = state.attrs
	// Record the declaring source so the duplicate-attribute-use diagnostic cites
	// the file the group was actually declared in: the include file when inside an
	// include/redefine, else this compiler's filename (mirroring parseNamedGroup /
	// IDConstraint.Source).
	c.attrGroupSources[qn] = attrGroupSource{line: elem.Line(), source: c.diagSource()}

	return nil
}

type namedAttributeGroupBody struct {
	sawContent, anyAttributeSeen bool
	attrs                        []*attributeUse
}

func (c *compiler) readNamedAttributeGroupChild(ctx context.Context, ce *xdm.Element, qn schemaQName, state *namedAttributeGroupBody, reportAfterWildcard func(*xdm.Element)) {
	switch ce.LocalName() {
	case elemAnnotation:
		if c.filename != "" && state.sawContent {
			c.schemaError(ctx, schemaParserError(c.diagSource(), ce.Line(), ce.LocalName(), "attributeGroup",
				"The annotation must appear before the attribute declarations of an attribute group definition."))
		}

		return
	case elemAttribute:
		state.sawContent = true

		if c.version == Version11 && state.anyAttributeSeen {
			reportAfterWildcard(ce)
			return
		}
		// A use="prohibited" attribute declared directly inside an
		// <xs:attributeGroup> is pointless: it cannot remove a use the group
		// itself declares, and propagating it as a blocking use would wrongly
		// stop an xs:anyAttribute wildcard in a referencing type from admitting
		// the attribute. libxml2 warns and SKIPS it, so the wildcard still
		// admits the attribute. Mirror that here (parent type is attributeGroup).
		if au := c.parseAttributeGroupUse(ctx, ce); au != nil {
			state.attrs = append(state.attrs, au)
		}

	case elemAnyAttribute:
		if c.version == Version11 {
			state.sawContent = true
		}

		state.anyAttributeSeen = c.readNamedAttributeGroupWildcard(ctx, ce, qn, state.anyAttributeSeen)
	case elemAttributeGroup:
		state.sawContent = true

		c.checkAttrGroupRef(ctx, ce)

		if c.version == Version11 && state.anyAttributeSeen {
			reportAfterWildcard(ce)
			return
		}

		c.recordNamedAttributeGroupRef(ctx, ce, qn)

	default:
		if c.filename == "" {
			return
		}

		c.schemaError(ctx, schemaParserError(c.diagSource(), ce.Line(), ce.LocalName(), "attributeGroup",
			fmt.Sprintf("The element '%s' is not allowed in an attributeGroup; content is restricted to (annotation?, ((attribute | attributeGroup)*, anyAttribute?)).", ce.LocalName())))
	}
}

func (c *compiler) readNamedAttributeGroupWildcard(ctx context.Context, elem *xdm.Element, qn schemaQName, seen bool) bool {
	if c.version != Version11 {
		// In 1.0, record only the legacy wildcard properties without diagnostics.
		if _, exists := c.attrGroupWildcards[qn]; !exists {
			c.attrGroupWildcards[qn] = c.readAttributeGroupWildcard10(elem)
		}

		return seen
	}

	if seen {
		c.schemaError(ctx, schemaParserError(c.diagSource(), elem.Line(), elem.LocalName(), elemAttributeGroup,
			fmt.Sprintf("An attribute group definition must not have more than one attribute wildcard (found a second '%s').", elem.LocalName())))
	} else {
		c.attrGroupWildcards[qn] = c.readWildcard(ctx, elem)
	}

	return true
}

func (c *compiler) readAttributeGroupWildcard10(elem *xdm.Element) *wildcard {
	ns := wildcardNSAny
	if hasAttr(elem, attrNamespace) {
		ns = getAttr(elem, attrNamespace)
	}

	return &wildcard{Namespace: ns, ProcessContents: quietProcessContents(elem), TargetNS: c.schema.targetNamespace}
}

func (c *compiler) recordNamedAttributeGroupRef(ctx context.Context, ce *xdm.Element, qn schemaQName) {
	if hasAttr(ce, attrRef) {
		ref := getAttr(ce, attrRef)

		refQN := c.resolveQName(ctx, ce, attrRef, ref)
		if ref != "" && refQN == qn {
			// XSD 1.1 permits circular attribute group definitions (W3C bug
			// 15795 / attgC010-C031): a direct self-reference contributes
			// nothing new (the group's own attribute uses are already
			// collected), so it is silently dropped without a diagnostic.
			// XSD 1.0 rejects it (src-attribute_group.3), byte-identical.
			if c.version != Version11 {
				c.reportCircularAttrGroupRef(ctx, ce, qn)
			}

			return
		}

		c.attrGroupRefChildren[qn] = append(c.attrGroupRefChildren[qn], refQN)
		// Record the back-edge ref element's own source so an indirect-cycle
		// diagnostic cites this <xs:attributeGroup ref="..."> line/file, not
		// the owning group's declaration line.
		c.attrGroupRefSources[qn] = append(c.attrGroupRefSources[qn], attrGroupSource{line: ce.Line(), source: c.diagSource()})
	}
}

func (c *compiler) parseAttributeGroupUse(ctx context.Context, ce *xdm.Element) *attributeUse {
	if getAttr(ce, attrUse) == attrValProhibited {
		// The prohibited use is skipped as pointless (below), but a value
		// constraint on it is still a schema-representation error the
		// pointless-skip must not swallow. The "default requires use=optional"
		// rule (§3.2.3) is version-INDEPENDENT — checkAttributeUse enforces it
		// on a prohibited use OUTSIDE a group in both versions, so mirror it
		// here so a prohibited-with-default use INSIDE a group is rejected too
		// (W3C msMeta/Attribute_w3c attKb005). The fixed-value defect is a 1.1
		// Schema Representation Constraint (Attribute Declaration
		// Representation OK); gate it on Version11 so 1.0 stays byte-identical.
		if hasAttr(ce, attrDefault) {
			c.schemaError(ctx, schemaParserError(c.diagSource(), ce.Line(), ce.LocalName(), "attribute",
				"The value of the attribute 'use' must be 'optional' if the attribute 'default' is present."))
		}

		if c.version == Version11 && hasAttr(ce, attrFixed) {
			c.schemaError(ctx, schemaParserError(c.diagSource(), ce.Line(), ce.LocalName(), "attribute",
				"The attribute 'fixed' is not allowed when the value of the attribute 'use' is 'prohibited'."))
		}

		if c.filename != "" {
			c.errorHandler.Handle(ctx, newLeveledError(schemaParserWarning(c.diagSource(), ce.Line(), ce.LocalName(), "attribute",
				"Skipping attribute use prohibition, since it is pointless inside an <attributeGroup>."), warningLevel))
		}

		return nil
	}

	return c.parseAttributeUse(ctx, ce)
}

// refPresentEmpty reports whether @ref is PRESENT but collapses to the empty
// string ("" or whitespace-only). @ref is an xs:QName (whiteSpace fixed
// "collapse"), so a present-but-collapse-empty ref is an invalid (empty) QName —
// the reference form's PRIMARY attribute is malformed. Both reference checks
// (checkContentModelGroupRef / checkAttrGroupRef) use this to report that one
// value diagnostic and suppress the @name-prohibition secondary, so the two forms
// behave identically and present-empty ≡ whitespace-only.
func refPresentEmpty(elem *xdm.Element) bool {
	return hasAttr(elem, attrRef) && collapsedAttr(elem, attrRef) == ""
}

// checkAttrGroupRef enforces the XML representation of an attributeGroup
// REFERENCE (§3.6.2): a nested <xs:attributeGroup> appearing inside a named
// attribute group definition, a complexType, or a derivation body is a reference,
// whose content model is (annotation?) and whose only relevant attribute is 'ref'.
// A '@name' — the DEFINITION form, which is valid only as a top-level xs:schema or
// xs:redefine child — is a schema-representation error, as is any non-annotation
// element child (e.g. a nested xs:attribute/xs:attributeGroup/xs:anyAttribute). The
// '@name' prohibition fires only for a GENUINELY-PRESENT (collapse-non-empty) value
// (via ncnameCompanionUsable); a present-but-collapse-empty @name (""/whitespace-only,
// xs:NCName collapses) is instead reported as the one invalid-NCName value diagnostic
// with no spurious "name not allowed" secondary, so present-empty ≡ whitespace-only. The
// PERMITTED XSD 1.1 circular self-reference uses this reference form (ref only, no
// name, no content) and is therefore unaffected. Version-INDEPENDENT XSD rule.
func (c *compiler) checkAttrGroupRef(ctx context.Context, ce *xdm.Element) {
	if c.filename == "" {
		return
	}
	// @ref is the PRIMARY reference attribute. A present-but-collapse-empty
	// ref="" / "   " is an invalid (empty) QName — the caller's resolveQName reports
	// that one value diagnostic — so SUPPRESS the @name-prohibition secondary here,
	// uniformly with checkContentModelGroupRef, so the two reference forms behave
	// identically (one invalid-QName diagnostic, no spurious "name not allowed").
	if !refPresentEmpty(ce) && c.ncnameCompanionUsable(ctx, ce, elemAttributeGroup) {
		c.schemaError(ctx, schemaParserErrorAttr(c.diagSource(), ce.Line(), ce.LocalName(), "attributeGroup", attrName,
			"The attribute 'name' is not allowed on an attributeGroup reference; use 'ref'."))
	}

	for child := range xdm.Children(ce) {
		if child.Type() != xdm.ElementNode {
			continue
		}

		sub, ok := xdm.AsNode[*xdm.Element](child)
		if !ok {
			continue
		}

		if isXSDElement(sub, elemAnnotation) {
			continue
		}

		c.schemaError(ctx, schemaParserError(c.diagSource(), sub.Line(), sub.LocalName(), "attributeGroup",
			fmt.Sprintf("The content of an attributeGroup reference is restricted to (annotation?); the element '%s' is not allowed.", sub.LocalName())))
	}
}

// checkContentModelGroupRef enforces the XML representation of a model group
// REFERENCE (§3.8.2): a <xs:group> appearing as a particle inside a content
// model — directly under an xs:complexType, inside an xs:extension/xs:restriction
// derivation body, or nested in an xs:sequence/xs:choice/xs:all — is a reference,
// whose only naming attribute is 'ref' and whose content model is (annotation?).
// A '@name' — the DEFINITION form, valid only as a top-level xs:schema /
// xs:redefine / xs:override child — is a schema-representation error (fired only for
// a GENUINELY-PRESENT collapse-non-empty value via ncnameCompanionUsable; a
// present-but-collapse-empty @name ""/whitespace-only yields the one invalid-NCName
// value diagnostic and no "name not allowed" secondary, present-empty ≡
// whitespace-only), as is a missing 'ref' or any non-annotation element child. It
// returns true when the
// reference is structurally well-formed (a PRESENT 'ref' attribute, no 'name', no
// stray child), so the caller records the group ref and resolves its value — a
// PRESENT-but-empty ref="" is passed through as a present ref so resolveQName reports
// it as an invalid (empty) QName, and it is never silently dropped here; false
// (having reported the error) otherwise. Version-INDEPENDENT XSD rule.
func (c *compiler) checkContentModelGroupRef(ctx context.Context, ce *xdm.Element) bool {
	ref := getAttr(ce, attrRef)
	if c.filename == "" {
		// Representation diagnostics need a source label; preserve the legacy
		// behavior (record only a non-empty ref) when none is available.
		return ref != ""
	}
	// @ref is the PRIMARY reference attribute. A present-but-collapse-empty
	// ref="" / "   " is an invalid (empty) QName: report that ONE value diagnostic
	// and reject the ref, SUPPRESSING the @name-prohibition secondary — uniformly
	// with checkAttrGroupRef. The caller skips resolution on a false return, so this
	// is the sole report and present-empty ≡ whitespace-only.
	if refPresentEmpty(ce) {
		c.reportInvalidQNameValue(ctx, ce, attrRef, "")
		return false
	}

	ok := true

	if c.ncnameCompanionUsable(ctx, ce, elemGroup) {
		c.schemaError(ctx, schemaParserErrorAttr(c.diagSource(), ce.Line(), ce.LocalName(), "group", attrName,
			"The attribute 'name' is not allowed on a model group reference; use 'ref'."))

		ok = false
	}

	if !hasAttr(ce, attrRef) {
		c.schemaError(ctx, schemaParserErrorAttr(c.diagSource(), ce.Line(), ce.LocalName(), "group", attrRef,
			"A model group reference must have a 'ref' attribute."))

		ok = false
	}
	// content model (annotation?): no non-annotation element children.
	for child := range xdm.Children(ce) {
		if child.Type() != xdm.ElementNode {
			continue
		}

		sub, isElem := xdm.AsNode[*xdm.Element](child)
		if !isElem {
			continue
		}

		if isXSDElement(sub, elemAnnotation) {
			continue
		}

		c.schemaError(ctx, schemaParserError(c.diagSource(), sub.Line(), sub.LocalName(), "group",
			fmt.Sprintf("The content of a model group reference is restricted to (annotation?); the element '%s' is not allowed.", sub.LocalName())))

		ok = false
	}
	// ok already implies a PRESENT 'ref' (a missing 'ref' set ok=false above): a
	// present-but-empty ref="" stays well-formed here so the caller resolves it and
	// resolveQName reports the empty value as an invalid QName.
	return ok
}

func (c *compiler) parseModelGroup(ctx context.Context, elem *xdm.Element, compositor modelGroupKind) (*modelGroup, error) {
	// An xs:all compositor has special occurrence constraints (XSD Part 1
	// §3.8.6 / cos-all-limited): its own minOccurs must be 0 or 1, its maxOccurs
	// must be 1, and each element particle directly inside it must have
	// minOccurs/maxOccurs of 0 or 1. libxml2 reports these with all-specific
	// wording instead of the generic xs:nonNegativeInteger/xs:allNNI diagnostics,
	// so the all compositor is validated by validateAllOccurs, not the generic
	// validateOccursAttrs.
	if compositor == compositorAll {
		c.validateAllOccurs(ctx, elem)
	} else {
		c.validateOccursAttrs(ctx, elem)
	}

	minOccurs, maxOccurs := parseParticleOccurs(elem)
	mg := &modelGroup{
		Compositor: compositor,
		MinOccurs:  minOccurs,
		MaxOccurs:  maxOccurs,
	}

	// The XML representation of an inline model group has the content model
	// (annotation?, particle*) per XSD Structures §3.8.2: an xs:sequence/xs:choice
	// admits (element | group | choice | sequence | any) particles, while an
	// xs:all admits only (element) in XSD 1.0 — 1.1 additionally admits (any |
	// group). In all three compositors at most one annotation is permitted and it
	// must PRECEDE every particle, and no non-particle element (e.g. xs:simpleType,
	// xs:complexType, xs:attribute) may appear. An inline model group also carries
	// no @name attribute. These are schema-representation rules; the version split
	// is confined to the xs:all particle-kind set so the sequence/choice grammar
	// and the XSD 1.0 output stay byte-identical for valid model groups.
	compElem := elemSequence

	switch compositor {
	case compositorChoice:
		compElem = elemChoice
	case compositorAll:
		compElem = elemAll
	}

	expectedContent := "(annotation?, (element | group | choice | sequence | any)*)"
	if compositor == compositorAll {
		expectedContent = "(annotation?, element*)"
		if c.version == Version11 {
			expectedContent = "(annotation?, (element | any | group)*)"
		}
	}

	reportGrammar := func(ce *xdm.Element, msg string) {
		c.schemaError(ctx, schemaParserError(c.diagSource(), ce.Line(), ce.LocalName(), compElem, msg))
	}
	reportStray := func(ce *xdm.Element) {
		reportGrammar(ce, fmt.Sprintf("The content is not valid. Expected is %s.", expectedContent))
	}
	// An inline model group must not carry a @name attribute. The prohibition fires
	// only for a GENUINELY-PRESENT (collapse-non-empty) value; a present-but-collapse-
	// empty @name (""/whitespace-only, xs:NCName collapses) is instead the one
	// invalid-NCName value diagnostic with no "name not allowed" secondary
	// (present-empty ≡ whitespace-only).
	if c.ncnameCompanionUsable(ctx, elem, compElem) {
		c.schemaError(ctx, schemaParserErrorAttr(c.diagSource(), elem.Line(), elem.LocalName(), compElem, attrName,
			"Attribute 'name' is not allowed on an inline model group."))
	}

	var annotSeen, particleSeen bool

	for child := range xdm.Children(elem) {
		if child.Type() != xdm.ElementNode {
			continue
		}

		ce, ok := xdm.AsNode[*xdm.Element](child)
		if !ok {
			continue
		}
		// annotation? — at most one, and it must precede every particle.
		if isXSDElement(ce, elemAnnotation) {
			switch {
			case annotSeen:
				reportGrammar(ce, "A model group must not have more than one annotation.")
			case particleSeen:
				reportGrammar(ce, "The annotation must appear before the particles of a model group.")
			}

			annotSeen = true

			continue
		}

		particleSeen = true

		if err := c.parseModelGroupParticle(ctx, ce, mg, reportStray); err != nil {
			return nil, err
		}
	}

	return mg, nil
}

func (c *compiler) parseModelGroupParticle(ctx context.Context, ce *xdm.Element, mg *modelGroup, reportStray func(*xdm.Element)) error {
	compositor := mg.Compositor

	switch {
	case isXSDElement(ce, elemElement):
		p, err := c.parseLocalElement(ctx, ce)
		if err != nil {
			return err
		}
		// An element particle directly inside an xs:all may repeat at most
		// once: both minOccurs and maxOccurs must be 0 or 1 (cos-all-limited).
		// checkLocalElement has already emitted the generic occurs ordering
		// (e.g. min>max), so this only adds the all-specific diagnostic.
		if compositor == compositorAll {
			c.checkAllElementParticleOccurs(ctx, ce)
		}

		mg.Particles = append(mg.Particles, p)
	case isXSDElement(ce, elemSequence):
		// xs:all admits no nested sequence in either version.
		if compositor == compositorAll {
			reportStray(ce)
			return nil
		}

		sub, err := c.parseModelGroup(ctx, ce, compositorSequence)
		if err != nil {
			return err
		}

		mg.Particles = append(mg.Particles, &particle{
			MinOccurs: sub.MinOccurs,
			MaxOccurs: sub.MaxOccurs,
			Term:      sub,
		})
	case isXSDElement(ce, elemChoice):
		// xs:all admits no nested choice in either version.
		if compositor == compositorAll {
			reportStray(ce)
			return nil
		}

		sub, err := c.parseModelGroup(ctx, ce, compositorChoice)
		if err != nil {
			return err
		}

		mg.Particles = append(mg.Particles, &particle{
			MinOccurs: sub.MinOccurs,
			MaxOccurs: sub.MaxOccurs,
			Term:      sub,
		})
	case isXSDElement(ce, elemAll):
		return c.parseNestedAll(ctx, ce, mg)
	case isXSDElement(ce, elemAny):
		// XSD 1.0 xs:all content is (annotation?, element*): a wildcard is not
		// an admissible particle. The 1.1 relaxation ((element | any | group))
		// admits it. Mirror the group-ref-in-all stray rejection below.
		if compositor == compositorAll && c.version != Version11 {
			reportStray(ce)
			return nil
		}

		p := c.parseWildcard(ctx, ce)
		mg.Particles = append(mg.Particles, p)
	case isXSDElement(ce, elemGroup):
		// XSD 1.0 xs:all content is (annotation?, element*): a group reference
		// is not admitted. The 1.1 relaxation (a <xs:group ref> resolving to an
		// all group, occurrence 1/1) is handled by the ref path below and gated
		// downstream in checkAllGroupRef.
		if compositor == compositorAll && c.version != Version11 {
			reportStray(ce)
			return nil
		}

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
			// Group reference — create a placeholder model group.
			placeholder := &modelGroup{
				MinOccurs: placeholderMin,
				MaxOccurs: placeholderMax,
			}
			qn := c.resolveQName(ctx, ce, attrRef, ref)
			c.groupRefs[placeholder] = qn
			// Nested reference: this group ref is contained inside another
			// model group (xs:sequence/xs:choice/xs:all), so a resolved 'all'
			// model group is forbidden here.
			c.groupRefSources[placeholder] = groupRefSource{
				line:             ce.Line(),
				local:            ce.LocalName(),
				nested:           true,
				parentCompositor: compositor,
				maxOccursRaw:     getAttr(ce, attrMaxOccurs),
				source:           c.diagSource(),
			}
			mg.Particles = append(mg.Particles, &particle{
				MinOccurs: placeholder.MinOccurs,
				MaxOccurs: placeholder.MaxOccurs,
				Term:      placeholder,
			})
		}
	default:
		// Any other XSD-namespace child (e.g. xs:simpleType, xs:complexType,
		// xs:attribute) is not a particle and is not admitted by a model group's
		// (annotation?, particle*) content model. Foreign-namespace children are
		// left untouched to avoid over-rejecting extension content.
		if ce.URI() == lexicon.NamespaceXSD {
			reportStray(ce)
		}
	}

	return nil
}

func (c *compiler) parseNestedAll(ctx context.Context, ce *xdm.Element, mg *modelGroup) error {
	compositor := mg.Compositor

	// cos-all-limited / Schema Component Constraint: All Group Limited
	// (XSD Part 1 §3.8.6): an 'all' model group may only constitute the
	// whole content model of a complex type — it must NOT appear nested
	// inside an xs:sequence or xs:choice. libxml2 rejects this as invalid
	// content of the enclosing compositor.
	if compositor == compositorSequence || compositor == compositorChoice {
		if c.filename != "" {
			parent := elemSequence
			if compositor == compositorChoice {
				parent = elemChoice
			}

			c.schemaError(ctx, schemaParserError(c.diagSource(), ce.Line(), ce.LocalName(), parent,
				"The content is not valid. Expected is (annotation?, (element | group | choice | sequence | any)*)."))
		}

		return nil
	}
	// XSD 1.1: an INLINE <xs:all> directly inside another <xs:all> is still
	// forbidden by cos-all-limited — only a <xs:group ref> resolving to an
	// all group (occurrence 1/1) is the relaxed allowed nesting. Reject and
	// SKIP so the invalid inline nested all is never built into the model
	// (where the matcher/subsumption flatteners would otherwise treat it as
	// the allowed group-ref case and silently accept it). Gated on Version11
	// so the XSD 1.0 path stays byte-identical.
	if compositor == compositorAll && c.version == Version11 {
		if c.filename != "" {
			c.schemaError(ctx, schemaParserError(c.diagSource(), ce.Line(), ce.LocalName(), elemAll,
				"The content is not valid. Expected is (annotation?, (element | any | group)*)."))
		}

		return nil
	}

	sub, err := c.parseModelGroup(ctx, ce, compositorAll)
	if err != nil {
		return err
	}

	mg.Particles = append(mg.Particles, &particle{
		MinOccurs: sub.MinOccurs,
		MaxOccurs: sub.MaxOccurs,
		Term:      sub,
	})

	return nil
}
