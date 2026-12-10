// Derived from lestrrat-go/helium at 7362c0a70122a757780f4d0b545a9b370dead6ab.
// Copyright (c) 2015 lestrrat. MIT License; see licenses/MIT-helium.txt at the repository root.

package xslt

import (
	"context"
	"errors"
	"maps"
	"slices"
	"strings"

	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/transform/internal/schematypes"
	"github.com/skarm/xmlsec/transform/internal/xdm"
	"github.com/skarm/xmlsec/transform/internal/xpath"
)

const errCodeXTSE1650 = "XTSE1650"

func (c *compiler) compileImportSchema(ctx context.Context, elem *xdm.Element) error {
	if !c.stylesheet.schemaAware {
		return staticError(errCodeXTSE1650, "schema imports require a schema-aware processor")
	}

	if err := c.validateKnownElementAttributes(ctx, elem); err != nil {
		return err
	}

	if c.stylesheet.schemaImportsEnabled {
		return c.collectSchemaImport(elem)
	}

	if err := c.validateEmptyElement(ctx, elem, "xsl:import-schema"); err != nil {
		return staticErrorCause(errCodeXTSE0220, err, "xsl:import-schema only imports the application-selected schema")
	}

	namespace := strings.TrimSpace(getAttr(elem, nameNamespace))
	if namespace != c.stylesheet.schema.TargetNamespace() {
		return staticError(errCodeXTSE0220, "xsl:import-schema namespace %q is not the selected schema", namespace)
	}

	c.stylesheet.schemaImported = true

	return nil
}

// schemaDeclsForValidation returns the in-scope schema declarations for
// compile-time static checking, or nil when the stylesheet is not schema-aware.
// When non-nil it lets the xpath static check permit an unprefixed atomic/schema
// type name (resolved against the default element/type namespace or as a
// no-namespace schema type) instead of raising XPST0081.
func (c *compiler) schemaDeclsForValidation() xpath.SchemaDeclarations {
	return c.stylesheet.schemaDeclarations()
}

func (s *Stylesheet) schemaDeclarations() xpath.SchemaDeclarations {
	if s == nil {
		return nil
	}

	if s.schemaImportsEnabled {
		return s.schemaImports
	}

	if !s.schemaImported {
		return nil
	}

	return schematypes.Declarations{Schema: s.schema}
}

// validateAsSequenceType checks compile-time validity of an as= sequenceType
// expression when schemas are imported. It detects schema-element(Q) and
// schema-attribute(Q) references and verifies that Q is declared in at least
// one imported schema. Raises XTSE0590 when a referenced element or attribute
// is not found. An unprefixed schema-element()/schema-attribute() name resolves
// against the in-scope xpath-default-namespace.
//
// This covers the most common case where compile-time static errors arise:
// using schema-element() or schema-attribute() with an undeclared name.
func (c *compiler) validateAsSequenceType(ctx context.Context, elem *xdm.Element, as string, context string) error {
	if as == "" {
		if _, present := elem.GetAttribute(nameAs); present {
			return staticError(lexicon.ErrXPST0003, "%s: empty 'as' type", context)
		}
	}

	defaultNS, hasDefaultNS := c.declarationDefaultNamespace(elem)

	return c.validateAsSequenceTypeWithNS(ctx, as, context, inScopeNamespaces(elem), defaultNS, hasDefaultNS)
}

// validateAsSequenceTypeWithNS is like validateAsSequenceType but resolves
// schema-element()/schema-attribute() QNames against the supplied namespace
// bindings instead of the mutable compiler-wide c.nsBindings, and resolves an
// UNPREFIXED schema-element()/schema-attribute() name against the supplied
// xpath-default-namespace when hasXPathDefaultNS is set. This lets declarations
// such as xsl:global-context-item validate their @as type against the exact
// namespace context in scope at the declaration element itself — matching the
// runtime resolveSchemaQName logic so an unprefixed name with an in-scope
// xpath-default-namespace is not wrongly resolved to {}name at compile time.
func (c *compiler) validateAsSequenceTypeWithNS(_ context.Context, as string, context string, ns map[string]string, defaultNS string, hasDefaultNS bool) error {
	if as == "" {
		return nil
	}
	// Validate syntax of the sequence type expression (catches errors
	// like function(xs:integer) missing "as ReturnType").
	st, err := xpath.ParseSequenceType(as)
	if err != nil {
		if xpErr, ok := errors.AsType[*xdm.Error](err); ok {
			return staticError(xpErr.Code, "%s: invalid 'as' type: %s", context, err)
		}

		return staticError(lexicon.ErrXPST0003, "%s: invalid 'as' type: %s", context, err)
	}

	if !c.stylesheet.schemaAware && requiresSchemaNodeTest(st.ItemTest, ns, defaultNS, hasDefaultNS) {
		return staticError(errCodeXTSE1660, "%s: 'as' requires schema-annotated nodes", context)
	}

	if err := xpath.ValidateSequenceTypeForVersion(st, ns, defaultNS, c.schemaDeclsForValidation(), c.stylesheet.xpathVersion()); err != nil {
		return err
	}

	return nil
}

func requiresSchemaNodeTest(test xdm.NodeTest, ns map[string]string, defaultNS string, hasDefaultNS bool) bool {
	var typeName string

	attribute := false

	switch typed := test.(type) {
	case xdm.ElementTest:
		typeName = typed.TypeName
	case xdm.AttributeTest:
		typeName = typed.TypeName
		attribute = true
	case xdm.DocumentTest:
		return requiresSchemaNodeTest(typed.Inner, ns, defaultNS, hasDefaultNS)
	case xdm.SchemaElementTest, xdm.SchemaAttributeTest:
		return true
	default:
		return false
	}

	if typeName == "" {
		return false
	}

	local, uri := resolveSequenceTypeQName(typeName, qnameTypeName, nsResolverFromMap(ns), defaultNS, hasDefaultNS)
	if uri != lexicon.NamespaceXSD {
		return true
	}

	if attribute {
		return local != lexicon.TypeUntypedAtomic && local != lexicon.TypeAnyAtomicType && local != lexicon.TypeAnySimpleType
	}

	return local != strings.TrimPrefix(lexicon.XSUntyped, lexicon.PrefixXS+":") && local != lexicon.TypeAnyType
}

// checkTypedModePatterns validates XTSE3105: for modes declared with
// typed="strict", every template match pattern whose first step uses an axis
// with principal node kind Element and whose NodeTest is an EQName must
// correspond to a global element declaration in the imported schemas.
func checkTypedModePatterns(ctx context.Context, ss *Stylesheet) error {
	if !ss.schemaImportsEnabled {
		return nil
	}

	for _, mode := range slices.Sorted(maps.Keys(ss.modeDefs)) {
		if ss.modeDefs[mode].Typed != validationStrict {
			continue
		}

		key := mode
		if key == modeDefault {
			key = ""
		}

		for _, rules := range [][]*template{ss.modeTemplates[key], ss.modeTemplates[modeAll]} {
			for _, rule := range rules {
				if err := xpath.Charge(ctx, 1); err != nil {
					return err
				}

				decls := ss.schemaDeclarations()
				if rule.OwnerPackage != nil {
					decls = rule.OwnerPackage.schemaDeclarations()
				}

				if err := rule.Match.checkStrictMode(decls, mode); err != nil {
					return err
				}
			}
		}
	}

	return nil
}

func (p *pattern) checkStrictMode(declarations xpath.SchemaDeclarations, mode string) error {
	if p == nil {
		return nil
	}

	for _, alternative := range p.Alternatives {
		for name := range strictModeStepNames(alternative.expr) {
			ns := name.URI
			if !name.URIQualified && ns == "" {
				if name.Prefix != "" {
					ns = resolvePatternPrefix(p.nsBindings, name.Prefix)
				} else {
					ns = p.xpathDefaultNS
				}
			}

			if declarations != nil {
				if _, ok := declarations.LookupSchemaElement(name.Local, ns); ok {
					continue
				}
			}

			return staticError(errCodeXTSE3105, "pattern %q in strict typed mode %q requires a global element declaration for %s", p.source, mode, xdm.QAnnotation(ns, name.Local))
		}
	}

	return nil
}

// XPath represents each relative pattern path by a LocationPath. A leading
// // contributes a synthetic axis step, which is not the first written step.
func strictModeStepNames(expr xpath.Expr) func(func(xdm.NameTest) bool) {
	return func(yield func(xdm.NameTest) bool) { visitStrictModeSteps(expr, yield) }
}

func visitStrictModeSteps(expr xpath.Expr, yield func(xdm.NameTest) bool) bool {
	switch e := expr.(type) {
	case xpath.LocationPath:
		return checkStrictModeFirstStep(e.Steps, yield)
	case *xpath.LocationPath:
		return checkStrictModeFirstStep(e.Steps, yield)
	case xpath.PathExpr:
		return visitStrictModeSteps(e.Filter, yield) && (e.Path == nil || checkStrictModeFirstStep(e.Path.Steps, yield))
	case xpath.PathStepExpr:
		return visitStrictModeSteps(e.Left, yield) && visitStrictModeSteps(e.Right, yield)
	case *xpath.PathStepExpr:
		return visitStrictModeSteps(*e, yield)
	case xpath.FilterExpr:
		return visitStrictModeSteps(e.Expr, yield)
	case xpath.UnionExpr:
		return visitStrictModeSteps(e.Left, yield) && visitStrictModeSteps(e.Right, yield)
	case xpath.IntersectExceptExpr:
		return visitStrictModeSteps(e.Left, yield) && visitStrictModeSteps(e.Right, yield)
	}

	return true
}

func checkStrictModeFirstStep(steps []xpath.Step, yield func(xdm.NameTest) bool) bool {
	for _, step := range steps {
		if step.Axis == xpath.AxisDescendantOrSelf && !step.ExplicitAxis {
			continue
		}

		if name, ok := step.NodeTest.(xdm.NameTest); ok && name.Local != "*" && name.Prefix != "*" &&
			step.Axis != xpath.AxisAttribute && step.Axis != xpath.AxisNamespace {
			return yield(name)
		}

		break
	}

	return true
}

// resolveXSDTypeName normalizes a QName type reference (e.g., "xs:ID",
// "xsd:integer", or "Q{http://www.w3.org/2001/XMLSchema}ID") to the
// canonical "xs:..." prefix form used by xpath constants. A bare (unprefixed)
// name is resolved against no namespace.
func resolveXSDTypeName(qname string, nsBindings map[string]string) string {
	return resolveXSDTypeNameNS(qname, nsBindings, "", false)
}

// resolveXSDTypeNameNS is like resolveXSDTypeName but resolves a bare
// (unprefixed) non-builtin type name against the in-scope xpath-default-namespace
// when one is in effect. Per XSLT/XPath, an unprefixed type name in an @as/@type
// attribute takes the default element/type namespace; a built-in xs: name and a
// prefixed/EQName form are unaffected.
func resolveXSDTypeNameNS(qname string, nsBindings map[string]string, xpathDefaultNS string, hasXPathDefaultNS bool) string {
	qname = strings.TrimSpace(qname)
	if qname == "" {
		return ""
	}

	if strings.HasPrefix(qname, lexicon.EQNamePrefix) {
		closeIdx := strings.IndexByte(qname, '}')
		if closeIdx > 0 {
			uri := qname[2:closeIdx]

			local := qname[closeIdx+1:]
			if uri == lexicon.NamespaceXSD {
				return lexicon.PrefixXS + ":" + local
			}

			return qname
		}
	}

	if prefix, local, ok := strings.Cut(qname, ":"); ok {
		if prefix == lexicon.PrefixXS || prefix == lexicon.PrefixXSD {
			return lexicon.PrefixXS + ":" + local
		}

		if uri, ok := nsBindings[prefix]; ok {
			if uri == lexicon.NamespaceXSD {
				return lexicon.PrefixXS + ":" + local
			}
			// User-defined type: resolve to Q{ns}local canonical form.
			return xdm.QAnnotation(uri, local)
		}
	}
	// Bare name (no prefix, no Q{} wrapper): a user-defined type taking the
	// in-scope default element/type namespace (xpath-default-namespace) when one
	// is in effect, else no namespace. Use Q{} annotation form to match
	// xsdTypeNameFromDef.
	if hasXPathDefaultNS && xpathDefaultNS != "" {
		return xdm.QAnnotation(xpathDefaultNS, qname)
	}

	return "Q{}" + qname
}
