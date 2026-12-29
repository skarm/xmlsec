// Derived from github.com/lestrrat-go/helium v0.12.0. Copyright (c) 2015 lestrrat.
// MIT License; see licenses/MIT-helium.txt at the repository root.

package xsd

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"path"

	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/transform/uripath"
	"github.com/skarm/xmlsec/internal/transform/xdm"
	"github.com/skarm/xmlsec/internal/transform/xdm/lexical"
	"github.com/skarm/xmlsec/internal/xmlchar"
)

// errImportDepthExceeded signals that xs:import recursion reached the
// configured limit. processIncludes propagates this error, and never
// treats it as a warning the way it treats ordinary I/O failures.
var errImportDepthExceeded = errors.New("xsd: max import depth exceeded")

// errIncludeDepthExceeded signals that xs:include/xs:redefine nesting reached
// the configured limit. It is a secondary guard behind the includeVisited
// loaded-set; processNestedIncludes returns it as a fatal compilation error.
var errIncludeDepthExceeded = errors.New("xsd: max include depth exceeded")

type importDiagnostics struct {
	errors []error
}

func (d *importDiagnostics) Handle(_ context.Context, err error) {
	d.errors = append(d.errors, err)
}

func (c *compiler) nestedSchema(ctx context.Context, uri string) (*xdm.Document, error) {
	if c.loadSchema == nil {
		return nil, errors.New("xsd: schema composition requires a resolver")
	}

	return c.loadSchema(ctx, uri)
}

// resolveSchemaLocation uses the shared URI resolver and retains the escaped
// URL spelling delivered to the resource resolver for relative references.
func resolveSchemaLocation(location, base string) (string, error) {
	resolved, err := uripath.ResolveSchemaURI(location, base)
	if err != nil || !uripath.HasURIScheme(base) || uripath.HasURIScheme(location) {
		return resolved, err
	}

	u, err := url.Parse(resolved)
	if err != nil {
		return "", err
	}

	return u.String(), nil
}

// schemaDisplayLoc builds the human-readable location shown in import/include
// diagnostics: the raw schemaLocation resolved against the parent schema
// reference (filename). URI-aware so absolute URIs and URI bases are not
// collapsed by filepath.
func schemaDisplayLoc(filename, loc string) string {
	if uripath.HasURIScheme(loc) {
		return loc
	}

	if uripath.HasURIScheme(filename) {
		resolved, err := resolveSchemaLocation(loc, filename)
		if err == nil {
			return resolved
		}
	}
	// Join in forward-slash space so the diagnostic path is stable across OSes
	// (filepath.Join would emit '\' on Windows).
	return path.Join(path.Dir(uripath.ToSlash(filename)), uripath.ToSlash(loc))
}

// processIncludes handles xs:include and xs:import elements.
func (c *compiler) processIncludes(ctx context.Context, root *xdm.Element) error {
	// Per-document set of xs:override target paths, so the same document overridden
	// twice within one schema document is rejected (XSD 1.1, W3C over022).
	overrideSeen := make(map[string]struct{})

	for child := range xdm.Children(root) {
		if child.Type() != xdm.ElementNode {
			continue
		}

		elem, ok := xdm.AsNode[*xdm.Element](child)
		if !ok {
			continue
		}

		// A descendant may redefine a declaration in this entry
		// document. Snapshot only the root's own components, before the
		// first composition directive contributes any additional names.
		if c.includeDepth == 0 && c.rootKey != "" && c.loadedRedefinable[c.rootKey] == nil &&
			(isXSDElement(elem, elemInclude) || isXSDElement(elem, elemRedefine) || isXSDElement(elem, elemImport)) {
			c.loadedRedefinable[c.rootKey] = &redefinableSet{
				keys:      c.computeRedefinableKeys(nil, nil, nil),
				consumed:  make(map[redefineKind]map[schemaQName]struct{}),
				groups:    c.computeRedefinableGroups(nil),
				chameleon: c.schema.targetNamespace == "",
			}
		}

		if err := c.processComposition(ctx, elem, overrideSeen); err != nil {
			return err
		}
	}

	return nil
}

func (c *compiler) processComposition(ctx context.Context, elem *xdm.Element, overrideSeen map[string]struct{}) error {
	switch {
	case isXSDElement(elem, elemInclude):
		// src-include.1 (§4.2.3 / the schema-for-schemas): @schemaLocation is
		// REQUIRED on xs:include. Its ABSENCE is a schema-representation error
		// (reject the schema), distinct from a present-but-unresolvable
		// schemaLocation supplied to the resolver. Version-independent.
		if !hasAttr(elem, attrSchemaLocation) {
			c.reportMissingSchemaLocation(ctx, elem, elemInclude)
			return nil
		}

		loc := getAttr(elem, attrSchemaLocation)
		if loc == "" {
			return nil
		}

		return c.loadInclude(ctx, loc, elem)
	case isXSDElement(elem, elemImport):
		return c.processImport(ctx, elem)
	case isXSDElement(elem, elemRedefine):
		// The schema-for-schemas gives xs:redefine a CLOSED attribute set:
		// {id, schemaLocation} plus any foreign-namespaced attribute. An
		// unqualified attribute outside that set (e.g. namespace="foo", which
		// belongs to xs:import, not xs:redefine) is a schema-representation
		// error. Version-INDEPENDENT (msMeta/Schema_w3c.xml schH4).
		c.checkRedefineAttrs(ctx, elem)
		// src-redefine.1 (§4.2.5 / the schema-for-schemas): @schemaLocation is
		// REQUIRED on xs:redefine — same representation rule as xs:include above.
		if !hasAttr(elem, attrSchemaLocation) {
			c.reportMissingSchemaLocation(ctx, elem, elemRedefine)
			return nil
		}

		loc := getAttr(elem, attrSchemaLocation)
		if loc == "" {
			return nil
		}

		return c.loadRedefine(ctx, loc, elem)
	case c.version == Version11 && isXSDElement(elem, elemOverride):
		// xs:override is an XSD 1.1 construct. In 1.0 mode it is ignored
		// (skipped) so existing 1.0 behavior stays byte-identical.
		//
		// §4.2.4 (the schema-for-schemas): @schemaLocation is REQUIRED on
		// xs:override. Its ABSENCE is a schema-representation error (reject
		// the schema), matching the xs:include/xs:redefine handling above —
		// distinct from a location that the configured resolver rejects.
		if !hasAttr(elem, attrSchemaLocation) {
			c.reportMissingSchemaLocation(ctx, elem, elemOverride)
			return nil
		}

		loc := getAttr(elem, attrSchemaLocation)
		if loc == "" {
			return nil
		}

		if !c.recordOverrideTarget(ctx, elem, loc, overrideSeen) {
			return nil
		}

		return c.loadOverride(ctx, loc, elem)
	}

	return nil
}

// reportMissingSchemaLocation reports the schema-representation error for an
// xs:include/xs:redefine that omits the REQUIRED @schemaLocation attribute
// (src-include.1 / src-redefine.1). Unlike a schemaLocation that is present but
// fails to resolve (a warning, so the composition element is skipped), a MISSING
// schemaLocation makes the schema invalid, so this is a fatal schema error.
// Version-independent. elemKind is the XSD element local name (include/redefine).
func (c *compiler) reportMissingSchemaLocation(ctx context.Context, elem *xdm.Element, elemKind string) {
	c.schemaError(ctx, schemaParserErrorAttr(c.diagSource(), elem.Line(),
		elem.LocalName(), elemKind, attrSchemaLocation,
		"The attribute 'schemaLocation' is required but missing."))
}

// processImport resolves an explicit import and tracks its namespace.
func (c *compiler) processImport(ctx context.Context, elem *xdm.Element) error {
	ns := getAttr(elem, attrNamespace)

	// src-import (§4.2.6.1 Import Constraints and Semantics): the <xs:import>
	// @namespace representation constraints, version-independent. A violation is a
	// schema-representation error, so the invalid import declaration is reported and
	// skipped (never loaded). Only enforced when a filename is available (the same
	// gating the other schema-parser diagnostics use).
	if c.filename != "" {
		nsPresent := hasAttr(elem, attrNamespace)
		switch {
		case nsPresent && ns == "":
			// An empty @namespace is not a namespace name: the ABSENT namespace is
			// imported by OMITTING @namespace, never by namespace="".
			c.schemaError(ctx, schemaParserErrorAttr(c.filename, elem.Line(), elem.LocalName(), elemImport, attrNamespace,
				"The value '' is not valid; the namespace of an <import> must not be the empty string."))

			return nil
		case nsPresent && ns == c.schema.targetNamespace && c.schemaTargetNSSet:
			// src-import.1.1: @namespace must not match the enclosing schema's own
			// targetNamespace (a schema does not import its own namespace).
			c.schemaError(ctx, schemaParserErrorAttr(c.filename, elem.Line(), elem.LocalName(), elemImport, attrNamespace,
				"The namespace '"+ns+"' must not match the target namespace of the importing schema."))

			return nil
		case !nsPresent && !c.schemaTargetNSSet:
			// src-import.1.2: an <import> without @namespace requires the enclosing
			// schema to have a targetNamespace.
			c.schemaError(ctx, schemaParserError(c.filename, elem.Line(), elem.LocalName(), elemImport,
				"An <import> without a namespace attribute requires the enclosing schema to have a targetNamespace."))

			return nil
		}
	}

	// Record the namespace as import-declared BEFORE any early return, so a
	// location-less import (and, below, one whose load fails) still marks the
	// namespace referenceable — its declarations are simply unknown.
	c.importDeclaredNS[ns] = struct{}{}
	// Record the import against the DECLARING document (keyed by its filename), so
	// the non-imported-namespace reference check can tell a namespace a document
	// imported DIRECTLY from one merely reachable transitively through another
	// document's import. Includes share this compiler but carry the included
	// document's c.filename here, so an include's import is not attributed to the
	// including document.
	if c.filename != "" {
		if c.docImportedNS[c.filename] == nil {
			c.docImportedNS[c.filename] = make(map[string]struct{})
		}

		c.docImportedNS[c.filename][ns] = struct{}{}
	}

	loc := getAttr(elem, attrSchemaLocation)
	if loc == "" {
		return nil
	}

	// One namespace can be assembled from several schema documents.
	// Deduplicate by resolved location, including the declaring document's base.
	uri, err := resolveSchemaLocation(loc, c.baseDir)
	if err != nil {
		return fmt.Errorf("xsd: failed to load import %q: %w", loc, err)
	}

	if prior, ok := c.processedImports[uri]; ok && prior == ns {
		return nil
	}

	if err := c.loadImport(ctx, loc, uri, ns, elem); err != nil {
		return err
	}

	c.processedImports[uri] = ns

	return nil
}

// processNestedIncludes processes the xs:include/xs:import/xs:redefine declared
// by an already-parsed included or redefined schema (incRoot), so a transitive
// chain (main -> inc1 -> inc2) resolves, failing on no declarations that
// only inc2 defines. The nested references in incRoot are relative to the
// included schema, so baseDir/filename are temporarily switched to it (path is
// its resolved fs key, location its raw schemaLocation). Recursion is bounded by
// the includeVisited loaded-set (registered by the caller) plus a depth cap.
func (c *compiler) processNestedIncludes(ctx context.Context, incRoot *xdm.Element, path, location string) error {
	if c.includeDepth >= c.maxIncludeDepth {
		return fmt.Errorf("%w (limit=%d, location=%q)", errIncludeDepthExceeded, c.maxIncludeDepth, location)
	}

	savedBaseDir := c.baseDir
	savedFilename := c.filename

	c.baseDir = path
	if savedFilename != "" {
		c.filename = schemaDisplayLoc(savedFilename, location)
	}

	c.includeDepth++

	err := c.processIncludes(ctx, incRoot)

	c.includeDepth--
	c.baseDir = savedBaseDir
	c.filename = savedFilename

	return err
}

// loadInclude loads and merges an included schema file.
func (c *compiler) loadInclude(ctx context.Context, location string, includeElem *xdm.Element) error {
	path, err := resolveSchemaLocation(location, c.baseDir)
	if err != nil {
		return fmt.Errorf("xsd: failed to load include %q: %w", location, err)
	}

	// include+override conflict (symmetric to overrideLoadTarget): the document was
	// already transformed by an xs:override, so pulling in its untransformed
	// originals via xs:include would collide. Report the fatal conflict instead of
	// silently skipping.
	if _, overridden := c.overridePaths[path]; overridden {
		c.reportOverrideIncludeConflict(ctx, includeElem, location, elemInclude)
		return nil
	}

	// Load each included document at most once: a transitive/diamond re-include
	// of an already-loaded document is skipped so its declarations are not
	// re-registered and a circular include cannot recurse forever.
	if _, seen := c.includeVisited[path]; seen {
		return nil
	}

	c.includeVisited[path] = struct{}{}

	doc, err := c.nestedSchema(ctx, path)
	if err != nil {
		if errors.Is(err, errAbsentDocument) {
			return nil
		}

		return fmt.Errorf("xsd: failed to load include %q: %w", location, err)
	}

	incRoot := doc.DocumentElement()
	if incRoot == nil || !isXSDElement(incRoot, elemSchema) {
		return fmt.Errorf("xsd: included document %q is not an xs:schema", location)
	}

	// Conditional inclusion runs per schema document, BEFORE the targetNamespace
	// compatibility check and the default-attribute interpretation: a vc-excluded
	// root contributes an EMPTY schema and must not be rejected for a TNS mismatch.
	// (For a non-excluded root the same call prunes its vc:-excluded descendants.)
	// c.includeFile is set across the pre-pass so a malformed-vc diagnostic in the
	// included document is attributed to the included file, not the including one,
	// then restored on every path (the later block sets it again for parsing).
	savedIncludeFileVC := c.includeFile
	if c.filename != "" {
		c.includeFile = schemaDisplayLoc(c.filename, location)
	}

	rootExcluded := c.applyConditionalInclusion(ctx, incRoot)
	c.includeFile = savedIncludeFileVC

	if rootExcluded {
		return nil
	}

	// Check target namespace compatibility.
	incTargetNS := getAttr(incRoot, attrTargetNamespace)
	if incTargetNS != "" && incTargetNS != c.schema.targetNamespace {
		displayLoc := location
		if c.filename != "" {
			displayLoc = schemaDisplayLoc(c.filename, location)
		}

		c.schemaError(ctx, schemaParserError(c.filename, includeElem.Line(),
			includeElem.LocalName(), elemInclude,
			"The target namespace '"+incTargetNS+"' of the included/redefined schema '"+displayLoc+"' differs from '"+c.schema.targetNamespace+"' of the including/redefining schema."))

		return nil
	}

	// Chameleon include: if the included schema has no targetNamespace,
	// it adopts the including schema's targetNamespace.
	// The included schema's elementFormDefault/attributeFormDefault are
	// applied within the included declarations.

	// Save current form-qualified and default settings, then apply the included
	// schema's OWN settings. The elementFormDefault/attributeFormDefault/
	// blockDefault/finalDefault attributes are PER schema document, not inherited
	// from the including schema: a chain main -> inc1(elementFormDefault=
	// "qualified") -> inc2(omitted) must parse inc2's declarations as UNQUALIFIED
	// (the spec default), so each document is read against the spec defaults plus
	// only its own declared values. Reset to the spec defaults (unqualified / no
	// flags) before applying this document's attributes; the parent's defaults are
	// restored after processing so siblings are unaffected.
	savedElemForm := c.schema.elemFormQualified
	savedAttrForm := c.schema.attrFormQualified
	savedBlockDefault := c.schema.blockDefault
	savedFinalDefault := c.schema.finalDefault
	savedDefaultAttributes := c.schema.defaultAttributes
	savedDefaultAttrsSet := c.schema.defaultAttrsSet
	savedDefaultAttrsSrc := c.schema.defaultAttrsSrc
	savedIncludeFile := c.includeFile
	savedXPathDefaultNS := c.schemaXPathDefaultNS
	savedSchemaTargetNSSet := c.schemaTargetNSSet
	savedDefaultOpenContent := c.defaultOpenContent

	c.schemaTargetNSSet = c.schema.targetNamespace != ""
	if c.filename != "" {
		c.includeFile = schemaDisplayLoc(c.filename, location)
	}

	c.schema.elemFormQualified = getAttr(incRoot, attrElementFormDefault) == attrValQualified
	c.schema.attrFormQualified = getAttr(incRoot, attrAttributeFormDefault) == attrValQualified
	c.schema.blockDefault = parseBlockFlags(getAttr(incRoot, attrBlockDefault))
	c.schema.finalDefault = parseFinalFlags(getAttr(incRoot, attrFinalDefault))
	// schemaXPathDefaultNS is PER document (used by the SHARED resolveXPathDefaultNS
	// for the included schema's identity-constraint selector/field XPaths AND its
	// xs:assert/xs:assertion XPaths): an included root's @xpathDefaultNamespace must
	// govern its own IDCs/asserts, not inherit the including schema's. Reset to
	// spec-default (none) plus this document's value, RESOLVED against the included
	// root now (so an inherited ##defaultNamespace uses the included root's default
	// namespace).
	c.schemaXPathDefaultNS = ""
	// <xs:defaultOpenContent> is PER document: the included schema's complex types
	// use the included root's own default open content (or none), not the including
	// schema's. Reset and read this document's value before parsing its children.
	c.defaultOpenContent = c.readDefaultOpenContent(ctx, incRoot)
	if c.version == Version11 {
		c.schemaXPathDefaultNS = resolveXPathDefaultNSToken(incRoot, getAttr(incRoot, attrXPathDefaultNamespace), c.schema.targetNamespace)
		c.readSchemaDefaultAttributes(ctx, incRoot)
	}

	// The CTA static context (static base URI, xpathDefaultNamespace) is PER schema
	// document: an xs:alternative in the included file must see the included
	// document's base URI and its own xpathDefaultNamespace, not the including
	// schema's. Save/restore mirrors the form/default handling above.
	savedSchemaBaseURI := c.schemaBaseURI
	savedCTAXPathDefaultNSSet := c.xpathDefaultNSSet
	savedXPathDefaultNSToken := c.schemaXPathDefaultNSToken
	c.schemaBaseURI = path
	c.xpathDefaultNSSet = hasAttr(incRoot, attrXPathDefaultNamespace)
	c.schemaXPathDefaultNSToken = getAttr(incRoot, attrXPathDefaultNamespace)

	// Snapshot the component-name sets BEFORE parsing so the delta records which
	// components this included document contributes. A later xs:redefine of the
	// same (already-loaded) document needs that set to know which components it
	// may legally override.
	beforeTypes := snapshotKeys(c.schema.types)
	beforeGroups := snapshotKeys(c.schema.groups)
	beforeAttrGroups := snapshotKeys(c.schema.attrGroups)

	// Enforce xs:ID typing/uniqueness of schema-component @id attributes within
	// THIS included document (a fresh per-document scope; the same value may
	// recur across documents). Runs after conditional-inclusion pruning so
	// vc-excluded components' @ids don't count.
	c.checkSchemaComponentIDs(ctx, incRoot)
	c.checkSchemaElementAttrs(ctx, incRoot)
	c.checkIDConstraintPlacement(ctx, incRoot)
	c.checkNotations(ctx, incRoot)
	c.checkAnnotations(ctx, incRoot)

	// Parse the included schema's declarations into the current compiler.
	// (Conditional inclusion already ran above, before the TNS check.)
	err = c.parseSchemaChildren(ctx, incRoot)

	// Process the included schema's OWN xs:include/xs:import/xs:redefine so a
	// transitive chain resolves (resolved relative to the included schema).
	if err == nil {
		err = c.processNestedIncludes(ctx, incRoot, path, location)
	}

	// Cache the redefinable component set this document contributed so a later
	// xs:redefine of the same already-loaded document can validate its overrides.
	if err == nil {
		c.loadedRedefinable[path] = &redefinableSet{
			keys:      c.computeRedefinableKeys(beforeTypes, beforeGroups, beforeAttrGroups),
			consumed:  make(map[redefineKind]map[schemaQName]struct{}),
			groups:    c.computeRedefinableGroups(beforeGroups),
			chameleon: incTargetNS == "",
		}
	}

	// Restore form-qualified settings, defaults, CTA static context, and include file.
	c.schema.elemFormQualified = savedElemForm
	c.schema.attrFormQualified = savedAttrForm
	c.schema.blockDefault = savedBlockDefault
	c.schema.finalDefault = savedFinalDefault
	c.schema.defaultAttributes = savedDefaultAttributes
	c.schema.defaultAttrsSet = savedDefaultAttrsSet
	c.schema.defaultAttrsSrc = savedDefaultAttrsSrc
	c.schemaBaseURI = savedSchemaBaseURI
	c.xpathDefaultNSSet = savedCTAXPathDefaultNSSet
	c.schemaXPathDefaultNSToken = savedXPathDefaultNSToken
	c.includeFile = savedIncludeFile
	c.schemaXPathDefaultNS = savedXPathDefaultNS
	c.schemaTargetNSSet = savedSchemaTargetNSSet
	c.defaultOpenContent = savedDefaultOpenContent

	return err
}

// snapshotKeys captures the current key set of a component map so a later
// delta (newKeysSince) can isolate the keys added between two points.
func snapshotKeys[V any](m map[schemaQName]V) map[schemaQName]struct{} {
	keys := make(map[schemaQName]struct{}, len(m))
	for qn := range m {
		keys[qn] = struct{}{}
	}

	return keys
}

// newKeysSince returns the keys present in m but absent from before, i.e. the
// components added since the snapshot was taken.
func newKeysSince[V any](m map[schemaQName]V, before map[schemaQName]struct{}) map[schemaQName]struct{} {
	added := make(map[schemaQName]struct{})

	for qn := range m {
		if _, existed := before[qn]; existed {
			continue
		}

		added[qn] = struct{}{}
	}

	return added
}

// computeRedefinableKeys builds the per-kind set of component names newly
// registered (afterKeys - beforeKeys) by loading a schema document, splitting
// the type names into simpleType/complexType via c.typeKinds. These are exactly
// the components an xs:redefine of that document may override. It is computed
// once when the document is first loaded (xs:include or xs:redefine) and cached
// in c.loadedRedefinable, since the delta cannot be reconstructed once the
// document's components are merged into the schema.
func (c *compiler) computeRedefinableKeys(beforeTypes, beforeGroups, beforeAttrGroups map[schemaQName]struct{}) map[redefineKind]map[schemaQName]struct{} {
	newTypes := newKeysSince(c.schema.types, beforeTypes)
	phaseASimpleTypes := make(map[schemaQName]struct{})
	phaseAComplexTypes := make(map[schemaQName]struct{})

	for qn := range newTypes {
		switch c.typeKinds[qn] {
		case redefineKindComplexType:
			phaseAComplexTypes[qn] = struct{}{}
		default:
			// simpleType (and builtin/anySimpleType fallbacks) are treated as
			// simple; only an xs:simpleType override may consume them.
			phaseASimpleTypes[qn] = struct{}{}
		}
	}

	return map[redefineKind]map[schemaQName]struct{}{
		redefineKindSimpleType:  phaseASimpleTypes,
		redefineKindComplexType: phaseAComplexTypes,
		redefineKindGroup:       newKeysSince(c.schema.groups, beforeGroups),
		redefineKindAttrGroup:   newKeysSince(c.schema.attrGroups, beforeAttrGroups),
	}
}

func (c *compiler) computeRedefinableGroups(beforeGroups map[schemaQName]struct{}) map[schemaQName]*modelGroup {
	groups := make(map[schemaQName]*modelGroup)
	for qn, group := range c.schema.groups {
		if _, existed := beforeGroups[qn]; existed {
			continue
		}

		groups[qn] = group
	}

	return groups
}

// loadRedefine loads a schema via xs:redefine and processes override children.
// It works like xs:include (merging original declarations) but then applies
// redefinitions for complexType, simpleType, group, and attributeGroup children.
func (c *compiler) loadRedefine(ctx context.Context, location string, redefineElem *xdm.Element) error {
	// Phase A: Load the redefined schema (same as include).
	path, err := resolveSchemaLocation(location, c.baseDir)
	if err != nil {
		return fmt.Errorf("xsd: failed to load redefine %q: %w", location, err)
	}

	// include+override conflict (symmetric to overrideLoadTarget): a document
	// already transformed by an xs:override cannot also be redefined.
	if _, overridden := c.overridePaths[path]; overridden {
		c.reportOverrideIncludeConflict(ctx, redefineElem, location, elemRedefine)
		return nil
	}

	// A redefine whose target document is ALREADY loaded — via a prior xs:include
	// or an earlier xs:redefine of the same schema — must not silently drop its
	// override children. Re-running Phase A would re-register the redefined
	// schema's declarations (duplicate components) or recurse forever, so loading
	// is correctly skipped; but XSD permits multiple xs:redefine of the same
	// document (redefining disjoint components, or a no-op repeat), so the
	// document path repeating is NOT itself an error. Process this redefine's
	// override children against the cached Phase-A component set instead. The
	// shared consumed set rejects only a TRUE duplicate — a component an earlier
	// xs:redefine of the same document already redefined.
	if _, seen := c.includeVisited[path]; seen {
		rs := c.loadedRedefinable[path]

		var (
			phaseAKeys, consumed map[redefineKind]map[schemaQName]struct{}
			phaseAGroups         map[schemaQName]*modelGroup
		)

		if rs != nil {
			phaseAKeys = rs.keys
			consumed = rs.consumed
			phaseAGroups = rs.groups
		} else {
			// The document was registered without a recorded redefinable set
			// (e.g. the root schema seeded into includeVisited by the compiler, or
			// an imported schema's own seed). Nothing from it is overridable, so
			// every override is reported as a duplicate by the override loop.
			phaseAKeys = map[redefineKind]map[schemaQName]struct{}{
				redefineKindSimpleType:  {},
				redefineKindComplexType: {},
				redefineKindGroup:       {},
				redefineKindAttrGroup:   {},
			}
			phaseAGroups = map[schemaQName]*modelGroup{}
		}

		chameleon := rs != nil && rs.chameleon

		return c.processRedefineOverrides(ctx, redefineElem, phaseAKeys, consumed, chameleon, phaseAGroups)
	}

	c.includeVisited[path] = struct{}{}

	doc, err := c.nestedSchema(ctx, path)
	if err != nil {
		c.checkRedefineOverrideRepresentation(ctx, redefineElem)

		if errors.Is(err, errAbsentDocument) && !hasReplacement(redefineElem) {
			return nil
		}

		return fmt.Errorf("xsd: failed to load redefine %q: %w", location, err)
	}

	incRoot := doc.DocumentElement()
	if incRoot == nil || !isXSDElement(incRoot, elemSchema) {
		return fmt.Errorf("xsd: redefined document %q is not an xs:schema", location)
	}

	// Conditional inclusion runs per schema document, BEFORE the targetNamespace
	// check and default-attribute interpretation: a vc-excluded root contributes an
	// EMPTY schema (no Phase-A components) and must not be rejected for a TNS
	// mismatch. (For a non-excluded root the same call prunes its descendants.)
	// c.includeFile is set across the pre-pass so a malformed-vc diagnostic in the
	// redefined document is attributed to that file, then restored on every path.
	savedIncludeFileVC := c.includeFile
	if c.filename != "" {
		c.includeFile = schemaDisplayLoc(c.filename, location)
	}

	rootExcluded := c.applyConditionalInclusion(ctx, incRoot)
	c.includeFile = savedIncludeFileVC
	incTargetNS := getAttr(incRoot, attrTargetNamespace)

	if rootExcluded {
		// The redefined document's root is vc-excluded, so it contributes NO
		// Phase-A components. The <xs:redefine> override children (which live in the
		// REDEFINING schema, not the excluded document) must STILL be validated
		// against that empty target set: XSD rejects an override whose Phase-A
		// target does not exist, so an override of a now-absent component is an
		// error, not a silent no-op. (path is already in includeVisited from above;
		// c.includeFile/form-defaults are the redefining schema's, correct for
		// override-local diagnostics and declarations.)
		emptyKeys := map[redefineKind]map[schemaQName]struct{}{
			redefineKindSimpleType:  {},
			redefineKindComplexType: {},
			redefineKindGroup:       {},
			redefineKindAttrGroup:   {},
		}
		rs := &redefinableSet{
			keys:      emptyKeys,
			consumed:  make(map[redefineKind]map[schemaQName]struct{}),
			groups:    map[schemaQName]*modelGroup{},
			chameleon: incTargetNS == "",
		}
		c.loadedRedefinable[path] = rs

		return c.processRedefineOverrides(ctx, redefineElem, rs.keys, rs.consumed, rs.chameleon, rs.groups)
	}

	// Check target namespace compatibility (same rules as include).
	if incTargetNS != "" && incTargetNS != c.schema.targetNamespace {
		displayLoc := location
		if c.filename != "" {
			displayLoc = schemaDisplayLoc(c.filename, location)
		}

		c.schemaError(ctx, schemaParserError(c.filename, redefineElem.Line(),
			redefineElem.LocalName(), elemRedefine,
			"The target namespace '"+incTargetNS+"' of the included/redefined schema '"+displayLoc+"' differs from '"+c.schema.targetNamespace+"' of the including/redefining schema."))

		return nil
	}

	// Save/restore form-qualified settings and defaults (chameleon support).
	// As with xs:include, the elementFormDefault/attributeFormDefault/
	// blockDefault/finalDefault attributes are PER schema document and are NOT
	// inherited from the redefining schema: reset to the spec defaults
	// (unqualified / no flags) before applying this document's own declared
	// values, so a redefined schema that omits them parses its declarations
	// against the spec defaults, and never the parent's settings.
	savedElemForm := c.schema.elemFormQualified
	savedAttrForm := c.schema.attrFormQualified
	savedBlockDefault := c.schema.blockDefault
	savedFinalDefault := c.schema.finalDefault
	savedDefaultAttributes := c.schema.defaultAttributes
	savedDefaultAttrsSet := c.schema.defaultAttrsSet
	savedDefaultAttrsSrc := c.schema.defaultAttrsSrc
	savedIncludeFile := c.includeFile
	savedXPathDefaultNS := c.schemaXPathDefaultNS
	savedSchemaTargetNSSet := c.schemaTargetNSSet
	savedDefaultOpenContent := c.defaultOpenContent

	c.schemaTargetNSSet = c.schema.targetNamespace != ""
	if c.filename != "" {
		c.includeFile = schemaDisplayLoc(c.filename, location)
	}

	c.schema.elemFormQualified = getAttr(incRoot, attrElementFormDefault) == attrValQualified
	c.schema.attrFormQualified = getAttr(incRoot, attrAttributeFormDefault) == attrValQualified
	c.schema.blockDefault = parseBlockFlags(getAttr(incRoot, attrBlockDefault))
	c.schema.finalDefault = parseFinalFlags(getAttr(incRoot, attrFinalDefault))
	// schemaXPathDefaultNS is PER document, like the form/block/final defaults (see
	// loadInclude): the redefined root's @xpathDefaultNamespace governs its own
	// identity-constraint AND xs:assert/xs:assertion XPaths during Phase A, RESOLVED
	// against the redefined root now (so an inherited ##defaultNamespace uses that
	// root's default ns).
	c.schemaXPathDefaultNS = ""
	// Phase A parses the REDEFINED document's own declarations, so they use the
	// redefined root's default open content (the override children, parsed in Phase
	// B below, get the redefining schema's default restored before then).
	c.defaultOpenContent = c.readDefaultOpenContent(ctx, incRoot)
	if c.version == Version11 {
		c.schemaXPathDefaultNS = resolveXPathDefaultNSToken(incRoot, getAttr(incRoot, attrXPathDefaultNamespace), c.schema.targetNamespace)
		c.readSchemaDefaultAttributes(ctx, incRoot)
	}
	// The CTA static context (base URI + xpathDefaultNamespace) is per-document too:
	// Phase A parses the REDEFINED document's declarations, so set them here; the
	// override children (from the redefining schema) get the parent's values restored
	// before processRedefineOverrides, like the defaults above.
	savedSchemaBaseURI := c.schemaBaseURI
	savedCTAXPathDefaultNSSet := c.xpathDefaultNSSet
	savedXPathDefaultNSToken := c.schemaXPathDefaultNSToken
	c.schemaBaseURI = path
	c.xpathDefaultNSSet = hasAttr(incRoot, attrXPathDefaultNamespace)
	c.schemaXPathDefaultNSToken = getAttr(incRoot, attrXPathDefaultNamespace)
	// Snapshot the component-name sets per kind BEFORE Phase A. The including
	// (main) schema's root declarations are already registered at this point,
	// so taking the snapshot after Phase A would wrongly treat pre-existing
	// main-schema components as redefinable. Only names ACTUALLY loaded from the
	// redefined schema (afterKeys - beforeKeys) may be overridden.
	beforeTypes := snapshotKeys(c.schema.types)
	beforeGroups := snapshotKeys(c.schema.groups)
	beforeAttrGroups := snapshotKeys(c.schema.attrGroups)

	// Enforce xs:ID typing/uniqueness of schema-component @id attributes within
	// THIS redefined document (a fresh per-document scope). Runs after
	// conditional-inclusion pruning.
	c.checkSchemaComponentIDs(ctx, incRoot)
	c.checkSchemaElementAttrs(ctx, incRoot)
	c.checkIDConstraintPlacement(ctx, incRoot)
	c.checkNotations(ctx, incRoot)
	c.checkAnnotations(ctx, incRoot)

	// Parse the included schema's declarations into the current compiler.
	// (Conditional inclusion already ran above, before the TNS check.)
	if err := c.parseSchemaChildren(ctx, incRoot); err != nil {
		c.schema.elemFormQualified = savedElemForm
		c.schema.attrFormQualified = savedAttrForm
		c.schema.blockDefault = savedBlockDefault
		c.schema.finalDefault = savedFinalDefault
		c.schema.defaultAttributes = savedDefaultAttributes
		c.schema.defaultAttrsSet = savedDefaultAttrsSet
		c.schema.defaultAttrsSrc = savedDefaultAttrsSrc
		c.schemaBaseURI = savedSchemaBaseURI
		c.xpathDefaultNSSet = savedCTAXPathDefaultNSSet
		c.schemaXPathDefaultNSToken = savedXPathDefaultNSToken
		c.includeFile = savedIncludeFile
		c.schemaXPathDefaultNS = savedXPathDefaultNS
		c.schemaTargetNSSet = savedSchemaTargetNSSet
		c.defaultOpenContent = savedDefaultOpenContent

		return err
	}

	// Process the redefined schema's OWN xs:include/xs:import/xs:redefine so a
	// transitive chain resolves (resolved relative to the redefined schema).
	if err := c.processNestedIncludes(ctx, incRoot, path, location); err != nil {
		c.schema.elemFormQualified = savedElemForm
		c.schema.attrFormQualified = savedAttrForm
		c.schema.blockDefault = savedBlockDefault
		c.schema.finalDefault = savedFinalDefault
		c.schema.defaultAttributes = savedDefaultAttributes
		c.schema.defaultAttrsSet = savedDefaultAttrsSet
		c.schema.defaultAttrsSrc = savedDefaultAttrsSrc
		c.schemaBaseURI = savedSchemaBaseURI
		c.xpathDefaultNSSet = savedCTAXPathDefaultNSSet
		c.schemaXPathDefaultNSToken = savedXPathDefaultNSToken
		c.includeFile = savedIncludeFile
		c.schemaXPathDefaultNS = savedXPathDefaultNS
		c.schemaTargetNSSet = savedSchemaTargetNSSet
		c.defaultOpenContent = savedDefaultOpenContent

		return err
	}

	// Phase B: compute the redefinable component set as (afterKeys - beforeKeys)
	// per kind — only the names ACTUALLY loaded by the redefined schema (not
	// pre-existing main-schema components) may be overridden. Cache it keyed by
	// the resolved document path so a later xs:redefine of this same document can
	// validate its overrides against it (the delta cannot be recomputed once the
	// components are merged), then process this redefine's overrides against it.
	phaseAKeys := c.computeRedefinableKeys(beforeTypes, beforeGroups, beforeAttrGroups)
	phaseAGroups := c.computeRedefinableGroups(beforeGroups)
	rs := &redefinableSet{
		keys:      phaseAKeys,
		consumed:  make(map[redefineKind]map[schemaQName]struct{}),
		groups:    phaseAGroups,
		chameleon: incTargetNS == "",
	}
	c.loadedRedefinable[path] = rs

	// The override children come from the REDEFINING (main) schema, not the
	// redefined (base) schema loaded in Phase A. Restore c.includeFile to the
	// redefining file's label so duplicate-override diagnostics report the
	// correct source file and line; Phase A above needed the base label.
	// Likewise restore the per-document defaults to the REDEFINING schema's
	// values: override-local declarations must use the redefining schema's
	// elementFormDefault/attributeFormDefault/blockDefault/finalDefault (per
	// XSD), not the redefined document's values applied for Phase A above.
	c.schema.elemFormQualified = savedElemForm
	c.schema.attrFormQualified = savedAttrForm
	c.schema.blockDefault = savedBlockDefault
	c.schema.finalDefault = savedFinalDefault
	c.schema.defaultAttributes = savedDefaultAttributes
	c.schema.defaultAttrsSet = savedDefaultAttrsSet
	c.schema.defaultAttrsSrc = savedDefaultAttrsSrc
	c.schemaBaseURI = savedSchemaBaseURI
	c.xpathDefaultNSSet = savedCTAXPathDefaultNSSet
	c.schemaXPathDefaultNSToken = savedXPathDefaultNSToken
	c.includeFile = savedIncludeFile
	c.schemaXPathDefaultNS = savedXPathDefaultNS
	c.schemaTargetNSSet = savedSchemaTargetNSSet
	// Override children belong to the REDEFINING schema, so they use ITS default
	// open content (restored here), not the redefined document's Phase A value.
	c.defaultOpenContent = savedDefaultOpenContent

	return c.processRedefineOverrides(ctx, redefineElem, phaseAKeys, rs.consumed, rs.chameleon, phaseAGroups)
}

// checkRedefineSelfDerivation enforces src-redefine.5: a <simpleType> or
// <complexType> child of <xs:redefine> must have a <restriction> (or, for a
// complexType, <extension>) whose 'base' names the redefined type itself. The
// just-parsed replacement records its base ref in c.typeRefs; a self-derivation
// is present iff that ref equals the type's own name qn. When it is absent (a
// different base, an imported same-local base in another namespace, or no
// derivation at all) the redefine is invalid: a schema error is reported and
// false is returned so the caller skips the self-reference patch. The rule is
// version-independent — xs:redefine carries the same constraint in XSD 1.0 and
// 1.1.
func (c *compiler) checkRedefineSelfDerivation(ctx context.Context, elem *xdm.Element, newType *typeDefinition, qn schemaQName, kind string) bool {
	if refQN, ok := c.typeRefs[newType]; ok && refQN == qn {
		return true
	}

	deriv := "restriction or extension"
	if kind == elemSimpleType {
		deriv = "restriction"
	}

	c.schemaError(ctx, schemaParserError(c.diagSource(), elem.Line(), elem.LocalName(), kind,
		fmt.Sprintf("src-redefine.5: The %s '%s' redefined inside <redefine> must have a %s whose 'base' names itself ('%s').", kind, qn.Local, deriv, qn.Local)))

	return false
}

// checkRedefineGroupRestriction enforces src-redefine.6.2 (§4.2.3): a
// redefining <group> with no self-reference must be a valid restriction of the
// original group. Redefine override processing runs before the normal group-ref
// resolver, so the original group is cloned with group-reference placeholders
// expanded just for this check. The real schema tree is left for the normal
// resolver so diagnostics and all-group reference checks stay centralized.
func (c *compiler) checkRedefineGroupRestriction(ctx context.Context, elem *xdm.Element, qn schemaQName, origGroup *modelGroup, phaseAGroups map[schemaQName]*modelGroup) {
	redef := c.schema.groups[qn]
	if redef == nil || origGroup == nil {
		return
	}

	expandedOrig, ok := c.expandGroupRefsForRedefineRestriction(origGroup, phaseAGroups)
	if !ok {
		return
	}

	if redefineGroupValidRestriction(ctx, redef, expandedOrig, c.schema, c.version) {
		return
	}

	c.schemaError(ctx, schemaParserError(c.diagSource(), elem.Line(), elem.LocalName(), "group",
		fmt.Sprintf("src-redefine.6.2: The redefinition of group '%s' is not a valid restriction of the original group.", qn.Local)))
}

func (c *compiler) expandGroupRefsForRedefineRestriction(mg *modelGroup, phaseAGroups map[schemaQName]*modelGroup) (*modelGroup, bool) {
	return c.expandGroupRefsForRedefineRestrictionVisit(mg, phaseAGroups, make(map[*modelGroup]*modelGroup), make(map[schemaQName]struct{}))
}

func (c *compiler) expandGroupRefsForRedefineRestrictionVisit(mg *modelGroup, phaseAGroups map[schemaQName]*modelGroup, cloned map[*modelGroup]*modelGroup, resolving map[schemaQName]struct{}) (*modelGroup, bool) {
	if mg == nil {
		return nil, true
	}

	if qn, isRef := c.groupRefs[mg]; isRef {
		target, ok := c.lookupGroupForRef(qn, phaseAGroups)
		if !ok {
			return nil, false
		}

		if _, recursive := resolving[qn]; recursive {
			return nil, false
		}

		resolving[qn] = struct{}{}
		expanded, ok := c.expandGroupRefsForRedefineRestrictionVisit(target, phaseAGroups, cloned, resolving)
		delete(resolving, qn)

		if !ok || expanded == nil {
			return nil, false
		}

		return &modelGroup{
			Compositor: expanded.Compositor,
			Particles:  expanded.Particles,
			MinOccurs:  mg.MinOccurs,
			MaxOccurs:  mg.MaxOccurs,
		}, true
	}

	if existing := cloned[mg]; existing != nil {
		return existing, true
	}

	out := &modelGroup{
		Compositor: mg.Compositor,
		MinOccurs:  mg.MinOccurs,
		MaxOccurs:  mg.MaxOccurs,
	}

	cloned[mg] = out
	if len(mg.Particles) == 0 {
		return out, true
	}

	out.Particles = make([]*particle, 0, len(mg.Particles))
	for _, p := range mg.Particles {
		if p == nil {
			continue
		}

		cp := *p
		if sub, ok := p.Term.(*modelGroup); ok {
			expanded, ok := c.expandGroupRefsForRedefineRestrictionVisit(sub, phaseAGroups, cloned, resolving)
			if !ok {
				return nil, false
			}

			cp.Term = expanded
		}

		out.Particles = append(out.Particles, &cp)
	}

	return out, true
}

func (c *compiler) lookupGroupForRef(qn schemaQName, groups map[schemaQName]*modelGroup) (*modelGroup, bool) {
	grp, ok := groups[qn]
	if ok {
		return grp, true
	}

	if qn.NS != "" {
		grp, ok = groups[schemaQName{Local: qn.Local}]
		if ok {
			return grp, true
		}
	}

	return c.lookupGroupForRefFallback(qn)
}

func (c *compiler) lookupGroupForRefFallback(qn schemaQName) (*modelGroup, bool) {
	grp, ok := c.schema.groups[qn]
	if ok {
		return grp, true
	}

	if qn.NS != "" {
		grp, ok = c.schema.groups[schemaQName{Local: qn.Local}]
		return grp, ok
	}

	return nil, false
}

func redefineGroupValidRestriction(ctx context.Context, redef, origGroup *modelGroup, schema *Schema, version Version) bool {
	derivedP := &particle{MinOccurs: redef.MinOccurs, MaxOccurs: redef.MaxOccurs, Term: redef}
	baseP := &particle{MinOccurs: origGroup.MinOccurs, MaxOccurs: origGroup.MaxOccurs, Term: origGroup}

	// XSD 1.0 applies the intensional Particle Valid (Restriction) rules. For
	// all->all redefine groups that means member mapping is source-order
	// preserving; the XSD 1.1 language-subset relaxation below is what makes the
	// same all-member set in a different declaration order valid.
	if version != Version11 && redef.Compositor == compositorAll && origGroup.Compositor == compositorAll {
		if !occurrenceEmptiableRestriction(derivedP, baseP, version) {
			return false
		}

		return recurseOrdered(ctx, redef.Particles, origGroup.Particles, schema, version)
	}

	if particleValidRestriction(ctx, derivedP, baseP, schema, version) {
		return true
	}

	if version == Version11 && particleLanguageSubset(ctx, derivedP, baseP, schema, version) {
		return true
	}

	return false
}

// checkRedefineAttrs rejects any unqualified attribute on <xs:redefine> outside
// the closed schema-for-schemas set {id, schemaLocation}. Foreign-namespaced
// attributes are admitted; a no-namespace attribute such as `namespace` (an
// xs:import attribute) is a schema-representation error. Version-INDEPENDENT.
func (c *compiler) checkRedefineAttrs(ctx context.Context, elem *xdm.Element) {
	for _, attr := range elem.Attributes() {
		if attr.URI() != "" {
			continue
		}

		switch attr.LocalName() {
		case "id", attrSchemaLocation:
			continue
		}

		c.schemaError(ctx, schemaParserError(c.diagSource(), elem.Line(), elem.LocalName(), elemRedefine,
			"The attribute '"+attr.LocalName()+"' is not allowed."))
	}
}

func (c *compiler) checkRedefineOverrideRepresentation(ctx context.Context, redefineElem *xdm.Element) {
	for child := range xdm.Children(redefineElem) {
		if child.Type() != xdm.ElementNode {
			continue
		}

		elem, ok := xdm.AsNode[*xdm.Element](child)
		if !ok || !isXSDElement(elem, elemGroup) {
			continue
		}

		c.checkRedefineGroupDefinitionRepresentation(ctx, elem)
	}
}

func (c *compiler) checkRedefineGroupDefinitionRepresentation(ctx context.Context, elem *xdm.Element) {
	if c.filename == "" {
		return
	}

	if hasAttr(elem, attrRef) {
		c.schemaError(ctx, schemaParserErrorAttr(c.diagSource(), elem.Line(), elem.LocalName(), "group", attrRef,
			"The attribute 'ref' is not allowed on a model group definition."))
	}

	for child := range xdm.Children(elem) {
		if child.Type() != xdm.ElementNode {
			continue
		}

		ce, ok := xdm.AsNode[*xdm.Element](child)
		if !ok || !isXSDElement(ce, elemAll) {
			continue
		}

		c.validateAllOccurs(ctx, ce)

		for grand := range xdm.Children(ce) {
			if grand.Type() != xdm.ElementNode {
				continue
			}

			ge, ok := xdm.AsNode[*xdm.Element](grand)
			if ok && isXSDElement(ge, elemElement) {
				c.checkAllElementParticleOccurs(ctx, ge)
			}
		}
	}
}

func redefineGroupHasUnprefixedSelfRef(elem *xdm.Element, local string) bool {
	for child := range xdm.Children(elem) {
		if child.Type() != xdm.ElementNode {
			continue
		}

		ce, ok := xdm.AsNode[*xdm.Element](child)
		if !ok {
			continue
		}

		if isXSDElement(ce, elemGroup) && hasAttr(ce, attrRef) {
			ref := lexical.NormalizeWhiteSpace(getAttr(ce, attrRef), lexical.WhiteSpaceCollapse)
			if ref == local && refChameleonEligible(ce, ref) {
				return true
			}
		}

		if redefineGroupHasUnprefixedSelfRef(ce, local) {
			return true
		}
	}

	return false
}

// processRedefineOverrides applies the override children of an xs:redefine
// element against phaseAKeys, the component set loaded from the redefined
// document. consumed, when non-nil, is the cross-redefine consumption set shared
// with the document's redefinableSet cache, so a component already redefined by
// an EARLIER xs:redefine of the same document is rejected as a duplicate. Each
// accepted override replaces its same-named Phase-A component exactly once; an
// override targeting a name absent from Phase A, repeated within this element,
// or already consumed by an earlier redefine is reported as a duplicate. The
// override children belong to the REDEFINING schema, so the caller must have
// restored that schema's per-document defaults and include-file label first.
// validateComponentChildName validates the @name of a NAMED top-level component
// child (complexType/simpleType/element/attribute/group/attributeGroup/notation)
// that a name-keyed component-dispatch loop — xs:redefine (processRedefineOverrides)
// or xs:override (collectOverrideChildren) — uses as its dispatch/match KEY. Because
// the child is keyed by name BEFORE its named parser runs, a malformed @name would
// otherwise be silently dropped (matching no target) and never validated. This ONE
// shared gate closes that hole for every such loop:
//   - @name ABSENT (hasAttr false): returns ("", false) with NO error — the caller
//     keeps its existing behavior (the child is not a valid component key).
//   - @name PRESENT but not a valid xs:NCName after collapse (empty "", whitespace-
//     only "   ", or malformed like "a b"/"1x"/"a:b"): reports the invalid-NCName
//     schema-representation error (with the child's own component label, matching its
//     named parser) and returns (collapsedName, false).
//   - @name PRESENT and a valid NCName: returns (collapsedName, true).
func (c *compiler) validateComponentChildName(ctx context.Context, elem *xdm.Element) (string, bool) {
	name := collapsedAttr(elem, attrName)
	if !hasAttr(elem, attrName) {
		return name, false
	}

	if xmlchar.IsValidNCName(name) {
		return name, true
	}

	if c.filename != "" {
		msg := "The value '" + name + "' of attribute 'name' is not a valid 'xs:NCName'."

		switch {
		case isXSDElement(elem, elemComplexType):
			c.schemaError(ctx, schemaComponentError(c.diagSource(), elem.Line(), elem.LocalName(), globalComplexTypeComponent(name), msg))
		case isXSDElement(elem, elemSimpleType):
			c.schemaError(ctx, schemaComponentError(c.diagSource(), elem.Line(), elem.LocalName(), componentLocalSimpleType, msg))
		default:
			// group/attributeGroup/element/attribute/notation: elem.LocalName() is the
			// schema-for-schemas element name (e.g. "group"), matching each kind's own
			// named-parser diagnostic.
			c.schemaError(ctx, schemaParserError(c.diagSource(), elem.Line(), elem.LocalName(), elem.LocalName(), msg))
		}
	}

	return name, false
}

func (c *compiler) processRedefineOverrides(ctx context.Context, redefineElem *xdm.Element, phaseAKeys, consumed map[redefineKind]map[schemaQName]struct{}, chameleon bool, phaseAGroups map[schemaQName]*modelGroup) error {
	savedElemForm := c.schema.elemFormQualified
	savedAttrForm := c.schema.attrFormQualified
	savedBlockDefault := c.schema.blockDefault
	savedFinalDefault := c.schema.finalDefault
	savedIncludeFile := c.includeFile

	defer func() {
		c.schema.elemFormQualified = savedElemForm
		c.schema.attrFormQualified = savedAttrForm
		c.schema.blockDefault = savedBlockDefault
		c.schema.finalDefault = savedFinalDefault
		c.includeFile = savedIncludeFile
	}()

	if phaseAGroups == nil {
		phaseAGroups = map[schemaQName]*modelGroup{}
	}

	c.redefine = &redefineState{
		phaseAKeys: phaseAKeys,
		seen:       make(map[redefineKind]map[schemaQName]struct{}),
		consumed:   consumed,
	}
	defer func() { c.redefine = nil }()

	for child := range xdm.Children(redefineElem) {
		if child.Type() != xdm.ElementNode {
			continue
		}

		elem, ok := xdm.AsNode[*xdm.Element](child)
		if !ok {
			continue
		}

		switch {
		case isXSDElement(elem, elemAnnotation):
			// skip
		case isXSDElement(elem, elemComplexType):
			if err := c.redefineType(ctx, elem, redefineKindComplexType, c.parseNamedComplexType); err != nil {
				return err
			}
		case isXSDElement(elem, elemSimpleType):
			if err := c.redefineType(ctx, elem, redefineKindSimpleType, c.parseNamedSimpleType); err != nil {
				return err
			}
		case isXSDElement(elem, elemGroup):
			if err := c.redefineGroup(ctx, elem, chameleon, phaseAGroups); err != nil {
				return err
			}
		case isXSDElement(elem, elemAttributeGroup):
			c.redefineAttributeGroup(ctx, elem)
		default:
			// The xs:redefine content model is
			// (annotation | (simpleType | complexType | group | attributeGroup))* —
			// any other XSD-namespace child (e.g. an <xs:element> or <xs:attribute>)
			// is a schema-representation error (W3C sunData xsd003-1.e/xsd003-2.e).
			// Foreign-namespace children are ignored. Version-INDEPENDENT.
			if elem.URI() == lexicon.NamespaceXSD && c.filename != "" {
				c.schemaError(ctx, schemaParserError(c.diagSource(), elem.Line(), elem.LocalName(), elem.LocalName(),
					"Element '{"+lexicon.NamespaceXSD+"}"+elem.LocalName()+"' is not allowed as a child of the redefine element."))
			}
		}
	}

	return nil
}

func (c *compiler) redefineType(ctx context.Context, elem *xdm.Element, kind redefineKind, parse func(context.Context, *xdm.Element) error) error {
	name, ok := c.validateComponentChildName(ctx, elem)
	if !ok {
		return nil
	}

	qn := schemaQName{Local: name, NS: c.schema.targetNamespace}
	// Consume the target before parsing produces side effects.
	if !c.consumeRedefineTarget(ctx, elem, kind, qn, elem.LocalName(), "A global type definition") {
		return nil
	}

	original := c.schema.types[qn]

	if err := parse(ctx, elem); err != nil {
		return err
	}

	replacement := c.schema.types[qn]
	if !c.checkRedefineSelfDerivation(ctx, elem, replacement, qn, elem.LocalName()) {
		return nil
	}

	// Redirect the self-reference to a private entry holding the original type.
	if original != nil {
		c.redefineOrigSeq++
		key := schemaQName{Local: fmt.Sprintf("\x00redefine:%d:%s", c.redefineOrigSeq, name), NS: qn.NS}
		c.schema.types[key] = original
		c.typeRefs[replacement] = key
	}

	return nil
}

func (c *compiler) redefineGroup(ctx context.Context, elem *xdm.Element, chameleon bool, phaseAGroups map[schemaQName]*modelGroup) error {
	if hasAttr(elem, attrRef) {
		c.schemaError(ctx, schemaParserErrorAttr(c.diagSource(), elem.Line(), elem.LocalName(), "group", attrRef,
			"The attribute 'ref' is not allowed on a model group definition."))

		return nil
	}

	name, ok := c.validateComponentChildName(ctx, elem)
	if !ok {
		return nil
	}

	qn := schemaQName{Local: name, NS: c.schema.targetNamespace}
	if !c.consumeRedefineTarget(ctx, elem, redefineKindGroup, qn, "group", "A global model group definition") {
		return nil
	}

	origGroup := c.schema.groups[qn]
	// Snapshot existing groupRefs keys.
	existingRefs := make(map[*modelGroup]struct{}, len(c.groupRefs))
	for mg := range c.groupRefs {
		existingRefs[mg] = struct{}{}
	}

	if err := c.parseNamedGroup(ctx, elem); err != nil {
		return err
	}

	chameleonUnprefixedSelfRef := chameleon && qn.NS != "" && redefineGroupHasUnprefixedSelfRef(elem, qn.Local)
	if chameleonUnprefixedSelfRef {
		c.schemaError(ctx, schemaParserError(c.diagSource(), elem.Line(), elem.LocalName(), "group",
			fmt.Sprintf("src-redefine.6.1.1: The self-reference to chameleon group '%s' inside <redefine> must use a qualified name in the redefining namespace.", qn.Local)))
	}
	// Patch self-reference: find newly-added groupRefs entries referencing qn.
	if origGroup != nil {
		c.bindRedefinedGroupSelfRefs(ctx, elem, qn, origGroup, existingRefs, phaseAGroups)
	}

	return nil
}

func (c *compiler) bindRedefinedGroupSelfRefs(ctx context.Context, elem *xdm.Element, qn schemaQName, origGroup *modelGroup, existingRefs map[*modelGroup]struct{}, phaseAGroups map[schemaQName]*modelGroup) {
	// Collect the newly-parsed group references in the redefine child. A
	// group reference inside a redefining group must name the group being
	// redefined; non-self refs are invalid and cannot be left for the normal
	// resolver because this path runs before reference resolution.
	var (
		selfRefs       []*modelGroup
		nonSelfRef     schemaQName
		nonSelfRefSeen bool
	)

	for mg, refQN := range c.groupRefs {
		if _, ok := existingRefs[mg]; ok {
			continue
		}

		if refQN == qn {
			selfRefs = append(selfRefs, mg)
			continue
		}

		if !nonSelfRefSeen {
			nonSelfRef = refQN
			nonSelfRefSeen = true
		}
	}

	if nonSelfRefSeen {
		c.schemaError(ctx, schemaParserError(c.diagSource(), elem.Line(), elem.LocalName(), "group",
			fmt.Sprintf("src-redefine.6.1.1: The group '%s' redefined inside <redefine> must not reference a different group ('%s').", qn.Local, nonSelfRef.Local)))
	}
	// src-redefine.6.1.1/6.1.2 (§4.2.3): a <group> child of <redefine>
	// that references itself must do so exactly ONCE and with
	// minOccurs = maxOccurs = 1. A group without a self-reference is
	// governed by clause 6.2 (valid restriction of the original) and is
	// not constrained here. Version-independent, so enforced in XSD 1.0.
	if len(selfRefs) > 1 {
		c.schemaError(ctx, schemaParserError(c.diagSource(), elem.Line(), elem.LocalName(), "group",
			fmt.Sprintf("src-redefine.6.1.1: The group '%s' redefined inside <redefine> must not reference itself more than once.", qn.Local)))
	}

	for _, mg := range selfRefs {
		if mg.MinOccurs != 1 || mg.MaxOccurs != 1 {
			c.schemaError(ctx, schemaParserError(c.diagSource(), elem.Line(), elem.LocalName(), "group",
				fmt.Sprintf("src-redefine.6.1.2: The self-reference to group '%s' inside <redefine> must have minOccurs = maxOccurs = 1.", qn.Local)))
		}
		// The self-reference resolves to the original group's content.
		// resolveRefs deletes this entry from groupRefs before it can
		// run checkAllGroupRef, so the all-group placement rule
		// (cos-all-limited) would be bypassed for a redefine that nests
		// an all-group self-reference inside a sequence/choice. Enforce
		// it here, while the source record is still available, before the
		// entry is removed.
		if origGroup.Compositor == compositorAll {
			c.checkAllGroupRef(ctx, mg)
		}

		mg.Compositor = origGroup.Compositor
		mg.Particles = origGroup.Particles
		delete(c.groupRefs, mg)
	}
	// src-redefine.6.2 (§4.2.3): a redefining <group> with NO
	// self-reference must be a ·valid restriction· of the original
	// group (Particle Valid (Restriction) §3.9.6). Enforce the
	// provably-sound core of that rule here.
	if len(selfRefs) == 0 && !nonSelfRefSeen {
		c.checkRedefineGroupRestriction(ctx, elem, qn, origGroup, phaseAGroups)
	}
}

func (c *compiler) redefineAttributeGroup(ctx context.Context, elem *xdm.Element) {
	name, ok := c.validateComponentChildName(ctx, elem)
	if !ok {
		return
	}

	qn := schemaQName{Local: name, NS: c.schema.targetNamespace}
	// This case writes c.schema.attrGroups directly (bypassing
	// parseNamedAttributeGroup), so enforce the redefine duplicate rule
	// here: the override must target a Phase-A attribute group and may
	// consume it only once. A target absent from Phase A or repeated is
	// reported and skipped.
	if !c.consumeRedefineTarget(ctx, elem, redefineKindAttrGroup, qn, "attributeGroup", "A global attribute group definition") {
		return
	}

	origAttrs := c.schema.attrGroups[qn]
	origEffectiveAttrs := c.expandAttrGroupUses(qn, map[schemaQName]struct{}{})
	origEffectiveWildcard := c.attrGroupCompleteWildcard(qn, map[schemaQName]struct{}{})
	// The override REPLACES the Phase-A attribute group, so the nested
	// attribute-group ref set must be rebuilt from the redefining group's
	// children. Snapshot the Phase-A refs first (for self-reference
	// expansion), then clear the slot so stale Phase-A refs cannot leak and
	// the override's own non-self refs are recorded below. Without this,
	// checkAttrGroupDuplicates would flatten the wrong reference set (old
	// refs leak, new refs are ignored).
	origRefChildren := c.attrGroupRefChildren[qn]
	origRefSources := c.attrGroupRefSources[qn]
	delete(c.attrGroupRefChildren, qn)
	delete(c.attrGroupRefSources, qn)
	// XSD 1.1: the override REPLACES the Phase-A group's xs:anyAttribute too.
	// Snapshot the original group wildcard (a self-reference re-contributes
	// it) and clear the slot so a stale base wildcard cannot leak.
	origWildcard := c.attrGroupWildcards[qn]
	delete(c.attrGroupWildcards, qn)

	group := redefinedAttributeGroup{
		origAttrs:       origAttrs,
		origRefChildren: origRefChildren,
		origRefSources:  origRefSources,
		origWildcard:    origWildcard,
	}

	for gc := range xdm.Children(elem) {
		if gc.Type() != xdm.ElementNode {
			continue
		}

		gce, ok := xdm.AsNode[*xdm.Element](gc)
		if !ok {
			continue
		}

		c.parseRedefinedAttributeGroupChild(ctx, gce, qn, &group)
	}

	c.schema.attrGroups[qn] = group.attrs
	// Store the override's effective group wildcard: the group's own
	// xs:anyAttribute INTERSECTED with the original wildcard a self-reference
	// re-contributes. The type's "complete wildcard" further intersects the
	// non-self refs recorded above at link time.
	if w := combineGroupWildcards(c.version, group.ownWildcard, group.selfRefWildcard); w != nil {
		c.attrGroupWildcards[qn] = w
	}

	if !group.selfRefSeen {
		derivedAttrs := c.expandAttrGroupUses(qn, map[schemaQName]struct{}{})
		derivedWildcard := c.attrGroupCompleteWildcard(qn, map[schemaQName]struct{}{})
		c.checkRedefineAttrGroupRestriction(ctx, elem, qn, derivedAttrs, derivedWildcard, origEffectiveAttrs, origEffectiveWildcard)
	}
	// The override REPLACES the Phase-A attribute group, so re-record its
	// source to the redefining file/line (c.includeFile is the redefining
	// label here). Without this the duplicate-attribute-use diagnostic over
	// this group would keep the stale Phase-A source from parseNamedAttribute
	// Group and cite the redefined (base) file instead of the redefine.
	c.attrGroupSources[qn] = attrGroupSource{line: elem.Line(), source: c.diagSource()}
}

type redefinedAttributeGroup struct {
	origWildcard                 *wildcard
	ownWildcard, selfRefWildcard *wildcard
	origAttrs                    []*attributeUse
	origRefChildren              []schemaQName
	origRefSources               []attrGroupSource
	attrs                        []*attributeUse
	anyAttributeSeen             bool
	selfRefSeen                  bool
}

func (c *compiler) parseRedefinedAttributeGroupChild(ctx context.Context, gce *xdm.Element, qn schemaQName, group *redefinedAttributeGroup) {
	reportAfterWildcard := func(gce *xdm.Element) {
		c.schemaError(ctx, schemaParserError(c.diagSource(), gce.Line(), gce.LocalName(), "attributeGroup",
			fmt.Sprintf("The attribute declaration '%s' must appear before the attribute wildcard 'anyAttribute'.", gce.LocalName())))
	}

	switch {
	case isXSDElement(gce, elemAttribute):
		if c.version == Version11 && group.anyAttributeSeen {
			reportAfterWildcard(gce)
			return
		}

		if au := c.parseAttributeGroupUse(ctx, gce); au != nil {
			group.attrs = append(group.attrs, au)
		}
	case isXSDElement(gce, elemAnyAttribute):
		if group.anyAttributeSeen {
			if c.version == Version11 {
				c.schemaError(ctx, schemaParserError(c.diagSource(), gce.Line(), gce.LocalName(), "attributeGroup",
					fmt.Sprintf("An attribute group definition must not have more than one attribute wildcard (found a second '%s').", gce.LocalName())))
			}

			return
		}

		group.anyAttributeSeen = true

		if c.version == Version11 {
			group.ownWildcard = c.readWildcard(ctx, gce)
		} else {
			group.ownWildcard = c.readAttributeGroupWildcard10(gce)
		}
	case isXSDElement(gce, elemAttributeGroup):
		if c.version == Version11 && group.anyAttributeSeen {
			reportAfterWildcard(gce)
			return
		}
		// Dispatch on PRESENCE via resolveQNameRef: a PRESENT-but-empty
		// ref="" is an invalid (empty) QName, reported once, not silently
		// dropped. The invalidQName sentinel it yields never equals the
		// redefined group's name, so it routes to the non-self default
		// branch and is skipped by checkAttrGroupRefsResolve's sentinel guard.
		if refQN, ok := c.resolveQNameRef(ctx, gce, attrRef); ok {
			switch refQN {
			case qn:
				c.adoptOriginalAttributeGroup(qn, group)
			default:
				// A non-self nested ref in the override is recorded so
				// checkAttrGroupDuplicates flattens the redefining ref set.
				c.attrGroupRefChildren[qn] = append(c.attrGroupRefChildren[qn], refQN)
				c.attrGroupRefSources[qn] = append(c.attrGroupRefSources[qn], attrGroupSource{line: gce.Line(), source: c.diagSource()})
			}
		}
	}
}

func (c *compiler) adoptOriginalAttributeGroup(qn schemaQName, group *redefinedAttributeGroup) {
	// A self-reference resolves to the Phase-A group content,
	// including its xs:anyAttribute wildcard.
	if group.origAttrs != nil {
		group.attrs = append(group.attrs, group.origAttrs...)
	}

	group.selfRefSeen = true
	group.selfRefWildcard = group.origWildcard

	if len(group.origRefChildren) > 0 {
		c.attrGroupRefChildren[qn] = append(c.attrGroupRefChildren[qn], group.origRefChildren...)
		c.attrGroupRefSources[qn] = append(c.attrGroupRefSources[qn], group.origRefSources...)
	}
}

// loadImport loads an imported schema and merges its declarations. The ns
// argument is the namespace declared on the <xs:import> element; the imported
// schema's targetNamespace must match it (XSD src-import / libxml2 semantics):
// when ns is present the imported schema must declare that targetNamespace, and
// when ns is absent the imported schema must have no targetNamespace. A
// mismatch is a fatal schema error, not an I/O warning, so importElem carries
// the source line for the diagnostic.
func (c *compiler) loadImport(ctx context.Context, location, path, ns string, importElem *xdm.Element) error {
	// Bound the import recursion. Each sub-compiler inherits this limit
	// and tracks its own depth so namespace-cycling chains (A → B → C → A …)
	// cannot exhaust memory / stack even when every link uses a distinct
	// namespace URI.
	if c.importDepth+1 > c.maxImportDepth {
		return fmt.Errorf("%w (limit=%d, location=%q)", errImportDepthExceeded, c.maxImportDepth, location)
	}

	// Circular-import guard: if this document is already on the active import
	// ancestry it is mid-parse in an ancestor loader, so a mutual (A ↔ B) or self
	// import would recurse forever and can contribute no new components. Short-
	// circuit the RELOAD — the ancestor provides the document's components and
	// cross-namespace references resolve at the top level after all sub-compilers
	// merge up. Pushed before descending and popped on unwind (via the shared map)
	// so a diamond import of the same document on two disjoint branches still loads
	// independently. src-import validity is NOT skipped: the back-edge's requested
	// namespace must still match the namespace recorded for the mid-parse target (the
	// target's targetNamespace, validated on its first non-cycle load), else it is a
	// genuine src-import mismatch — including the namespace-absent case (ns=""), which
	// must import a no-targetNamespace schema — that the acyclic path would report.
	if expectedNS, active := c.importActive[path]; active {
		if ns != expectedNS {
			displayLoc := location
			if c.filename != "" {
				displayLoc = schemaDisplayLoc(c.filename, location)
			}

			c.schemaError(ctx, schemaParserError(c.filename, importElem.Line(),
				importElem.LocalName(), elemImport,
				"The namespace '"+expectedNS+"' of the imported schema '"+displayLoc+"' differs from the requested namespace '"+ns+"'."))
		}

		return nil
	}

	c.importActive[path] = ns
	defer delete(c.importActive, path)

	return c.compileImport(ctx, location, path, ns, importElem)
}

func (c *compiler) compileImport(ctx context.Context, location, path, ns string, importElem *xdm.Element) error {
	doc, err := c.nestedSchema(ctx, path)
	if err != nil {
		if errors.Is(err, errAbsentDocument) {
			return nil
		}

		return fmt.Errorf("xsd: failed to load import %q: %w", location, err)
	}

	impRoot := doc.DocumentElement()
	if impRoot == nil || !isXSDElement(impRoot, elemSchema) {
		return fmt.Errorf("xsd: imported document %q is not an xs:schema", location)
	}

	// Compute display filename for the imported schema (for error messages).
	var impFilename string
	if c.filename != "" {
		impFilename = schemaDisplayLoc(c.filename, location)
	}

	// Create a temporary compiler for the imported schema. The imported schema is
	// compiled under the importing schema's effective XSD version.
	impC := &compiler{
		legacyPatternClasses: c.legacyPatternClasses,
		schema: &Schema{
			version:     c.version,
			elements:    make(map[schemaQName]*elementDeclaration),
			types:       make(map[schemaQName]*typeDefinition, typesMapSizeHint()),
			groups:      make(map[schemaQName]*modelGroup),
			attrGroups:  make(map[schemaQName][]*attributeUse),
			globalAttrs: make(map[schemaQName]*attributeUse),
			substGroups: make(map[schemaQName][]*elementDeclaration),
		},
		version:                   c.version,
		baseDir:                   path,
		loadSchema:                c.loadSchema,
		typeRefs:                  make(map[*typeDefinition]schemaQName),
		elemRefs:                  make(map[*elementDeclaration]schemaQName),
		elemRefSources:            make(map[*elementDeclaration]elemRefSource),
		groupRefs:                 make(map[*modelGroup]schemaQName),
		groupRefSources:           make(map[*modelGroup]groupRefSource),
		groupSources:              make(map[schemaQName]groupSource),
		attrGroupSources:          make(map[schemaQName]attrGroupSource),
		attrGroupRefs:             make(map[*typeDefinition][]schemaQName),
		attrGroupRefUseSources:    make(map[*typeDefinition][]attrGroupRefUseSource),
		defaultAttrUses:           make(map[*typeDefinition]map[schemaQName]*attributeUse),
		attrGroupRefChildren:      make(map[schemaQName][]schemaQName),
		attrGroupRefSources:       make(map[schemaQName][]attrGroupSource),
		attrGroupWildcards:        make(map[schemaQName]*wildcard),
		globalElemSources:         make(map[*elementDeclaration]elemRefSource),
		typeDefSources:            make(map[*typeDefinition]typeDefSource),
		typeKinds:                 make(map[schemaQName]redefineKind),
		itemTypeRefs:              make(map[*typeDefinition]schemaQName),
		chameleonEligible:         make(map[any]struct{}),
		attrRefs:                  make(map[*attributeUse]schemaQName),
		attrRefSources:            make(map[*attributeUse]attrConstraintSource),
		attrUseConstraintSources:  make(map[*attributeUse]attrConstraintSource),
		attrUseSources:            make(map[*attributeUse]attrConstraintSource),
		elemDeclConstraintSources: make(map[*elementDeclaration]attrConstraintSource),
		filename:                  impFilename,
		processedImports:          make(map[string]string),
		importDeclaredNS:          make(map[string]struct{}),
		docImportedNS:             make(map[string]map[string]struct{}),
		importDepth:               c.importDepth + 1,
		maxImportDepth:            c.maxImportDepth,
		// Share the active import-ancestry set by pointer so the whole import tree
		// sees a consistent load stack and any cycle (through this sub-compiler's own
		// nested imports/includes) is detected and cut.
		importActive:      c.importActive,
		includeVisited:    make(map[string]struct{}),
		maxIncludeDepth:   c.maxIncludeDepth,
		loadedRedefinable: make(map[string]*redefinableSet),
		notations:         make(map[schemaQName]string),
	}

	// Seed the imported sub-compiler's circular-include guard with the imported
	// schema's own resolved key, mirroring the seeding of the top-level
	// root. Without this, an imported schema that circularly includes back to its
	// own root (import imp.xsd -> include inc.xsd -> include imp.xsd) re-parses
	// imp.xsd and emits spurious duplicate-component errors.
	impC.includeVisited[path] = struct{}{}
	// The imported schema is this sub-compiler's root: record it so an xs:override
	// cascade inside the imported schema that points back at its own root
	// terminates without re-loading it (mirrors the top-level rootKey seeding).
	impC.rootKey = path

	// Forward imported diagnostics once, while preserving their encounter order.
	subCollector := &importDiagnostics{}
	impC.errorHandler = subCollector
	propagated := false
	propagateImpErrors := func() {
		if propagated {
			return
		}

		propagated = true

		if impC.errorCount == 0 {
			return
		}

		if c.errorCount == 0 {
			for _, e := range subCollector.errors {
				c.errorHandler.Handle(ctx, e)
			}
		}

		c.errorCount += impC.errorCount
	}
	// Guaranteed flush on every remaining exit path (idempotent; explicit calls
	// below run first where ordering matters and turn this into a no-op).
	defer propagateImpErrors()

	impC.schema.targetNamespace = getAttr(impRoot, attrTargetNamespace)
	impC.schemaTargetNSSet = impC.schema.targetNamespace != ""
	impC.schema.elemFormQualified = getAttr(impRoot, attrElementFormDefault) == attrValQualified

	impC.schema.attrFormQualified = getAttr(impRoot, attrAttributeFormDefault) == attrValQualified
	if v := getAttr(impRoot, attrBlockDefault); v != "" {
		impC.schema.blockDefault = parseBlockFlags(v)
	}

	if v := getAttr(impRoot, attrFinalDefault); v != "" {
		impC.schema.finalDefault = parseFinalFlags(v)
	}
	// The imported root's @xpathDefaultNamespace governs its own
	// identity-constraint selector/field XPaths (resolveXPathDefaultNS reads the
	// sub-compiler's schemaXPathDefaultNS); without this an imported IDC selector
	// like xpath="emp" would not inherit the imported root's default namespace.
	// Resolved against the imported root now (so an inherited ##defaultNamespace
	// uses the imported root's default namespace, not a selector/field's).
	if impC.version == Version11 {
		impC.schemaXPathDefaultNS = resolveXPathDefaultNSToken(impRoot, getAttr(impRoot, attrXPathDefaultNamespace), impC.schema.targetNamespace)
	}

	// Seed the imported sub-compiler's CTA static context from the IMPORTED document
	// so an xs:alternative parsed there sees its own schema's static base URI
	// (fn:static-base-uri) and xpathDefaultNamespace, not the importing schema's.
	impC.schemaBaseURI = path
	if hasAttr(impRoot, attrXPathDefaultNamespace) {
		impC.xpathDefaultNSSet = true
	}

	impC.schemaXPathDefaultNSToken = getAttr(impRoot, attrXPathDefaultNamespace)

	registerBuiltinTypes(impC.schema, impC.version)

	// Conditional inclusion runs per schema document, BEFORE the src-import
	// targetNamespace check: a vc-excluded imported root contributes an EMPTY
	// schema and must not be rejected for a namespace mismatch. A malformed 1.1 vc
	// value on the (excluded or non-excluded) root is still a schema error, so its
	// diagnostics are propagated on every exit path below.
	if impC.applyConditionalInclusion(ctx, impRoot) {
		propagateImpErrors()
		return nil
	}

	// The targetNamespace of the located schema must match the namespace
	// declared on <xs:import> (XSD src-import; libxml2 rejects the mismatch
	// and merges no declarations from the wrong namespace). A present
	// namespace requires that exact targetNamespace; an absent namespace
	// requires the imported schema to have no targetNamespace. This is a
	// fatal schema error, not an I/O warning, so it is emitted directly here
	// and reported via a nil return (mirroring the xs:include check above).
	// Pre-pass diagnostics collected in impC are flushed FIRST (while the parent
	// is still error-free) so they are not dropped by this early return.
	impTargetNS := getAttr(impRoot, attrTargetNamespace)
	if impTargetNS != ns {
		propagateImpErrors()

		displayLoc := location
		if c.filename != "" {
			displayLoc = schemaDisplayLoc(c.filename, location)
		}

		c.schemaError(ctx, schemaParserError(c.filename, importElem.Line(),
			importElem.LocalName(), elemImport,
			"The namespace '"+impTargetNS+"' of the imported schema '"+displayLoc+"' differs from the requested namespace '"+ns+"'."))

		return nil
	}

	if impC.version == Version11 {
		impC.readSchemaDefaultAttributes(ctx, impRoot)
		// The imported document's own <xs:defaultOpenContent> applies to its complex
		// types (it is per-document and does not cross the import boundary). Read it
		// AFTER applyConditionalInclusion (above), matching xs:include/xs:redefine, so
		// a vc-excluded <xs:defaultOpenContent> is not captured and applied.
		impC.defaultOpenContent = impC.readDefaultOpenContent(ctx, impRoot)
	}
	// The @id xs:ID validity/uniqueness and identity-constraint placement/content
	// rules are version-independent, so enforce them on the imported document in
	// 1.0 and 1.1 alike.
	impC.checkSchemaComponentIDs(ctx, impRoot)
	impC.checkSchemaElementAttrs(ctx, impRoot)
	impC.checkIDConstraintPlacement(ctx, impRoot)
	impC.checkNotations(ctx, impRoot)
	impC.checkAnnotations(ctx, impRoot)

	if err := impC.parseSchemaChildren(ctx, impRoot); err != nil {
		return err
	}

	// Process includes/imports in the imported schema (but skip back-references).
	if err := impC.processIncludes(ctx, impRoot); err != nil {
		return err
	}

	// Propagate sub-compiler diagnostics (same rule as the early-return paths).
	propagateImpErrors()
	// An imported component may carry an assertion the importing schema's
	// validation must evaluate.
	if impC.schema.hasAssertions {
		c.schema.hasAssertions = true
	}

	if impC.errorCount > 0 {
		return nil
	}

	c.checkImportedDuplicates(ctx, impC, importElem)
	c.mergeImportedDeclarations(impC.schema)

	c.mergeImportedReferences(impC)

	return nil
}

func (c *compiler) mergeImportedReferences(impC *compiler) {
	// Merge ref maps from the sub-compiler into the parent compiler.
	// This defers resolution to the parent's resolveRefs(), which has
	// access to all merged declarations (handles circular imports).
	maps.Copy(c.elemRefs, impC.elemRefs)
	maps.Copy(c.elemRefSources, impC.elemRefSources)
	maps.Copy(c.typeRefs, impC.typeRefs)
	// Keep direct imports per document distinct from the assembled namespace set.
	maps.Copy(c.importDeclaredNS, impC.importDeclaredNS)
	maps.Copy(c.docImportedNS, impC.docImportedNS)
	// Offset each imported type's parse-order ordinal past the parent's counter
	// so ordinals remain globally unique across the merged compilers; otherwise
	// a parent type and an imported type sharing a source line and an empty name
	// could collide on the diagnostic tie-breaker.
	base := c.nextTypeDefOrdinal
	for td, src := range impC.typeDefSources {
		src.ordinal += base
		// Preserve the originating file for imported types. A type parsed
		// directly in the imported document (not via a nested include) has an
		// empty source; attribute it to the imported file so diagnostics cite
		// the file whose line number they carry, not the importing schema.
		if src.source == "" {
			src.source = impC.filename
		}

		c.typeDefSources[td] = src
	}

	c.nextTypeDefOrdinal = base + impC.nextTypeDefOrdinal
	maps.Copy(c.groupRefs, impC.groupRefs)
	maps.Copy(c.groupRefSources, impC.groupRefSources)
	c.mergeImportedGroupSources(impC)

	maps.Copy(c.globalElemSources, impC.globalElemSources)
	maps.Copy(c.itemTypeRefs, impC.itemTypeRefs)
	maps.Copy(c.chameleonEligible, impC.chameleonEligible)
	c.unionMemberRefs = append(c.unionMemberRefs, impC.unionMemberRefs...)
	maps.Copy(c.attrRefs, impC.attrRefs)
	c.mergeImportedConstraintSources(impC)

	// Carry the imported CTA bookkeeping into the parent so imported alternatives
	// participate in the parent's deferred resolution and checks: altTypeRefs are
	// resolved by the parent's resolveAltTypeRefs (against the merged type table),
	// and ctaElems are checked by the parent's checkAltSubstitutability.
	c.altTypeRefs = append(c.altTypeRefs, impC.altTypeRefs...)
	c.ctaElems = append(c.ctaElems, impC.ctaElems...)
}

func (c *compiler) mergeImportedConstraintSources(impC *compiler) {
	// Merge attribute-ref sources, preserving the originating file so the
	// ref-kind diagnostic (checkAttributeResolution) cites the file whose line it
	// carries, not the importing schema.
	for au, src := range impC.attrRefSources {
		if src.source == "" {
			src.source = impC.filename
		}

		c.attrRefSources[au] = src
	}

	maps.Copy(c.notations, impC.notations)
	// Merge attribute-use default/fixed constraint sources, preserving the
	// originating file. An attribute use parsed directly in the imported document
	// (not via a nested include) has an empty source; attribute it to the
	// imported file so the invalid-default/fixed diagnostic cites the file whose
	// line number it carries, not the importing schema.
	for au, src := range impC.attrUseConstraintSources {
		if src.source == "" {
			src.source = impC.filename
		}

		c.attrUseConstraintSources[au] = src
	}
	// Merge element-declaration default/fixed constraint sources, mirroring the
	// attribute-use merge above so an invalid element default/fixed in an imported
	// document is still checked and the diagnostic cites the imported file.
	for decl, src := range impC.elemDeclConstraintSources {
		if src.source == "" {
			src.source = impC.filename
		}

		c.elemDeclConstraintSources[decl] = src
	}
	// Merge prohibited/ref'd attribute-use sources, preserving the originating
	// file. An attribute use parsed directly in the imported document (not via a
	// nested include) has an empty source; attribute it to the imported file so
	// warnPointlessProhibition cites the file whose line it carries, not the
	// importing schema.
	for au, src := range impC.attrUseSources {
		if src.source == "" {
			src.source = impC.filename
		}

		c.attrUseSources[au] = src
	}
}

func (c *compiler) mergeImportedGroupSources(impC *compiler) {
	// Merge named-group source info, but only for groups the parent does not
	// already define (mirroring the schema.groups merge above): a group present
	// in both keeps the parent's declaration and source.
	for qn, src := range impC.groupSources {
		if _, exists := c.groupSources[qn]; !exists {
			c.groupSources[qn] = src
		}
	}
	// Merge attribute-group source info (mirroring the schema.attrGroups merge
	// above): a group present in both keeps the parent's declaration and source.
	for qn, src := range impC.attrGroupSources {
		if _, exists := c.attrGroupSources[qn]; !exists {
			// An attribute group parsed directly in the imported document (not via
			// a nested include) has an empty source; attribute it to the imported
			// file so its duplicate-attribute-use diagnostic cites the file whose
			// line number it carries, not the importing schema.
			if src.source == "" {
				src.source = impC.filename
			}

			c.attrGroupSources[qn] = src
		}
	}

	maps.Copy(c.attrGroupRefs, impC.attrGroupRefs)

	for _, ref := range impC.schemaDefaultAttrRefs {
		if ref.src.source == "" {
			ref.src.source = impC.filename
		}

		c.schemaDefaultAttrRefs = append(c.schemaDefaultAttrRefs, ref)
	}

	for td, srcs := range impC.attrGroupRefUseSources {
		merged := make([]attrGroupRefUseSource, len(srcs))
		for i, src := range srcs {
			if src.source == "" {
				src.source = impC.filename
			}

			merged[i] = src
		}

		c.attrGroupRefUseSources[td] = merged
	}

	for qn, refs := range impC.attrGroupRefChildren {
		if _, exists := c.attrGroupRefChildren[qn]; !exists {
			c.attrGroupRefChildren[qn] = refs
		}
	}

	c.mergeImportedAttributeGroupRefs(impC)
}

func (c *compiler) mergeImportedAttributeGroupRefs(impC *compiler) {
	// Merge attribute-group wildcards so a type in the importing schema that
	// references an imported group sees the group's xs:anyAttribute.
	for qn, wc := range impC.attrGroupWildcards {
		if _, exists := c.attrGroupWildcards[qn]; !exists {
			c.attrGroupWildcards[qn] = wc
		}
	}
	// Merge the per-edge ref sources alongside attrGroupRefChildren. A ref edge
	// parsed directly in the imported document (not via a nested include) has an
	// empty source; attribute it to the imported file so an indirect-cycle
	// diagnostic cites the file whose ref line number it carries.
	for qn, srcs := range impC.attrGroupRefSources {
		if _, exists := c.attrGroupRefSources[qn]; exists {
			continue
		}

		merged := make([]attrGroupSource, len(srcs))
		for i, src := range srcs {
			if src.source == "" {
				src.source = impC.filename
			}

			merged[i] = src
		}

		c.attrGroupRefSources[qn] = merged
	}
}

func (c *compiler) mergeImportedDeclarations(imported *Schema) {
	// Merge the imported schema's declarations into the main schema.
	for qn, edecl := range imported.elements {
		if _, exists := c.schema.elements[qn]; !exists {
			c.schema.elements[qn] = edecl
		}
	}

	for qn, td := range imported.types {
		if _, exists := c.schema.types[qn]; !exists {
			c.schema.types[qn] = td
		}
	}

	for qn, mg := range imported.groups {
		if _, exists := c.schema.groups[qn]; !exists {
			c.schema.groups[qn] = mg
		}
	}

	for qn, attrs := range imported.attrGroups {
		if _, exists := c.schema.attrGroups[qn]; !exists {
			c.schema.attrGroups[qn] = attrs
		}
	}

	for qn, au := range imported.globalAttrs {
		if _, exists := c.schema.globalAttrs[qn]; !exists {
			c.schema.globalAttrs[qn] = au
		}
	}
}

// A diamond import can expose a declaration twice from the same source.
// Independent documents may contribute distinct names, but cannot silently
// shadow a declaration of the same kind and name.
func (c *compiler) checkImportedDuplicates(ctx context.Context, other *compiler, elem *xdm.Element) {
	var first schemaQName

	var category string

	check := func(q schemaQName, kind, left, right string) {
		if left == "" {
			left = c.filename
		}

		if right == "" {
			right = other.filename
		}

		if left != right && (category == "" || q.NS < first.NS || q.NS == first.NS && q.Local < first.Local) {
			first, category = q, kind
		}
	}
	for q, d := range other.schema.elements {
		if old := c.schema.elements[q]; old != nil {
			check(q, "element", c.globalElemSources[old].source, other.globalElemSources[d].source)
		}
	}

	for q, d := range other.schema.types {
		if old := c.schema.types[q]; old != nil && q.NS != lexicon.NamespaceXSD {
			check(q, "type", c.typeDefSources[old].source, other.typeDefSources[d].source)
		}
	}

	for q, d := range other.schema.globalAttrs {
		if old := c.schema.globalAttrs[q]; old != nil {
			check(q, "attribute", c.attrUseSources[old].source, other.attrUseSources[d].source)
		}
	}

	for q := range other.schema.groups {
		if _, ok := c.schema.groups[q]; ok {
			check(q, "group", c.groupSources[q].source, other.groupSources[q].source)
		}
	}

	for q := range other.schema.attrGroups {
		if _, ok := c.schema.attrGroups[q]; ok {
			check(q, "attribute group", c.attrGroupSources[q].source, other.attrGroupSources[q].source)
		}
	}

	for q, source := range other.notations {
		if prior, ok := c.notations[q]; ok {
			check(q, "notation", prior, source)
		}
	}

	if category != "" {
		c.reportDuplicateComponent(ctx, elem, elemImport, "A global "+category+" declaration", first)
	}
}

func hasReplacement(redefine *xdm.Element) bool {
	for child := range xdm.Children(redefine) {
		if e, ok := xdm.AsNode[*xdm.Element](child); ok && !isXSDElement(e, elemAnnotation) {
			return true
		}
	}

	return false
}
