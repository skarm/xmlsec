// Derived from lestrrat-go/helium at 7362c0a70122a757780f4d0b545a9b370dead6ab.
// Copyright (c) 2015 lestrrat. MIT License; see licenses/MIT-helium.txt at the repository root.

package xslt

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"strings"

	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/transform/uripath"
	"github.com/skarm/xmlsec/internal/transform/xdm"
	"github.com/skarm/xmlsec/internal/transform/xpath"
	"github.com/skarm/xmlsec/internal/xmlchar"
	"github.com/skarm/xmlsec/xsd"
)

// A single leading underscore marks an XSLT 3.0 shadow attribute; doubled underscores and namespace declarations remain excluded by the existing lexical guard.
const (
	shadowAttributePrefix = "_"
)

// Modern XSLT shadow-attribute local names are distinct from their evaluated target attributes; support and namespace checks remain unchanged.
const (
	shadowAttrName    = "_name"
	shadowAttrVersion = "_version"
)

// Compiler configures XSLT compilation with a processor profile, static parameters,
// module resolvers and XML parsing policy. Fluent methods return updated configuration
// copies; Compile creates separate mutable compilation state.
type Compiler struct {
	// cfg retains compiler options copied by fluent configuration methods.
	cfg *xsltCompilerCfg
}

type xsltCompilerCfg struct {
	// processorVersion selects the processor profile independently of module
	// declarations.
	processorVersion int
	// baseURI supplies the principal stylesheet's retrieval base.
	baseURI string
	// uriResolver authorizes and opens stylesheet modules.
	uriResolver URIResolver
	// packageResolver supplies packages requested by xsl:use-package.
	packageResolver PackageResolver
	// staticParams retains external static parameter bindings.
	staticParams *Parameters

	// maxResourceBytes bounds each retrieved resource; zero uses the default and negative
	// disables this bound.
	maxResourceBytes int64

	// parseOptions selects XML parsing limits, byte encodings and DTD policy for modules.
	parseOptions       *xdm.ParseOptions
	schema             *xsd.Schema
	schemaImports      bool
	streaming          bool
	checkStreamability bool
}

// NewCompiler creates a new Compiler with default settings.
func NewCompiler() Compiler {
	return Compiler{cfg: &xsltCompilerCfg{}}
}

// ProcessorVersion selects a processor independently of the principal module.
// Zero derives it from that module's declaration.
func (c Compiler) ProcessorVersion(version int) Compiler {
	out := c.clone()
	out.cfg.processorVersion = version

	return out
}

// BaseURI sets the base URI for resolving relative URIs in xsl:import
// and xsl:include.
func (c Compiler) BaseURI(uri string) Compiler {
	out := c.clone()
	out.cfg.baseURI = uri

	return out
}

// URIResolver sets a custom URI resolver for loading external
// stylesheets during compilation.
func (c Compiler) URIResolver(r URIResolver) Compiler {
	out := c.clone()
	out.cfg.uriResolver = r

	return out
}

// PackageResolver sets a package resolver for xsl:use-package references.
func (c Compiler) PackageResolver(r PackageResolver) Compiler {
	out := c.clone()
	out.cfg.packageResolver = r

	return out
}

// StaticParameters sets the static parameters for compilation.
// The Parameters collection is cloned.
func (c Compiler) StaticParameters(p *Parameters) Compiler {
	out := c.clone()
	out.cfg.staticParams = p.Clone()

	return out
}

// SetStaticParameter sets a single static parameter value.
// Clone-on-write: the existing parameters are cloned before mutation
// if shared with another Compiler value.
func (c Compiler) SetStaticParameter(name string, value xdm.Sequence) Compiler {
	out := c.clone()
	out.cfg.staticParams = out.cfg.staticParams.with(name, value)

	return out
}

// MaxResourceBytes sets the maximum number of bytes read from a single
// external resource loaded during compilation through the configured
// URIResolver / PackageResolver — xsl:import / xsl:include, xsl:use-package
// package loads, xsl:import-schema, and serialization parameter documents. It
// also governs the runtime resource reads performed by XSLT's own loader —
// fn:doc / document(), xsl:source-document, xsl:merge, xsl:result-document
// parameter documents, xsi:schemaLocation source schemas, and fn:transform
// stylesheet / package sources — unless overridden per-invocation by
// [Invocation.MaxResourceBytes].
//
// A value of 0 selects the [MaxResourceBytes] default; a negative value
// disables the bound. Reads exceeding the cap on these XSLT-owned paths fail
// with [ErrResourceTooLarge]. The same cap also bounds xsl:analyze-string
// match enumeration: an empty- or near-empty-matching regex over a large input
// is rejected with [ErrResourceTooLarge] once the running match count exceeds
// the cap, so the work stays bounded regardless of input size.
//
// The XPath built-ins fn:unparsed-text, fn:unparsed-text-lines, and
// fn:json-doc read through the xpath layer, and never the XSLT loader: they
// honor the same byte cap but do NOT surface [ErrResourceTooLarge]. An over-cap
// fn:unparsed-text / fn:unparsed-text-lines read surfaces FOUT1170
// (fn:unparsed-text-available returns false), and an over-cap fn:json-doc read
// surfaces FODC0002.
func (c Compiler) MaxResourceBytes(n int64) Compiler {
	out := c.clone()
	out.cfg.maxResourceBytes = n

	return out
}

// ParseOptions sets XML limits and base URI for stylesheet modules, parameter
// documents and nested XPath evaluation. Invocations inherit these options.
// Resource retrieval is configured separately through URIResolver.
func (c Compiler) ParseOptions(p xdm.ParseOptions) Compiler {
	out := c.clone()
	out.cfg.parseOptions = &p

	return out
}

// Schema selects the pinned schema that may be imported by the stylesheet.
func (c Compiler) Schema(schema *xsd.Schema) Compiler {
	out := c.clone()
	out.cfg.schema = schema

	return out
}

// EnableSchemaImports admits inline schemas and explicitly resolved schemas.
func (c Compiler) EnableSchemaImports(enabled bool) Compiler {
	out := c.clone()
	out.cfg.schemaImports = enabled

	return out
}

// EnableStreaming configures bounded execution and optional static checks.
func (c Compiler) EnableStreaming(enabled, check bool) Compiler {
	out := c.clone()
	out.cfg.streaming = enabled
	out.cfg.checkStreamability = enabled || check

	return out
}

// ClearStaticParameters removes all static parameter bindings.
func (c Compiler) ClearStaticParameters() Compiler {
	out := c.clone()
	out.cfg.staticParams = nil

	return out
}

// Compile compiles a parsed XSLT stylesheet document into a reusable
// Stylesheet. ctx is used for cancellation/deadlines.
func (c Compiler) Compile(ctx context.Context, doc *xdm.Document) (*Stylesheet, error) {
	if doc == nil {
		return nil, errNilDocument
	}

	return compile(ctx, doc, c.toCompileConfig())
}

// MustCompile is like Compile but panics on error.
// Note: context cancellation or timeout will cause a panic.
func (c Compiler) MustCompile(ctx context.Context, doc *xdm.Document) *Stylesheet {
	ss, err := c.Compile(ctx, doc)
	if err != nil {
		panic("xslt: Compile: " + err.Error())
	}

	return ss
}

func (c Compiler) clone() Compiler {
	if c.cfg == nil {
		return Compiler{cfg: &xsltCompilerCfg{}}
	}

	cp := *c.cfg

	return Compiler{cfg: &cp}
}

func (c Compiler) toCompileConfig() *compileConfig {
	if c.cfg == nil {
		return &compileConfig{}
	}

	cfg := &compileConfig{
		processorVersion: c.cfg.processorVersion,
		baseURI:          c.cfg.baseURI,
		resolver:         c.cfg.uriResolver,
		packageResolver:  c.cfg.packageResolver,

		maxResourceBytes: c.cfg.maxResourceBytes,

		parseOptions:       c.cfg.parseOptions,
		schema:             c.cfg.schema,
		schemaImports:      c.cfg.schemaImports,
		streaming:          c.cfg.streaming,
		checkStreamability: c.cfg.checkStreamability,
	}
	if c.cfg.staticParams != nil {
		cfg.staticParams = maps.Clone(c.cfg.staticParams.toMap())
	}

	return cfg
}

func compile(ctx context.Context, doc *xdm.Document, cfg *compileConfig) (*Stylesheet, error) {
	processor := 0
	schemaAware := false

	if cfg != nil {
		processor = cfg.processorVersion
		schemaAware = cfg.schema != nil || cfg.schemaImports
	}

	version, err := CheckProcessorLanguageWithSchema(doc, 0, processor, schemaAware)
	if err != nil {
		return nil, err
	}

	if cfg == nil {
		cfg = &compileConfig{}
	} else {
		copyConfig := *cfg
		cfg = &copyConfig
	}

	cfg.processorVersion = version

	prepared, err := prepareModule(ctx, doc, version)
	if err != nil {
		return nil, err
	}

	s, err := compilePrepared(ctx, prepared, cfg)
	if err != nil {
		return nil, err
	}

	s.sourceDoc = doc
	for uri, module := range s.moduleDocs {
		if module == prepared {
			s.moduleDocs[uri] = doc
		}
	}

	return s, nil
}

func compilePrepared(ctx context.Context, doc *xdm.Document, cfg *compileConfig) (*Stylesheet, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	root := doc.DocumentElement()
	if root == nil {
		return nil, staticError(errCodeXTSE0010, "empty stylesheet document")
	}

	if root.URI() != lexicon.NamespaceXSLT {
		return nil, staticError(errCodeXTSE0150, "unprepared simplified stylesheet module")
	}

	localName := root.LocalName()
	if localName != nameStylesheet && localName != lexicon.XSLTElementTransform && localName != namePackage {
		return nil, staticError(errCodeXTSE0010, "root element must be xsl:stylesheet, xsl:transform, or xsl:package, got %s", root.Name())
	}

	resources, _ := invocationResources(ctx)
	c := &compiler{
		invocation: ctx,
		stylesheet: &Stylesheet{
			dynamicEvaluationDisabled: dynamicEvaluationDisabled(ctx),
			legacyExtensions:          resources.LegacyExtensions,
			namedTemplates:            make(map[string]*template),
			modeTemplates:             make(map[string][]*template),
			keys:                      make(map[string][]*keyDef),
			outputs:                   make(map[string]*OutputDef),
			functions:                 make(map[funcKey]*xslFunction),
			namespaces:                make(map[string]string),
			accumulators:              make(map[string]*accumulatorDef),
			accumulatorOrder:          make([]string, 0),
		},
		nsBindings:    make(map[string]string),
		importStack:   make(map[string]int),
		localExcludes: make(map[string]struct{}),
		includeRoots:  make(map[string]*xdm.Element),
	}

	c.applyPreparedConfig(cfg)

	if err := c.initializeSchemaImports(ctx); err != nil {
		return nil, err
	}

	restoreModule, err := c.enterModule(c.moduleKey, false)
	if err != nil {
		return nil, err
	}
	defer restoreModule()

	// Namespace and base URI are available to root shadow expressions. Other
	// root attributes are interpreted only after their shadows have replaced them.
	if xmlBase, present := root.GetAttributeNS(lexicon.AttrBase, lexicon.NamespaceXML); present {
		c.baseURI = resolveRootXMLBase(c.baseURI, xmlBase)
	}

	c.collectNamespaces(ctx, root)

	if _, err := c.preprocessConditionalElement(ctx, root, true); err != nil {
		return nil, err
	}

	if err := c.readPackageMetadata(root, localName); err != nil {
		return nil, err
	}

	if err := c.configureRootContext(ctx, root); err != nil {
		return nil, err
	}

	if err := c.readRootVersion(ctx, root, localName); err != nil {
		return nil, err
	}

	if err := c.validateKnownElementAttributes(ctx, root); err != nil {
		return nil, err
	}

	var identityErr error

	ctx, identityErr = enterPackage(ctx, doc)
	if identityErr != nil {
		return nil, identityErr
	}

	c.invocation = ctx

	if err := c.readResultNamespacePolicy(root); err != nil {
		return nil, err
	}

	if err := c.compileTopLevel(ctx, root); err != nil {
		return nil, err
	}

	if err := c.checkOutputDeclarationConflicts(); err != nil {
		return nil, err
	}

	if err := c.completeTopLevelDeclarations(ctx, root, cfg); err != nil {
		return nil, err
	}

	c.sortTemplates(ctx)
	c.recordStylesheetSource(doc)

	if err := c.validateDeferredReferences(ctx); err != nil {
		return nil, err
	}

	c.completeLiteralResultAliases(ctx)
	c.finalizeCompiledStylesheet()

	return c.stylesheet, nil
}

type pendingPatternValidation struct {
	pattern *pattern
	source  string
}

type compiler struct {
	invocation               context.Context
	resolver                 URIResolver
	packageResolver          PackageResolver
	variableScopeNode        xdm.Node
	stylesheet               *Stylesheet
	nsBindings               map[string]string
	importStack              map[string]int          // module URI -> active module-path position
	parseOptions             *xdm.ParseOptions       // injected base parseOptions governing parse policy (nil = hardened default)
	moduleRoot               *xdm.Element            // embedded (fragment-selected) module root; descendant xml:base walks stop here. nil = stop before the document element
	localExcludes            map[string]struct{}     // accumulated LRE-level exclude-result-prefixes (stores URIs, not prefixes)
	extensionURIs            map[string]struct{}     // namespace URIs declared as extension-element-prefixes
	includeRoots             map[string]*xdm.Element // cached parsed roots from collectIncludeImports for reuse in compileIncludeTemplates
	moduleAliases            *[]*xdm.Element
	modulePackageUses        *[]pendingPackageUse
	includedDeclarationRoots map[*xdm.Element]*xdm.Element
	deferredLanguageChecks   map[*xdm.Element]struct{}
	staticImportScope        *staticImportScope
	staticValueScopes        map[string]*staticImportScope
	staticDeclarations       map[string][]staticDeclarationBinding
	staticVars               map[string]xdm.Sequence // static="yes" params evaluated at compile time
	externalStaticParams     map[string]xdm.Sequence // externally supplied static param overrides
	characterMapDeclarations map[string]characterMapDeclaration
	decimalFormatProperties  map[xpath.QualifiedName]map[string]decimalFormatProperty
	moduleSources            map[*xdm.Document]*xdm.Document // original source of privately prepared modules
	usedModes                map[string]struct{}             // all mode names referenced (for XTSE3085)
	outputDeclarations       map[string]*outputDeclarations  // direct values and scalar precedence by output definition
	localTemplateNames       map[string]struct{}             // pre-scanned named templates in this module (for XTSE3055)
	overrideDecls            map[string]struct{}             // "kind:name" of every xsl:override declaration so far (for XTSE3055)
	localVarNames            map[string]struct{}             // pre-scanned variable names in this module (for XTSE3050)
	localFunctionNames       map[funcKey]struct{}
	localModeNames           map[string]struct{} // pre-scanned mode names in this module (for XTSE3050)
	// Declared visibility snapshots (before xsl:expose modification)
	declaredTemplateVis map[string]string
	declaredFunctionVis map[string]string
	declaredVariableVis map[string]string
	declaredAttrSetVis  map[string]string
	declaredModeVis     map[string]string
	// patternNamespaceMaps holds the shared in-scope namespace maps of the
	// patterns compiled so far, keyed by their sorted bindings; see
	// internPatternNamespaces. Lazily allocated.
	patternNamespaceMaps       map[string]map[string]string
	defaultCollationByNode     map[xdm.Node]string
	globalVariableSources      map[*xdm.Element]globalBinding
	originalVariableVisibility string
	xpathDefaultNS             string // current xpath-default-namespace value
	baseURI                    string
	moduleKey                  string
	defaultCollation           string // current default-collation URI (resolved from space-separated list)
	effectiveVersion           string // effective XSLT version for forwards-compat processing
	importedDeclarations       []func(context.Context) error
	schemaImportDeclarations   []schemaImportDeclaration
	pendingLiteralResults      []pendingLiteralResult
	shadowedCharacterMaps      []characterMapDependencies
	modulePath                 []moduleLoad               // distinguishes include-only and import cycles
	pendingPatternValidations  []pendingPatternValidation // deferred pattern function validations
	pendingFunctionCalls       []xpath.FunctionNameRef
	pendingTemplateCalls       []templateCallReference
	pendingMergeSources        []*mergeSource
	pendingAccumulatorNames    []string
	pendingVariableReferences  []pendingVariableReference
	usedAttrSetRefs            []string // all use-attribute-sets names referenced (for XTSE0710)
	importPrec                 int
	minImportPrec              int   // importPrec value before processing this module's xsl:import elements
	maxResourceBytes           int64 // per-resource read cap; 0 = MaxResourceBytes default, <0 = unbounded
	iterateDepth               int   // nesting depth of xsl:iterate (for xsl:break/next-iteration validation)
	checkStreamability         bool
	inOverrideRule             bool // lexical restriction on xsl:apply-imports (XTSE3460)
	hasXPathDefaultNS          bool // whether an xpath-default-namespace is in effect (distinguishes explicit "" reset from absent)
	expandText                 bool // expand-text="yes" — text value templates enabled
	breakAllowed               bool // true when xsl:break/xsl:next-iteration are allowed at this position
	insideImport               bool // true when compiling an imported module (for XTSE3008)
}

type templateCallReference struct {
	Name           string
	LegacyForwards bool
}

// recordModeUsage records a mode name (or space-separated list of mode names)
// as being referenced, for later XTSE3085 validation.
func (c *compiler) recordModeUsage(_ context.Context, mode string) {
	if c.usedModes == nil {
		c.usedModes = make(map[string]struct{})
	}

	for m := range strings.FieldsSeq(mode) {
		c.usedModes[m] = struct{}{}
	}

	if mode == "" {
		// Empty mode means unnamed mode is used
		c.usedModes[""] = struct{}{}
	}
}

// shouldStripText only discards empty fragments. Stylesheet whitespace was
// normalized once, before conditional/static processing; every remaining
// whitespace node is significant, including inherited xml:space="preserve".
func (c *compiler) shouldStripText(_ context.Context, text string) bool {
	return text == ""
}

// resolveAsType resolves an "as" attribute sequence type string using
// the current xpath-default-namespace. When the xpath-default-namespace
// is the XSD namespace and the type name is unqualified, prefix it
// with "xs:" so runtime type checks resolve correctly.
func (c *compiler) resolveAsType(_ context.Context, asAttr string) string {
	if asAttr == "" || c.xpathDefaultNS == "" {
		return asAttr
	}

	if c.xpathDefaultNS != lexicon.NamespaceXSD {
		return asAttr
	}
	// Only resolve unqualified type names (no prefix, no Q{}).
	// Strip occurrence indicator for the check.
	typePart := strings.TrimRight(asAttr, "?*+")
	if typePart == "" || strings.ContainsAny(typePart, ":{") {
		return asAttr
	}

	candidate := lexicon.PrefixXS + ":" + typePart
	if xdm.IsKnownXSDType(candidate) {
		suffix := asAttr[len(typePart):]
		return candidate + suffix
	}

	return asAttr
}

// backwardsCompatible reports whether the compiler's current effective version
// selects backwards-compatible processing.
func (c *compiler) backwardsCompatible() bool {
	return isBackwardsCompatible(c.effectiveVersion)
}

// pushElementVersion sets the effective version from a declaration element's own
// version attribute (if present) for the duration of its compilation, returning
// a restore function to defer. Top-level declaration compilers (template, key,
// function, accumulator, attribute-set) must call this before compiling any
// pattern or XPath expression so a local version < 2.0 makes those expressions
// backwards-compatible (XSLT 3.0 §3.10) — the generic instruction path already
// pushes the version, but these direct paths bypass it.
func (c *compiler) pushElementVersion(elem *xdm.Element) func() {
	saved := c.effectiveVersion

	restoreScope := c.pushVariableScopeNode(elem)
	if ver := elementXSLTVersion(elem); ver != "" {
		c.effectiveVersion = ver
	}

	return func() {
		c.effectiveVersion = saved

		restoreScope()
	}
}

// pushStaticVersion forces a non-backwards-compatible effective version for the
// duration of a compile-time static-context evaluation (a static="yes" variable
// or parameter). The static context is NOT subject to backwards-compatible
// processing — consistent with use-when — so its select must not be compat-marked
// even inside a version < 2.0 module. Returns a restore function to defer.
func (c *compiler) pushStaticVersion() func() {
	saved := c.effectiveVersion
	c.effectiveVersion = lexicon.XSLTVersion30

	return func() { c.effectiveVersion = saved }
}

// markCompatExpr records an expression that must evaluate in XPath 1.0
// compatibility mode. Keyed by pointer identity; lazily allocates the set so a
// stylesheet with no backwards-compatible subtree keeps a nil map.
func (c *compiler) markCompatExpr(expr *xpath.Expression) {
	if expr == nil {
		return
	}

	if c.stylesheet.compatExprs == nil {
		c.stylesheet.compatExprs = make(map[*xpath.Expression]struct{})
	}

	c.stylesheet.compatExprs[expr] = struct{}{}
}

// validateEmptyElement checks content after stylesheet preprocessing.
// Whitespace retained by xml:space is content and therefore raises XTSE0260.
func (c *compiler) validateEmptyElement(_ context.Context, elem *xdm.Element, name string) error {
	for child := range xdm.Children(elem) {
		if child.Type() == xdm.ElementNode || isStylesheetTextNode(child) {
			return staticError(errCodeXTSE0260, "%s must be empty", name)
		}
	}

	return nil
}

// hasEffectiveContent returns true if the normalized element has content
// after considering use-when exclusions. Child elements whose use-when evaluates
// to false are not counted as content.
func (c *compiler) hasEffectiveContent(ctx context.Context, elem *xdm.Element) bool {
	for child := range xdm.Children(elem) {
		switch v := child.(type) {
		case *xdm.Element:
			// Check use-when: XSLT elements use "use-when", LREs use "xsl:use-when"
			var uw string
			if v.URI() == lexicon.NamespaceXSLT {
				uw = getAttr(v, xslAttrUseWhen)
			} else {
				uw, _ = v.GetAttributeNS(xslAttrUseWhen, lexicon.NamespaceXSLT)
			}

			if uw != "" {
				include, err := c.evaluateDeclarationUseWhen(ctx, v, uw)
				if err == nil && !include {
					continue // excluded by use-when
				}
			}

			return true
		case *xdm.Text:
			if xdm.CharacterData(v) != "" {
				return true
			}
		}
	}

	return false
}

// setStaticVar sets a static variable value and records its kind
// ("param" or "variable") for XTSE3450 conflict detection.
func (c *compiler) setStaticVar(_ context.Context, name string, value xdm.Sequence) {
	if c.staticVars == nil {
		c.staticVars = make(map[string]xdm.Sequence)
	}

	c.staticVars[name] = value
}

// setStaticVarWithKind enforces XSLT 3.0 section 9.6 at the declaration's
// tree-order position, including nested and sibling imports.
func (c *compiler) setStaticVarWithKind(ctx context.Context, name, kind string, value xdm.Sequence) error {
	previous := c.staticDeclarations[name]
	if err := xpath.Charge(ctx, len(previous)+1); err != nil {
		return err
	}

	_, supplied := c.externalStaticParams[name]
	for _, binding := range previous {
		if binding.scope == c.staticImportScope || lowerStaticScope(c.staticImportScope, binding.scope) {
			continue
		}

		consistent := kind == binding.kind
		if consistent && !(kind == nameParam && supplied) {
			var err error

			consistent, err = staticSequenceIdentical(ctx, value, binding.value)
			if err != nil {
				return err
			}
		}

		if !consistent {
			return staticError(errCodeXTSE3450, "static %s $%s conflicts with a prior declaration at lower import precedence", kind, name)
		}
	}

	if c.staticDeclarations == nil {
		c.staticDeclarations = make(map[string][]staticDeclarationBinding)
	}

	c.staticDeclarations[name] = append(previous, staticDeclarationBinding{scope: c.staticImportScope, kind: kind, value: value})
	c.bindStaticValue(ctx, name, value)

	return nil
}

// checkQNamePrefix validates a QName/EQName and any required prefix binding.
// Returns XTSE0020 for invalid names or XTSE0280 for undeclared prefixes.
func (c *compiler) checkQNamePrefix(_ context.Context, name, context string) error {
	return c.checkQName(name, context, errCodeXTSE0020)
}

func (c *compiler) checkQName(name, context, invalidNameCode string) error {
	if !xmlchar.IsValidQName(name) && !isValidEQName(name) {
		return staticError(invalidNameCode, "invalid name %q on %s", name, context)
	}

	if strings.HasPrefix(name, lexicon.EQNamePrefix) {
		return nil // EQName, no prefix to resolve
	}

	if idx := strings.IndexByte(name, ':'); idx > 0 {
		prefix := name[:idx]
		if _, ok := c.nsBindings[prefix]; !ok {
			return staticError(errCodeXTSE0280, "undeclared namespace prefix %q in %s name %q", prefix, context, name)
		}
	}

	return nil
}

// resolveShadowAttributes processes shadow attributes on an XSLT element.
// A shadow attribute _foo="avt" is evaluated at compile time and replaces
// the corresponding regular foo attribute (XSLT 3.0 §3.5.2).
func (c *compiler) resolveShadowAttributes(ctx context.Context, elem *xdm.Element) error {
	attrs := elem.Attributes()
	for _, attr := range attrs {
		name := attr.LocalName()
		if attr.URI() != "" || !isShadowAttributeName(name) {
			continue
		}

		realName := name[1:]
		avtStr := attr.Value()

		avt, err := c.compileAVT(avtStr, c.nsBindings)
		if err != nil {
			return fmt.Errorf("invalid shadow attribute _%s: %w", realName, err)
		}

		// Evaluate using static variables and XSLT static functions
		// (system-property, function-available, etc. per XSLT 3.0 §3.5.2)
		eval := c.useWhenEvaluator(ctx)

		val, err := avt.evaluateStatic(ctx, eval, nil)
		if err != nil {
			return fmt.Errorf("evaluate shadow attribute _%s: %w", realName, err)
		}

		// Remove the shadow attribute and set the real one.
		// SetAttribute stores verbatim: avt values are plain text that may contain &.
		elem.RemoveAttribute(shadowAttributePrefix + realName)
		_ = elem.SetAttribute(realName, val)
	}

	return nil
}

// resolveSingleShadowAttribute resolves just one shadow attribute (_name) on
// an element, leaving all other shadow attributes intact.
func (c *compiler) resolveSingleShadowAttribute(ctx context.Context, elem *xdm.Element, name string) error {
	shadowName := shadowAttributePrefix + name

	avtStr, hasShadow := elem.GetAttribute(shadowName)
	if !hasShadow {
		return nil
	}

	avt, err := c.compileAVT(avtStr, c.nsBindings)
	if err != nil {
		return fmt.Errorf("invalid shadow attribute _%s: %w", name, err)
	}

	eval := c.useWhenEvaluator(ctx)

	val, err := avt.evaluateStatic(ctx, eval, nil)
	if err != nil {
		return fmt.Errorf("evaluate shadow attribute _%s: %w", name, err)
	}

	elem.RemoveAttribute(shadowName)
	_ = elem.SetAttribute(name, val)

	return nil
}

// staticEvaluator returns an Evaluator suitable for evaluating static
// XPath expressions at compile time (static="yes" params/variables). It
// provides fn:transform and other XSLT static functions so that compile-time
// evaluation can invoke dynamic transforms (used by use-when patterns).
func (c *compiler) staticEvaluator(ctx context.Context) xpath.Evaluator {
	fns := c.useWhenFunctions()
	fns[fnNameTransform] = &xsltFunc{min: 1, max: 1, fn: c.staticFnTransform, name: fnNameTransform, signature: xpath.HostBuiltin(xpathProfile31, fnNameTransform)}

	eval := c.useWhenEvaluator(ctx).Functions(fns, c.staticFunctionsNS(ctx, fns))
	if c.parseOptions != nil {
		eval = eval.ParseOptions(*c.parseOptions)
	}

	ns := make(map[string]string, len(c.nsBindings)+1)
	maps.Copy(ns, c.nsBindings)

	ns[""] = c.xpathDefaultNS

	if len(ns) > 0 {
		eval = eval.Namespaces(ns)
	}

	if c.baseURI != "" {
		eval = eval.BaseURI(c.baseURI)
	}

	return eval
}

// staticFnTransform implements fn:transform for compile-time evaluation of
// static variables. It compiles and executes the referenced stylesheet in a
// fresh transform context.
func (c *compiler) staticFnTransform(ctx context.Context, args []xdm.Sequence) (xdm.Sequence, error) {
	// Create a temporary execContext with the compiler's base URI so that
	// relative stylesheet-location paths resolve correctly. The compile-time
	// URIResolver is propagated so fn:transform stylesheet-location loading is
	// permitted at compile time exactly when the compiler opts in (it is
	// default-deny without a resolver). Package loading uses the configured
	// package resolver. The compiler's MaxResourceBytes cap is
	// seeded on both the temp Stylesheet (consulted by nested compiles via
	// newNestedCompiler) and the transformConfig (consulted by runtime reads)
	// so Compiler.MaxResourceBytes governs static-variable transform() loads.
	ec := &execContext{
		stylesheet:          &Stylesheet{baseURI: c.baseURI, uriResolver: c.resolver, packageResolver: c.packageResolver, maxResourceBytes: c.maxResourceBytes, parseOptions: c.parseOptions, schema: c.stylesheet.schema, schemaImportsEnabled: c.stylesheet.schemaImportsEnabled, streaming: c.stylesheet.streaming},
		resultDoc:           xdm.NewDefaultDocument(),
		globalVars:          make(map[string]xdm.Sequence),
		outputStack:         []*outputFrame{{doc: xdm.NewDefaultDocument(), current: xdm.NewDefaultDocument()}},
		keyTables:           make(map[string]*keyTable),
		docCache:            make(map[string]*xdm.Document),
		collectionCache:     make(map[string]xdm.Sequence),
		uriCollectionCache:  make(map[string][]string),
		functionResultCache: make(map[string]xdm.Sequence),
		accumulatorState:    make(map[string]xdm.Sequence),
		resultDocuments:     make(map[string]*xdm.Document),
		usedResultURIs:      make(map[string]struct{}),
		transformConfig:     &transformConfig{maxResourceBytes: c.maxResourceBytes, parseOptions: c.parseOptions},
	}
	ec.setCurrentTemplate(nil)

	return ec.fnTransform(ctx, args)
}

func (c *compiler) useWhenFunctions() map[string]xpath.Function {
	processor := c.stylesheet.processorLanguage()

	return map[string]xpath.Function{
		fnNameFunctionAvailable: newIntrospectionFunc(fnNameFunctionAvailable, func(ctx context.Context, args []xdm.Sequence) (xdm.Sequence, error) {
			return useWhenFunctionAvailable(ctx, args, processor)
		}),
		funcSystemProperty: newIntrospectionFunc(funcSystemProperty, func(ctx context.Context, args []xdm.Sequence) (xdm.Sequence, error) {
			return introspectionSystemProperty(ctx, args, c.stylesheet)
		}),
		fnNameTypeAvailable: newIntrospectionFunc(fnNameTypeAvailable, func(ctx context.Context, args []xdm.Sequence) (xdm.Sequence, error) {
			return introspectionTypeAvailable(ctx, args, processor, c.schemaDeclsForValidation())
		}),
		fnNameElementAvailable: newIntrospectionFunc(fnNameElementAvailable, func(ctx context.Context, args []xdm.Sequence) (xdm.Sequence, error) {
			return introspectionElementAvailable(ctx, args, c.stylesheet)
		}),
		funcAvailableSystemProperties: &xsltFunc{min: 0, max: 0, fn: fnAvailableSystemProperties, name: funcAvailableSystemProperties},
	}
}

func (c *compiler) useWhenEvaluator(ctx context.Context) xpath.Evaluator {
	fns := c.useWhenFunctions()

	eval := xpath.NewEvaluator(xpath.EvalXSLTMapConstructor).TraceWriter(io.Discard).Functions(fns, c.staticFunctionsNS(ctx, fns))
	if c.parseOptions != nil {
		eval = eval.ParseOptions(*c.parseOptions)
	}

	if declarations := c.schemaDeclsForValidation(); declarations != nil {
		eval = eval.SchemaDeclarations(declarations)
	}

	if len(c.nsBindings) > 0 || c.xpathDefaultNS != "" {
		ns := make(map[string]string, len(c.nsBindings)+1)
		maps.Copy(ns, c.nsBindings)

		if c.xpathDefaultNS != "" {
			ns[""] = c.xpathDefaultNS
		}

		eval = eval.Namespaces(ns)
	}

	if len(c.staticVars) > 0 {
		eval = eval.Variables(c.staticVars)
	}

	if c.baseURI != "" {
		eval = eval.BaseURI(ensureFileURI(c.baseURI))
	}
	// XSLT 2.0 use-when has no available documents (section 3.12).
	// The 3.0 static context may access explicitly resolved resources.
	if c.resolver != nil && c.stylesheet.processorLanguage() >= processorXSLT30 {
		eval = eval.URIResolver(resourceURIResolver{c.resolver})
	}
	// Honor the compiler's per-resource read cap on compile-time doc() /
	// doc-available() (and any other bounded XPath built-in) so a root use-when
	// probing a resource obeys Compiler.MaxResourceBytes, matching the runtime
	// evaluator. resolveResourceLimit maps the xslt 0-means-default convention
	// onto the concrete xpath limit.
	eval = eval.MaxResourceBytes(resolveResourceLimit(c.maxResourceBytes))

	return eval
}

// xpathNamespaces keeps the XML default separate from XPath's element/type default.
func (c *compiler) xpathNamespaces(ns map[string]string) map[string]string {
	bound := map[string]string{lexicon.PrefixXML: lexicon.NamespaceXML}

	for prefix, uri := range ns {
		if prefix != "" {
			bound[prefix] = uri
		}
	}

	if c.hasXPathDefaultNS {
		bound[""] = c.xpathDefaultNS
	}

	return bound
}

func (c *compiler) expressionNamespaces(ns map[string]string) (map[string]string, string) {
	for node := c.variableScopeNode; node != nil; node = node.Parent() {
		element, ok := node.(*xdm.Element)
		if !ok {
			continue
		}

		ns = inScopeNamespaces(element)

		bound := make(map[string]string, len(ns)+1)
		for prefix, uri := range ns {
			if prefix != "" {
				bound[prefix] = uri
			}
		}

		if namespace, present := c.declarationDefaultNamespace(element); present {
			bound[""] = namespace
		}

		return bound, ns[""]
	}

	return c.xpathNamespaces(ns), ns[""]
}

// compileXPath compiles an XPath expression with the supplied namespace bindings.
func (c *compiler) compileXPath(expr string, ns map[string]string) (*xpath.Expression, error) {
	const (
		errCodeXTSE3075 = "XTSE3075"
	)

	version := c.stylesheet.xpathVersion()
	if err := xpath.Charge(c.invocation, len(ns)); err != nil {
		return nil, err
	}

	bound, xmlDefault := c.expressionNamespaces(ns)

	compiled, err := xpath.NewCompiler().Context(c.invocation).Language(version, bound).HostFunctions(c.hostFunctionAvailable).Compile(expr)
	if err != nil {
		return c.xpathCompilationError(expr, version, err)
	}

	compiled = compiled.BindNamespaceContext(bound, xmlDefault)

	collation, err := c.declarationDefaultCollation(c.variableScopeNode)
	if err != nil {
		return nil, err
	}

	compiled = compiled.BindDefaultCollation(collation)

	refs := compiled.StaticReferences(bound)
	for _, name := range refs.FreeVariables {
		if xpath.VariableKey(name, bound) == xdm.ClarkName(lexicon.NamespaceXSLT, nameOriginal) {
			if c.originalVariableVisibility == visAbstract {
				return nil, staticError(errCodeXTSE3075, "abstract variable has no xsl:original value")
			}

			if c.originalVariableVisibility == "" {
				return nil, staticError(lexicon.ErrXPST0008, "xsl:original is outside an overriding variable or parameter")
			}
		}
	}

	if err := c.recordVariableReferences(refs.FreeVariables, bound, c.variableScopeNode, false); err != nil {
		return nil, err
	}

	// XSLT backwards-compatible processing: an expression compiled under an
	// effective version < 2.0 is evaluated in XPath 1.0 compatibility mode. Record
	// it by pointer identity so evalXPath can select the compat evaluator.
	if c.backwardsCompatible() {
		c.markCompatExpr(compiled)
	}

	if c.stylesheet.processorLanguage() >= processorXSLT20 || !c.backwardsCompatible() && !c.forwardsCompatible(c.effectiveVersion) {
		if err := compiled.ValidateWithSchema(bound, c.schemaDeclsForValidation()); err != nil {
			return nil, err
		}

		for _, function := range refs.FunctionNames {
			// XSLT backwards compatibility only defers unavailable functions in
			// namespaces other than the standard function namespace (§3.9.1).
			if !c.backwardsCompatible() || function.URI == xpath.NSFn {
				c.pendingFunctionCalls = append(c.pendingFunctionCalls, function)
			}
		}
	}

	return compiled, nil
}

func (c *compiler) xpathCompilationError(expr string, version int, err error) (*xpath.Expression, error) {
	if failure := preserveControlFailure(c.invocation, err); failure != nil {
		return nil, failure
	}

	if c.stylesheet.processorLanguage() == processorXSLT10 && c.forwardsCompatible(c.effectiveVersion) {
		return xpath.DeferredExpression(err, version), nil
	}

	code := lexicon.ErrXPST0003
	if detail, ok := errors.AsType[*xdm.Error](err); ok {
		code = detail.Code
	}

	return nil, staticErrorCause(code, err, "invalid XPath %q: %v", expr, err)
}

func (c *compiler) readPackageMetadata(root *xdm.Element, localName string) error {
	if localName == namePackage {
		c.stylesheet.packageName = getAttr(root, xslAttrName)

		c.stylesheet.packageVersion = getAttr(root, namePackageVersion)
		if _, present := root.GetAttribute(namePackageVersion); !present {
			c.stylesheet.packageVersion = defaultPackageVersion
		}

		c.stylesheet.isPackage = true
		c.stylesheet.declaredModes = true // default for xsl:package

		if dm := getAttr(root, nameDeclaredModes); dm != "" {
			if v, ok := parseXSDBool(dm); ok {
				c.stylesheet.declaredModes = v
			}
		}
	} else {
		// package-version is only allowed on xsl:package, not xsl:stylesheet/xsl:transform.
		// In forwards-compatible mode (version > 3.0), unknown attributes are silently ignored.
		ver := getAttr(root, xslAttrVersion)
		if _, present := root.GetAttribute(namePackageVersion); present && !isForwardsCompatible(ver) {
			return staticError(errCodeXTSE0090,
				"attribute package-version is not allowed on xsl:%s", localName)
		}
	}

	return nil
}

func (c *compiler) applyPreparedConfig(cfg *compileConfig) {
	if cfg != nil {
		c.stylesheet.processorVersion = cfg.processorVersion
		c.checkStreamability = cfg.checkStreamability

		c.stylesheet.streaming = cfg.streaming && cfg.processorVersion == processorXSLT30
		if cfg.processorVersion >= processorXSLT20 {
			c.stylesheet.schema = cfg.schema
			c.stylesheet.schemaAware = cfg.schema != nil || cfg.schemaImports
			c.stylesheet.schemaImportsEnabled = cfg.schemaImports
		}

		c.baseURI = cfg.baseURI
		c.moduleKey = uripath.EscapeResourceReference(cfg.baseURI)
		c.resolver = cfg.resolver
		c.packageResolver = cfg.packageResolver
		c.externalStaticParams = cfg.staticParams

		c.maxResourceBytes = cfg.maxResourceBytes

		c.parseOptions = cfg.parseOptions
	}

	if c.moduleKey == "" {
		c.moduleKey = "<main>"
	}
}

// configureRootContext interprets root settings after shadow expansion.
func (c *compiler) configureRootContext(ctx context.Context, root *xdm.Element) error {
	// Read default-validation from stylesheet root (XSLT 3.0).
	// Per §3.6, the default value is "strip".
	if dv := getAttr(root, nameDefaultValidation); dv != "" {
		c.stylesheet.defaultValidation = c.validationMode(dv)
	} else if c.stylesheet.defaultValidation == "" {
		c.stylesheet.defaultValidation = validationStrip
	}

	if ita := getAttr(root, nameInputTypeAnnotations); ita != "" {
		c.stylesheet.inputTypeAnnotations = ita
	}

	// Read xpath-default-namespace from stylesheet root. Presence (even an
	// empty value) governs unprefixed pattern names; absence leaves the
	// inherited/default behavior untouched.
	if xdn, ok := root.GetAttribute(nameXPathDefaultNamespace); ok {
		c.xpathDefaultNS = xdn
		c.hasXPathDefaultNS = true
	}

	collation, err := c.declarationDefaultCollation(root)
	if err != nil {
		return err
	}

	c.defaultCollation = collation
	c.stylesheet.defaultCollation = collation

	// Read expand-text from stylesheet root (XSLT 3.0, using GetAttribute to catch empty values)
	if et, hasET := root.GetAttribute(nameExpandText); hasET {
		if v, ok := parseXSDBool(et); ok {
			c.expandText = v
		} else {
			return staticError(errCodeXTSE0020, "%q is not a valid value for xsl:stylesheet/@expand-text", et)
		}
	}

	defaultMode, err := defaultModeForElement(ctx, root)
	if err != nil {
		return err
	}

	c.stylesheet.defaultMode = defaultMode

	return nil
}

// declarationDefaultCollation uses lexical ancestors, independently of the
// currently compiled module or the eventual caller's dynamic context.
func (c *compiler) declarationDefaultCollation(node xdm.Node) (string, error) {
	if node == nil {
		return lexicon.CollationCodepoint, nil
	}

	if uri, cached := c.defaultCollationByNode[node]; cached {
		return uri, nil
	}

	if err := xpath.Charge(c.invocation, 1); err != nil {
		return "", err
	}

	uri, err := c.uncachedDefaultCollation(node)
	if err != nil {
		return "", err
	}

	if c.defaultCollationByNode == nil {
		c.defaultCollationByNode = make(map[xdm.Node]string)
	}

	c.defaultCollationByNode[node] = uri

	return uri, nil
}

func (c *compiler) uncachedDefaultCollation(node xdm.Node) (string, error) {
	if element, ok := node.(*xdm.Element); ok {
		if value, present := standardAttribute(element, nameDefaultCollation); present {
			uri := resolveDefaultCollation(value, stylesheetBaseURI(element, c.baseURI, c.moduleRoot))
			if uri == "" {
				return "", staticError(errCodeXTSE0125, "no recognized collation URI in default-collation %q", value)
			}

			return uri, nil
		}

		if element == c.moduleRoot {
			return lexicon.CollationCodepoint, nil
		}
	}

	return c.declarationDefaultCollation(node.Parent())
}

func (c *compiler) readRootVersion(ctx context.Context, root *xdm.Element, localName string) error {
	// A _version shadow attribute takes precedence over a literal version
	// attribute (XSLT 3.0 §3.5.2). Resolve it up front so the effective version —
	// which governs whether backwards-compatible processing applies — reflects the
	// computed value (e.g. _version="{system-property('xsl:version')}" yields 3.0,
	// disabling BC even when version="1.0" is also present).
	if _, hasShadow := root.GetAttribute(shadowAttrVersion); hasShadow {
		if err := c.resolveSingleShadowAttribute(ctx, root, xslAttrVersion); err != nil {
			return err
		}
	}
	// Read version — required on xsl:stylesheet and xsl:transform (XTSE0010).
	// Allow _version shadow attribute (resolved above) to satisfy the check.
	c.stylesheet.version = getAttr(root, xslAttrVersion)
	if err := compilePreparedVersion(c, root, localName); err != nil {
		return err
	}

	c.effectiveVersion = c.stylesheet.version

	// Validate attributes on root element now that effectiveVersion is known.
	if err := c.validateXSLTAttrs(ctx, root, attributeNames(xslAttrVersion, lexicon.AttrID, nameDefaultMode, nameDefaultValidation, nameInputTypeAnnotations, nameDefaultCollation, xslAttrUseWhen, xslAttrName, namePackageVersion, nameDeclaredModes)); err != nil {
		return err
	}

	return nil
}

func (c *compiler) readResultNamespacePolicy(root *xdm.Element) error {
	excludes, err := c.elementResultExcludes(root)
	if err != nil {
		return err
	}

	c.localExcludes = excludes
	c.setInstructionExtensionURIs(root)

	return nil
}

// completeTopLevelDeclarations runs checks that depend on finalized import
// precedence before sorting templates or validating cross-component references.
func (c *compiler) completeTopLevelDeclarations(ctx context.Context, root *xdm.Element, cfg *compileConfig) error {
	if err := c.finalizeGlobalDeclarations(ctx); err != nil {
		return err
	}

	for name, tmpl := range c.stylesheet.namedTemplates {
		if tmpl.conflictDuplicate {
			return staticError(errCodeXTSE0660, "duplicate template name %q at the effective import precedence", name)
		}
	}

	// XTSE0810: check for conflicting namespace-alias declarations
	// (same stylesheet URI, same import precedence, different result URIs)
	// unless a higher-precedence alias overrides. This runs after all
	// imports/includes are processed so import precedences are finalized.
	if err := c.checkConflictingNamespaceAliases(ctx); err != nil {
		return err
	}

	// XTSE0270: check for conflicting strip-space/preserve-space at same precedence
	if err := c.checkSpaceConflicts(ctx); err != nil {
		return err
	}

	// Process xsl:expose declarations for packages (after all components are compiled)
	if err := c.processExpose(ctx, root); err != nil {
		return err
	}

	// XTSE1290: check deferred decimal-format conflicts after all imports
	for _, properties := range c.decimalFormatProperties {
		for _, property := range properties {
			if property.conflict {
				return staticError(errCodeXTSE1290, "conflicting xsl:decimal-format declarations")
			}
		}
	}

	// XTSE1300: validate decimal format character uniqueness after all declarations
	for _, df := range c.stylesheet.decimalFormats {
		if err := checkDecimalFormatCharConflicts(df); err != nil {
			return err
		}
	}

	// XTSE0545: check deferred mode property conflicts after all imports
	if err := compilePreparedModeDefs(c); err != nil {
		return err
	}

	if err := c.stylesheet.checkAccumulatorDeclarations(); err != nil {
		return err
	}

	// XTSE3080: check that no abstract components remain unimplemented.
	// Only check for the top-level stylesheet, not sub-packages (which
	// may intentionally pass abstract components through).
	if !cfg.isSubPackage {
		if err := c.checkAbstractComponents(ctx); err != nil {
			return err
		}
	}

	return nil
}

func (c *compiler) recordStylesheetSource(doc *xdm.Document) {
	c.stylesheet.sourceDoc = doc
	c.stylesheet.baseURI = c.baseURI

	// Store the main module document in moduleDocs for document("") resolution.
	if c.stylesheet.moduleDocs == nil {
		c.stylesheet.moduleDocs = make(map[string]*xdm.Document)
	}

	if c.baseURI != "" {
		c.stylesheet.moduleDocs[c.baseURI] = doc
	}
}

func (c *compiler) validateTemplateReferences() error {
	for _, call := range c.pendingTemplateCalls {
		if call.Name == xdm.ClarkName(lexicon.NamespaceXSLT, nameOriginal) {
			continue // Bound by the overriding component at execution.
		}

		target := c.stylesheet.namedTemplates[call.Name]
		// An accepted private component is visible inside the accepting package;
		// private limits re-export, while hidden removes the binding.
		if (target == nil || target.Visibility == visHidden) && !call.LegacyForwards {
			return staticError(errCodeXTSE0650, "xsl:call-template references unavailable template %q", call.Name)
		}
	}

	return nil
}

func (c *compiler) validateDeferredReferences(ctx context.Context) error {
	if err := c.validateVariableReferences(ctx); err != nil {
		return err
	}

	if err := c.validateTemplateReferences(); err != nil {
		return err
	}

	if err := c.stylesheet.validateAccumulatorNames(c.pendingAccumulatorNames, c.checkStreamability); err != nil {
		return err
	}

	if !c.checkStreamability {
		c.stylesheet.accumulatorRefs = c.pendingAccumulatorNames
	}

	for _, source := range c.pendingMergeSources {
		if err := source.validateAccumulators(c.stylesheet, c.checkStreamability); err != nil {
			return err
		}
	}

	for _, call := range c.pendingFunctionCalls {
		if !c.staticFunctionAvailable(ctx, call.URI, call.Name, call.Arity) {
			return staticError(lexicon.ErrXPST0017, "unknown function Q{%s}%s#%d", call.URI, call.Name, call.Arity)
		}
	}

	// Validate deferred pattern function calls now that all xsl:function
	// declarations have been processed.
	for _, pv := range c.pendingPatternValidations {
		if err := c.validatePatternFunctions(ctx, pv.pattern, pv.source); err != nil {
			return err
		}
	}

	// XTSE0680: when xsl:call-template passes a non-tunnel parameter that
	// the target template declares as tunnel="yes" (or vice versa), that is
	// a static error.
	if err := checkCallTemplateTunnelMismatch(c.stylesheet); err != nil {
		return err
	}

	if err := c.checkCharacterMapRefs(ctx); err != nil {
		return err
	}

	// XTSE0720: detect cyclic use-attribute-sets references.
	if err := checkAttributeSetCycles(c.stylesheet); err != nil {
		return err
	}

	// XTSE0730: streamable attribute set must only reference other streamable sets.
	if err := checkAttributeSetStreamable(c.stylesheet); err != nil {
		return err
	}

	// XTSE0710: only locally declared or accepted attribute sets are in this
	// scope. Hidden sets remain available to their declaring package's code.
	for _, ref := range c.usedAttrSetRefs {
		if c.stylesheet.attributeSets[ref] == nil {
			return staticError(errCodeXTSE0710, "use-attribute-sets references undeclared attribute-set %q", ref)
		}
	}

	// XTSE3085: when declared-modes is true (default for xsl:package),
	// all modes used in templates or xsl:apply-templates must be explicitly
	// declared via xsl:mode.
	if c.stylesheet.declaredModes {
		if err := checkDeclaredModes(c.stylesheet, c.usedModes); err != nil {
			return err
		}
	}

	// XTSE3105: for modes with typed="strict", check that match pattern
	// element names are declared in the imported schemas.
	if err := checkTypedModePatterns(ctx, c.stylesheet); err != nil {
		return err
	}

	return nil
}

func (c *compiler) staticFunctionAvailable(ctx context.Context, uri, name string, arity int) bool {
	qualified := xpath.QualifiedName{URI: uri, Name: name}
	if c.stylesheet.functions[funcKey{Name: qualified, Arity: arity}] != nil {
		return true
	}

	if function := xpath.FunctionsFromContext(ctx)[qualified]; function != nil {
		return arity >= function.MinArity() && (function.MaxArity() < 0 || arity <= function.MaxArity())
	}

	if uri == lexicon.NamespaceXSLT && name == nameOriginal {
		return true // The overriding component supplies the original function.
	}

	if c.hostFunctionAvailable(uri, name, arity) {
		return true
	}

	return xpath.StandardFunctionAcceptsArity(uri, name, arity)
}

func (c *compiler) hostFunctionAvailable(uri, name string, arity int) bool {
	if c.stylesheet.processorLanguage() >= processorXSLT20 && c.backwardsCompatible() && uri != xpath.NSFn {
		return true // Every unavailable foreign name/arity has the BC error binding.
	}

	key := funcKey{Name: xpath.QualifiedName{URI: uri, Name: name}, Arity: arity}
	if _, declared := c.localFunctionNames[key]; declared || c.stylesheet.functions[key] != nil {
		return true
	}

	if function := xpath.FunctionsFromContext(c.invocation)[key.Name]; function != nil {
		return arity >= function.MinArity() && (function.MaxArity() < 0 || arity <= function.MaxArity())
	}

	if xpath.SchemaConstructorAvailable(c.schemaDeclsForValidation(), uri, name, arity) {
		return true
	}

	if key.Name == legacyNodeSetName() && c.stylesheet.legacyExtensions && c.stylesheet.processorLanguage() >= processorXSLT20 {
		return arity == 1
	}

	return uri == lexicon.NamespaceFn && xsltFunctionAcceptsVersionArity(c.stylesheet.processorLanguage(), name, arity) &&
		(c.stylesheet.processorLanguage() >= processorXSLT30 || !xslt30Function(name))
}

func (c *compiler) finalizeCompiledStylesheet() {
	// Preserve compiler configuration so fn:transform nested compiles
	// behave consistently with top-level compilation.
	if c.packageResolver != nil {
		c.stylesheet.packageResolver = c.packageResolver
	}

	if c.resolver != nil {
		c.stylesheet.uriResolver = c.resolver
	}

	c.stylesheet.maxResourceBytes = c.maxResourceBytes

	c.stylesheet.parseOptions = c.parseOptions

	// Topologically sort accumulators so dependencies are evaluated first.
	sortAccumulatorOrder(c.stylesheet)

	finalizeOutput10(c.stylesheet)
}

// checkAbstractComponents checks that no abstract components remain
// unimplemented in the final compiled stylesheet. XTSE3080.
func (c *compiler) checkAbstractComponents(_ context.Context) error {
	for name, tmpl := range c.stylesheet.namedTemplates {
		if tmpl.Visibility == visAbstract {
			return staticError(errCodeXTSE3080,
				"abstract template %q has no implementation", name)
		}
	}

	for fk, fn := range c.stylesheet.functions {
		if fn.Visibility == visAbstract {
			return staticError(errCodeXTSE3080,
				"abstract function %s#%d has no implementation",
				fmt.Sprintf("{%s}%s", fk.Name.URI, fk.Name.Name), fk.Arity)
		}
	}

	for _, v := range c.stylesheet.globalVars {
		if v.Visibility == visAbstract {
			return staticError(errCodeXTSE3080, "abstract variable %q has no implementation", v.Name)
		}
	}

	for name, attrs := range c.stylesheet.attributeSets {
		if attrs.Visibility == visAbstract {
			return staticError(errCodeXTSE3080, "abstract attribute-set %q has no implementation", name)
		}
	}

	return nil
}

// elementXSLTVersion returns the XSLT version declared on an element: the
// unqualified version attribute on an XSLT-namespace element, or the xsl:version
// attribute on a literal result element. On an LRE an unqualified version is an
// ordinary literal result attribute (copied to the output), NOT an XSLT version,
// so it must not affect the effective version.
func elementXSLTVersion(elem *xdm.Element) string {
	value, _ := elementXSLTVersionAttribute(elem)

	return value
}

func elementXSLTVersionAttribute(elem *xdm.Element) (string, bool) {
	if elem.URI() == lexicon.NamespaceXSLT {
		if elem.LocalName() == nameOutput || elem.LocalName() == lexicon.XSLTElementResultDocument {
			return "", false // These select serialization, not the XSLT language.
		}

		return elem.GetAttribute(xslAttrVersion)
	}

	return elem.GetAttributeNS(xslAttrVersion, lexicon.NamespaceXSLT)
}

func isShadowAttributeName(name string) bool {
	return len(name) > 1 && name[0] == '_' && name[1] != '_' && name[1:] != lexicon.PrefixXMLNS
}

func (c *compiler) staticFunctionsNS(ctx context.Context, fns map[string]xpath.Function) map[xpath.QualifiedName]xpath.Function {
	namespaced := make(map[xpath.QualifiedName]xpath.Function, len(fns))
	for name, function := range fns {
		namespaced[xpath.QualifiedName{URI: xpath.NSFn, Name: name}] = function
	}

	c.stylesheet.addLegacyNodeSet(ctx, namespaced)

	return namespaced
}

// isForwardsCompatible returns true if the version string indicates
// forwards-compatible mode (version > 3.0).
func isForwardsCompatible(ver string) bool {
	comparison, valid := compareLanguageVersion(ver, xsltMajorVersion3)
	return valid && comparison > 0
}

// resolveDefaultCollation takes a space-separated list of collation URIs
// (as specified by XSLT's default-collation attribute) and returns the first
// URI that is supported by the XPath engine.  Returns "" if none is supported.
func resolveDefaultCollation(list, baseURI string) string {
	for _, reference := range strings.FieldsFunc(list, xmlchar.IsSpace) {
		uri := resolveAgainstBaseURI(reference, baseURI)
		if xpath.IsCollationSupported(uri) {
			return uri
		}
	}

	return ""
}

func standardAttribute(element *xdm.Element, name string) (string, bool) {
	if element.URI() == lexicon.NamespaceXSLT {
		return element.GetAttribute(name)
	}

	return element.GetAttributeNS(name, lexicon.NamespaceXSLT)
}

// Resolve xml:base as a URI reference. A directory result stays a directory;
// appending the old module filename would change the XPath static base URI.
func resolveRootXMLBase(baseURI, xmlBase string) string {
	return foldXMLBases(baseURI, []string{xmlBase})
}

// isXSDecimal returns true if s is a valid xs:decimal lexical form:
// optional sign, digits, optional dot followed by digits. No exponent.
func isXSDecimal(s string) bool {
	s = strings.Trim(s, lexicon.XMLWhitespace)
	if s == "" {
		return false
	}

	i := 0
	if s[i] == '+' || s[i] == '-' {
		i++
	}

	if i >= len(s) {
		return false
	}

	hasDigit := false
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		hasDigit = true
		i++
	}

	if i < len(s) && s[i] == '.' {
		i++
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			hasDigit = true
			i++
		}
	}

	return hasDigit && i == len(s)
}

func compilePreparedVersion(c *compiler, root *xdm.Element, localName string) error {
	if _, present := root.GetAttribute(xslAttrVersion); !present {
		if _, hasShadow := root.GetAttribute(shadowAttrVersion); !hasShadow {
			return staticError(errCodeXTSE0010, "xsl:%s requires a version attribute", localName)
		}

		c.stylesheet.version = lexicon.XSLTVersion30 // placeholder until shadow resolution
	} else if !isXSDecimal(c.stylesheet.version) {
		// XTSE0110: version must be a valid xs:decimal value
		return staticError(errCodeXTSE0110,
			"xsl:%s version attribute %q is not a valid xs:decimal", localName, c.stylesheet.version)
	}

	return nil
}

func isReservedNamespace(uri string) bool {
	return reservedNamespaceForProcessor(uri, processorXSLT30)
}

func reservedNamespaceForProcessor(uri string, processor int) bool {
	switch uri {
	case lexicon.NamespaceXSLT, lexicon.NamespaceXSD, lexicon.NamespaceXSI,
		lexicon.NamespaceFn, lexicon.NamespaceXML:
		return true
	case lexicon.NamespaceMath, lexicon.NamespaceMap, lexicon.NamespaceArray,
		lexicon.NamespaceErr, lexicon.NamespaceXMLNS:
		return processor >= processorXSLT30
	}

	return false
}

func compilePreparedModeDefs(c *compiler) error {
	for name, md := range c.stylesheet.modeDefs {
		// Package overrides are registered in the used package's rule list.
		// The local list may only hold ordinary rules for locally defined modes.
		if md.OwnerPackage != nil && len(c.stylesheet.modeTemplates[name]) != 0 {
			return staticError(errCodeXTSE3050, "local template rules cannot extend accepted mode %q outside xsl:override", name)
		}

		if md.conflictOnNoMatch {
			return staticError(errCodeXTSE0545, "conflicting on-no-match values for mode %q", name)
		}

		if md.conflictTyped {
			return staticError(errCodeXTSE0545, "conflicting typed values for mode %q", name)
		}

		if md.conflictStreamable {
			return staticError(errCodeXTSE0545, "conflicting streamable values for mode %q", name)
		}

		if md.conflictVisibility {
			return staticError(errCodeXTSE0545, "conflicting visibility values for mode %q", name)
		}

		if md.conflictOnMultiple {
			return staticError(errCodeXTSE0545, "conflicting on-multiple-match values for mode %q", name)
		}

		if md.WarnNoMatch.conflict {
			return staticError(errCodeXTSE0545, "conflicting warning-on-no-match values for mode %q", name)
		}

		if md.WarnMultipleMatch.conflict {
			return staticError(errCodeXTSE0545, "conflicting warning-on-multiple-match values for mode %q", name)
		}

		if md.conflictAccumulator {
			return staticError(errCodeXTSE0545, "conflicting use-accumulators values for mode %q", name)
		}
	}

	return nil
}

// checkDeclaredModes verifies that all modes referenced in the stylesheet
// (on xsl:template and xsl:apply-templates) are declared via xsl:mode when
// declared-modes is true (XTSE3085). The usedModes set is populated during
// compilation from both template mode attributes and apply-templates mode
// attributes.
func checkDeclaredModes(ss *Stylesheet, usedModes map[string]struct{}) error {
	for mode := range usedModes {
		if mode == modeCurrent || mode == modeAll {
			continue
		}
		// The unnamed mode ("", lexicon.ModeDefault, "#unnamed") must also be declared
		// when declared-modes is in effect.
		if mode == "" || mode == modeDefault || mode == modeUnnamed {
			// Check if unnamed mode is declared. It can be declared as "",
			// lexicon.ModeDefault, or "#unnamed" in modeDefs.
			if ss.modeDefs != nil {
				if _, ok := ss.modeDefs[""]; ok {
					continue
				}

				if _, ok := ss.modeDefs[modeDefault]; ok {
					continue
				}

				if _, ok := ss.modeDefs[modeUnnamed]; ok {
					continue
				}
			}

			displayName := mode
			if displayName == "" {
				displayName = modeUnnamed
			}

			return staticError(errCodeXTSE3085, "mode %q is used but not declared (declared-modes is in effect)", displayName)
		}

		if _, ok := ss.modeDefs[mode]; !ok {
			return staticError(errCodeXTSE3085, "mode %q is used but not declared (declared-modes is in effect)", mode)
		}
	}

	return nil
}

// checkCharacterMapRefs reports unresolved declarations and checks dependencies
// after every stylesheet module has contributed its import precedence.
func (c *compiler) checkCharacterMapRefs(ctx context.Context) error {
	for name, declaration := range c.characterMapDeclarations {
		if declaration.conflict {
			return staticError(errCodeXTSE1580, "duplicate character-map declaration %q", name)
		}
	}

	ss := c.stylesheet
	for _, cm := range ss.characterMaps {
		if err := checkCharacterMapUses(ctx, ss.characterMaps, cm.Name, cm.UseCharacterMaps); err != nil {
			return err
		}
	}

	for _, cm := range c.shadowedCharacterMaps {
		if err := checkCharacterMapUses(ctx, ss.characterMaps, cm.name, cm.uses); err != nil {
			return err
		}
	}

	if err := checkCharacterMapCycles(ctx, ss.characterMaps); err != nil {
		return err
	}

	for _, outDef := range ss.outputs {
		for _, ref := range outDef.UseCharacterMaps {
			if err := xpath.Charge(ctx, 1); err != nil {
				return err
			}

			if _, ok := ss.characterMaps[ref]; !ok {
				return staticError(errCodeXTSE1590,
					"xsl:output references undefined character map %q", ref)
			}
		}
	}

	return nil
}

func checkCharacterMapUses(ctx context.Context, definitions map[string]*characterMapDef, name string, uses []string) error {
	if err := xpath.Charge(ctx, 1); err != nil {
		return err
	}

	for _, ref := range uses {
		if err := xpath.Charge(ctx, 1); err != nil {
			return err
		}

		if _, ok := definitions[ref]; !ok {
			return staticError(errCodeXTSE1590, "character map %q references undefined character map %q", name, ref)
		}
	}

	return nil
}

// checkCharacterMapCycles visits each declaration's dependencies once. A
// reference to an active declaration closes a cycle (XTSE1600).
func checkCharacterMapCycles(ctx context.Context, definitions map[string]*characterMapDef) error {
	type visitState uint8

	const (
		active visitState = iota + 1
		done
	)

	states := make(map[string]visitState, len(definitions))

	var visit func(string) error

	visit = func(name string) error {
		if err := xpath.Charge(ctx, 1); err != nil {
			return err
		}

		switch states[name] {
		case active:
			return staticError(errCodeXTSE1600, "circular reference in character-map %q", name)
		case done:
			return nil
		}

		states[name] = active
		for _, ref := range definitions[name].UseCharacterMaps {
			if err := visit(ref); err != nil {
				return err
			}
		}

		states[name] = done

		return nil
	}

	for name := range definitions {
		if err := visit(name); err != nil {
			return err
		}
	}

	return nil
}

// checkCallTemplateTunnelMismatch validates XTSE0680: when xsl:call-template
// passes a parameter, the tunnel attribute on xsl:with-param must match the
// tunnel attribute on the target template's xsl:param.
func checkCallTemplateTunnelMismatch(ss *Stylesheet) error {
	params := collectTemplateCallParameters(ss)
	for _, tmpl := range ss.templates {
		if err := params.checkBody(tmpl.Body); err != nil {
			return err
		}
	}

	for _, fn := range ss.functions {
		if err := params.checkBody(fn.Body); err != nil {
			return err
		}
	}

	for _, variable := range ss.globalVars {
		if err := params.checkBody(variable.Body); err != nil {
			return err
		}
	}

	return nil
}

func collectTemplateCallParameters(ss *Stylesheet) templateCallParameters {
	params := make(templateCallParameters)

	for _, tmpl := range ss.templates {
		if tmpl.Name == "" {
			continue
		}

		declared := make(map[string]templateCallParam)
		for _, param := range tmpl.Params {
			declared[param.Name] = templateCallParam{tunnel: param.Tunnel, required: param.Required}
		}

		params[tmpl.Name] = declared
	}

	return params
}

// isXMLWhitespaceOnly returns true if s is empty or contains only XML
// whitespace characters: space (#x20), tab (#x9), CR (#xD), LF (#xA).
func isXMLWhitespaceOnly(s string) bool {
	for i := range len(s) {
		switch s[i] {
		case ' ', '\t', '\r', '\n':
			continue
		default:
			return false
		}
	}

	return true
}

func getAttr(elem *xdm.Element, name string) string {
	v, _ := elem.GetAttribute(name)
	return v
}

// parseXSDBool parses an xs:boolean value ("yes"/"no", lexicon.ValueTrue/lexicon.ValueFalse, "1"/"0")
// with whitespace trimming per the XSD specification.
func parseXSDBool(s string) (bool, bool) {
	switch strings.Trim(s, lexicon.XMLWhitespace) {
	case lexicon.ValueYes, lexicon.ValueTrue, booleanDigitTrue:
		return true, true
	case lexicon.ValueNo, lexicon.ValueFalse, booleanDigitFalse:
		return false, true
	default:
		return false, false
	}
}

// xsdBoolTrue is a convenience wrapper: returns true when s parses as an XSD
// boolean with a true value, false otherwise (including empty/absent).
func xsdBoolTrue(s string) bool {
	v, _ := parseXSDBool(s)
	return v
}

// isBackwardsCompatible reports whether an effective XSLT version selects
// backwards-compatible processing — XSLT 1.0 behavior plus XPath 1.0
// compatibility mode. Per XSLT 3.0 §3.10 this is any effective version below 2.0
// (an effective version in [2.0, 3.0) behaves identically to 3.0).
func isBackwardsCompatible(ver string) bool {
	comparison, valid := compareLanguageVersion(ver, xsltMajorVersion2)
	return valid && comparison < 0
}

// resolveQName resolves a QName (prefix:local or just local) to an expanded name.
// If the QName has a prefix, it is resolved using the given namespace bindings
// and the result is returned in Clark notation: {uri}local.
// If no prefix, the name is returned as-is.
func resolveQName(qname string, nsBindings map[string]string) string {
	qname = strings.TrimSpace(qname)
	if braceIdx := strings.IndexByte(qname, '{'); braceIdx >= 0 {
		closeIdx := strings.IndexByte(qname, '}')
		if closeIdx > braceIdx {
			uri := qname[braceIdx+1 : closeIdx]

			local := qname[closeIdx+1:]
			if uri == "" {
				return local // Q{}local → just local (no namespace)
			}

			return xdm.ClarkName(uri, local)
		}
	}

	prefix, local, ok := strings.Cut(qname, ":")
	if !ok {
		return qname
	}

	if uri, ok := nsBindings[prefix]; ok {
		return xdm.ClarkName(uri, local)
	}
	// prefix not found; return as-is
	return qname
}

// isStylesheetTextNode reports non-empty text retained by preprocessing.
func isStylesheetTextNode(n xdm.Node) bool {
	switch n.(type) {
	case *xdm.Text, *xdm.CDATASection:
		return xdm.CharacterData(n) != ""
	}

	return false
}

// hasNonEmptyContent returns true if the element has any child elements or
// text content retained by stylesheet preprocessing.
func hasNonEmptyContent(elem *xdm.Element) bool {
	for child := range xdm.Children(elem) {
		if _, ok := child.(*xdm.Element); ok {
			return true
		}

		if isStylesheetTextNode(child) {
			return true
		}
	}

	return false
}

// parseDOEAttr validates and parses a disable-output-escaping attribute value.
// Valid values are "yes"/"no"/lexicon.ValueTrue/lexicon.ValueFalse/"1"/"0" (with whitespace trimming).
// Returns SEPM0016 for invalid values.
func parseDOEAttr(v string) (bool, error) {
	v = strings.TrimSpace(v)
	switch v {
	case lexicon.ValueYes, lexicon.ValueTrue, booleanDigitTrue:
		return true, nil
	case lexicon.ValueNo, lexicon.ValueFalse, booleanDigitFalse:
		return false, nil
	default:
		return false, staticError(lexicon.ErrSEPM0016,
			"%q is not a valid value for disable-output-escaping", v)
	}
}

// hasSignificantContent returns true if the element has child elements or
// retained text content (i.e., it has a sequence constructor body).
func hasSignificantContent(elem *xdm.Element) bool {
	for child := range xdm.Children(elem) {
		switch child.Type() {
		case xdm.ElementNode:
			return true
		case xdm.TextNode, xdm.CDATASectionNode:
			if xdm.CharacterData(child) != "" {
				return true
			}
		}
	}

	return false
}

// hasSignificantChildren reports retained text or elements other than xsl:fallback.
func hasSignificantChildren(elem *xdm.Element) bool {
	for child := range xdm.Children(elem) {
		switch c := child.(type) {
		case *xdm.Element:
			if c.URI() == lexicon.NamespaceXSLT && c.LocalName() == lexicon.XSLTElementFallback {
				continue
			}

			return true
		case *xdm.Text:
			if xdm.CharacterData(c) != "" {
				return true
			}
		}
	}

	return false
}

func isValidEQName(s string) bool {
	if !strings.HasPrefix(s, lexicon.EQNamePrefix) {
		return false
	}

	closeIdx := strings.IndexByte(s, '}')
	if closeIdx < 0 || closeIdx == len(s)-1 || strings.ContainsAny(s[2:closeIdx], "{}") {
		return false
	}

	local := s[closeIdx+1:]

	return xmlchar.IsValidNCName(local)
}

type templateCallParam struct {
	tunnel   bool
	required bool
}

type templateCallParameters map[string]map[string]templateCallParam

func (params templateCallParameters) checkBody(body []instruction) error {
	for _, inst := range body {
		if call, ok := inst.(*callTemplateInst); ok {
			if err := params.checkCall(call); err != nil {
				return err
			}
		}

		for _, children := range instructionChildren(inst) {
			if err := params.checkBody(children); err != nil {
				return err
			}
		}
	}

	return nil
}

func (params templateCallParameters) checkCall(call *callTemplateInst) error {
	target, found := params[call.Name]
	if !found {
		return nil
	}

	supplied := make(map[string]struct{})

	for _, param := range call.Params {
		if param.Tunnel {
			continue
		}

		supplied[param.Name] = struct{}{}
		declared, exists := target[param.Name]

		if exists && declared.tunnel {
			return staticError(errCodeXTSE0680,
				"xsl:call-template: non-tunnel parameter %q corresponds to tunnel parameter in target template",
				param.Name)
		}

		if !exists && !call.Compat {
			return staticError(errCodeXTSE0680,
				"xsl:call-template: parameter %q not declared in target template %q",
				param.Name, call.Name)
		}
	}

	// Required non-tunnel parameters are checked after supplied parameters,
	// so XTSE0680 takes precedence over XTSE0690 when both are present.
	for name, declared := range target {
		if !declared.required || declared.tunnel {
			continue
		}

		if _, ok := supplied[name]; !ok {
			return staticError(errCodeXTSE0690,
				"xsl:call-template: required parameter %q not supplied for template %q",
				name, call.Name)
		}
	}

	return nil
}
