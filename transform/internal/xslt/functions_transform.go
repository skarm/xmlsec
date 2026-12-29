// Derived from lestrrat-go/helium at 7362c0a70122a757780f4d0b545a9b370dead6ab.
// Copyright (c) 2015 lestrrat. MIT License; see licenses/MIT-helium.txt at the repository root.

package xslt

import (
	"bytes"
	"context"
	"errors"
	"io"
	"maps"
	"slices"

	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/transform/uripath"
	"github.com/skarm/xmlsec/internal/transform/xdm"
	"github.com/skarm/xmlsec/internal/transform/xpath"
	"github.com/skarm/xmlsec/internal/tree"
)

// String keys of the fn:transform options map; required-type conversion and present-versus-empty semantics are enforced separately.
const (
	transformOptionBaseOutputURI         = "base-output-uri"
	transformOptionDeliveryFormat        = "delivery-format"
	transformOptionEnableAssertions      = "enable-assertions"
	transformOptionFunctionParams        = "function-params"
	transformOptionGlobalContextItem     = "global-context-item"
	transformOptionInitialFunction       = "initial-function"
	transformOptionInitialMatchSelection = "initial-match-selection"
	transformOptionInitialMode           = "initial-mode"
	transformOptionInitialTemplate       = "initial-template"
	transformOptionPackageName           = "package-name"
	transformOptionPackageVersion        = "package-version"
	transformOptionPostProcess           = "post-process"
	transformOptionRequestedProperties   = "requested-properties"
	transformOptionSerializationParams   = "serialization-params"
	transformOptionSourceNode            = "source-node"
	transformOptionStaticParams          = "static-params"
	transformOptionStylesheetBaseURI     = "stylesheet-base-uri"
	transformOptionStylesheetLocation    = "stylesheet-location"
	transformOptionStylesheetNode        = "stylesheet-node"
	transformOptionStylesheetParams      = "stylesheet-params"
	transformOptionStylesheetText        = "stylesheet-text"
	transformOptionTemplateParams        = "template-params"
	transformOptionTunnelParams          = "tunnel-params"
	transformOptionXSLTVersion           = "xslt-version"
)

// Hard ceiling on active fn:transform calls in the inherited invocation context;
// cumulative resource and program budgets remain independent.
const maxTransformDepth = 10

type transformProgramLimitKey struct{}

// WithTransformProgramLimit bounds dynamically supplied XPath and stylesheet programs.
// Nested fn:transform calls inherit the same limit and invocation budgets.
func WithTransformProgramLimit(ctx context.Context, maxBytes int) context.Context {
	if previous, ok := ctx.Value(transformProgramLimitKey{}).(int); ok && previous > 0 && (maxBytes <= 0 || previous < maxBytes) {
		maxBytes = previous
	}

	return context.WithValue(ctx, transformProgramLimitKey{}, maxBytes)
}

// TransformOption configures the fn:transform implementation returned by
// [TransformFunction].
type TransformOption interface {
	// applyTransform applies one internal fn:transform configuration option.
	applyTransform(*transformFnConfig)
}

// WithTransformURIResolver sets the resolver used to read a stylesheet-location
// and to resolve resources (fn:doc/document()/fn:unparsed-text and external
// entities) referenced while compiling and running the transformed stylesheet.
// Resource access is opt-in: without a resolver, stylesheet-location and fn:doc
// fail (FOXT0002 / FODC0002).
func WithTransformURIResolver(r xpath.URIResolver) TransformOption {
	return transformOptionFunc(func(c *transformFnConfig) { c.innerURIResolver = r })
}

// WithTransformCollectionResolver supplies the explicit collection policy used
// by nested stylesheets, independently of their invocation-local caches.
func WithTransformCollectionResolver(r xpath.CollectionResolver) TransformOption {
	return transformOptionFunc(func(c *transformFnConfig) { c.collectionResolver = r })
}

// WithTransformPackageResolver sets the resolver used for the package-name /
// package-version options.
func WithTransformPackageResolver(r PackageResolver) TransformOption {
	return transformOptionFunc(func(c *transformFnConfig) { c.packageResolver = r })
}

// WithTransformBaseURI sets the base URI against which a relative
// stylesheet-location (and stylesheet-text base) is resolved.
func WithTransformBaseURI(uri string) TransformOption {
	return transformOptionFunc(func(c *transformFnConfig) { c.baseURI = uri })
}

// WithTransformMaxResourceBytes sets the per-resource read cap (0 = default,
// negative = unbounded).
func WithTransformMaxResourceBytes(n int64) TransformOption {
	return transformOptionFunc(func(c *transformFnConfig) { c.maxResourceBytes = n })
}

// WithTransformParseOptions sets the base parseOptions governing parse policy for the
// dynamically-loaded stylesheet and runtime source parses.
func WithTransformParseOptions(p xdm.ParseOptions) TransformOption {
	return transformOptionFunc(func(c *transformFnConfig) {
		pp := p
		c.parseOptions = &pp
	})
}

// TransformFunction returns an [xpath.Function] implementing fn:transform()
// that can be registered on a standalone xpath.Evaluator via
// Evaluator.Functions (in the fn: namespace, name "transform"), so callers that
// drive xpath directly — with no outer running stylesheet — can invoke
// fn:transform. It shares its implementation with the in-stylesheet fn:transform
// (ec.fnTransform); the deps the in-stylesheet path inherits from its execution
// context are supplied here explicitly through TransformOption values.
func TransformFunction(options ...TransformOption) xpath.TypedFunctionByArity {
	cfg := &transformFnConfig{}
	for _, o := range options {
		o.applyTransform(cfg)
	}
	// Adapt the xpath resolver to a compile-time module resolver for the
	// nested compile and stylesheet-location reads.
	if cfg.innerURIResolver != nil && cfg.stylesheetResolver == nil {
		cfg.stylesheetResolver = cfg.innerURIResolver
	}

	if cfg.parseOptions != nil && cfg.parseOptions.AllowDTD {
		opts := *cfg.parseOptions
		opts.DTDOpen = func(ctx context.Context, uri string) (io.ReadCloser, error) {
			return openDocumentVia(ctx, uri, cfg.stylesheetResolver)
		}
		cfg.parseOptions = &opts
	}

	c := NewCompiler()
	if cfg.stylesheetResolver != nil {
		c = c.URIResolver(cfg.stylesheetResolver)
	}

	if cfg.packageResolver != nil {
		c = c.PackageResolver(cfg.packageResolver)
	}

	c = c.MaxResourceBytes(cfg.maxResourceBytes)
	if cfg.parseOptions != nil {
		c = c.ParseOptions(*cfg.parseOptions)
	}

	cfg.nestedCompiler = c

	return &xsltFunc{min: 1, max: 1, fn: cfg.run, name: fnNameTransform, signature: xpath.HostBuiltin(xpathProfile31, fnNameTransform)}
}

// paramKeyToClark converts an XPath map key to the Clark notation string
// used internally for parameter lookup. QName keys are expanded to {uri}local;
// non-QName keys (xs:string) pass through AtomicToString unchanged.
func paramKeyToClark(key xdm.AtomicValue) (string, error) {
	if q, ok := key.Value.(xdm.QNameValue); ok {
		if q.URI != "" {
			return xdm.ClarkName(q.URI, q.Local), nil
		}

		return q.Local, nil
	}

	return xpath.AtomicToString(key)
}

func legacyNodeSetName() xpath.QualifiedName {
	return xpath.QualifiedName{URI: "http://exslt.org/common", Name: "node-set"}
}

type legacyNodeSetFunction struct{}

func (legacyNodeSetFunction) MinArity() int { return 1 }
func (legacyNodeSetFunction) MaxArity() int { return 1 }

func (legacyNodeSetFunction) Call(ctx context.Context, args []xdm.Sequence) (xdm.Sequence, error) {
	// Modern XDM trees and sequences need no result-tree-fragment conversion.
	return args[0], ctx.Err()
}

func (ss *Stylesheet) addLegacyNodeSet(ctx context.Context, functions map[xpath.QualifiedName]xpath.Function) {
	name := legacyNodeSetName()
	if ss.legacyExtensions && ss.processorLanguage() >= processorXSLT20 && xpath.FunctionsFromContext(ctx)[name] == nil {
		functions[name] = legacyNodeSetFunction{}
	}
}

func (ec *execContext) xsltFunctionsNS(ctx context.Context) map[xpath.QualifiedName]xpath.Function {
	if ec.cachedFnsNS != nil {
		return ec.cachedFnsNS
	}

	ec.cachedFnsNS = make(map[xpath.QualifiedName]xpath.Function, len(ec.stylesheet.functions)+1)
	ec.stylesheet.addLegacyNodeSet(ctx, ec.cachedFnsNS)

	// Register XSLT document() in the fn: namespace so fn:document() works.
	ec.cachedFnsNS[xpath.QualifiedName{URI: xpath.NSFn, Name: fnNameDocument}] = &xsltFunc{min: 1, max: 2, fn: ec.fnDocument}

	// Override fn:doc to preserve source document identity and apply
	// xsl:strip-space rules to loaded documents.
	ec.cachedFnsNS[xpath.QualifiedName{URI: xpath.NSFn, Name: nameDoc}] = &xsltFunc{min: 1, max: 1, fn: ec.fnDoc, signature: xpath.HostBuiltin(ec.stylesheet.xpathVersion(), nameDoc)}

	// Register XSLT built-in functions in the fn: namespace so they are
	// discoverable via function-lookup with an explicit namespace.
	ec.cachedFnsNS[xpath.QualifiedName{URI: xpath.NSFn, Name: funcSystemProperty}] = newIntrospectionFunc(funcSystemProperty, ec.fnSystemProperty)
	ec.cachedFnsNS[xpath.QualifiedName{URI: xpath.NSFn, Name: funcAvailableSystemProperties}] = &xsltFunc{min: 0, max: 0, fn: fnAvailableSystemProperties}
	ec.cachedFnsNS[xpath.QualifiedName{URI: xpath.NSFn, Name: fnNameCurrentOutputURI}] = &xsltFunc{min: 0, max: 0, fn: ec.fnCurrentOutputURI}
	ec.cachedFnsNS[xpath.QualifiedName{URI: xpath.NSFn, Name: nameStreamAvailable}] = &xsltFunc{min: 1, max: 1, fn: ec.fnStreamAvailable}
	ec.cachedFnsNS[xpath.QualifiedName{URI: xpath.NSFn, Name: nameUnparsedEntityURI}] = &xsltFunc{min: 1, max: 2, fn: ec.fnUnparsedEntityURI}
	ec.cachedFnsNS[xpath.QualifiedName{URI: xpath.NSFn, Name: nameUnparsedEntityPublicID}] = &xsltFunc{min: 1, max: 2, fn: ec.fnUnparsedEntityPublicID}
	ec.cachedFnsNS[xpath.QualifiedName{URI: xpath.NSFn, Name: keyLocalName}] = &keyFunction{ec: ec, scope: ec.effectiveStylesheet()}

	ec.cachedFnsNS[xpath.QualifiedName{URI: xpath.NSFn, Name: lexicon.FnGenerateID}] = xpath.HostBuiltin(ec.stylesheet.xpathVersion(), lexicon.FnGenerateID)
	if ec.stylesheet.processorLanguage() <= processorXSLT20 {
		for _, name := range []string{lexicon.FnFormatNumber, fnNameFormatDate, fnNameFormatDateTime, fnNameFormatTime} {
			ec.cachedFnsNS[xpath.QualifiedName{URI: xpath.NSFn, Name: name}] = newLegacyFormatFunction(ec.stylesheet.xpathVersion(), name)
		}
	}

	if ec.stylesheet.processorLanguage() == processorXSLT20 {
		for _, name := range []string{fnNameUnparsedText, fnNameUnparsedTextAvailable} {
			ec.cachedFnsNS[xpath.QualifiedName{URI: xpath.NSFn, Name: name}] = newLegacyTextFunction(name)
		}
	}

	ec.cachedFnsNS[xpath.QualifiedName{URI: xpath.NSFn, Name: fnNameElementAvailable}] = newIntrospectionFunc(fnNameElementAvailable, ec.fnElementAvailable)
	ec.cachedFnsNS[xpath.QualifiedName{URI: xpath.NSFn, Name: fnNameFunctionAvailable}] = newIntrospectionFunc(fnNameFunctionAvailable, ec.fnFunctionAvailable)
	ec.cachedFnsNS[xpath.QualifiedName{URI: xpath.NSFn, Name: fnNameTypeAvailable}] = newIntrospectionFunc(fnNameTypeAvailable, ec.fnTypeAvailable)
	ec.cachedFnsNS[xpath.QualifiedName{URI: xpath.NSFn, Name: lexicon.FnCurrent}] = &xsltFunc{min: 0, max: 0, fn: ec.fnCurrent, noDynRef: true, dynRefError: errCodeXTDE1360}
	ec.cachedFnsNS[xpath.QualifiedName{URI: xpath.NSFn, Name: lexicon.FnCurrentGroup}] = &xsltFunc{min: 0, max: 0, fn: ec.fnCurrentGroup, noDynRef: true, dynRefError: errCodeXTDE1061}
	ec.cachedFnsNS[xpath.QualifiedName{URI: xpath.NSFn, Name: lexicon.FnCurrentGroupingKey}] = &xsltFunc{min: 0, max: 0, fn: ec.fnCurrentGroupingKey, noDynRef: true, dynRefError: errCodeXTDE1071}
	ec.cachedFnsNS[xpath.QualifiedName{URI: xpath.NSFn, Name: lexicon.FnCurrentMergeGroup}] = &xsltFunc{min: 0, max: 1, fn: ec.fnCurrentMergeGroup}
	ec.cachedFnsNS[xpath.QualifiedName{URI: xpath.NSFn, Name: lexicon.FnCurrentMergeKey}] = &xsltFunc{min: 0, max: 0, fn: ec.fnCurrentMergeKey}
	ec.cachedFnsNS[xpath.QualifiedName{URI: xpath.NSFn, Name: nameRegexGroup}] = &xsltFunc{min: 1, max: 1, fn: ec.fnRegexGroup}
	ec.cachedFnsNS[xpath.QualifiedName{URI: xpath.NSFn, Name: lexicon.FnAccumulatorBefore}] = &xsltFunc{min: 1, max: 1, fn: ec.fnAccumulatorBefore}
	ec.cachedFnsNS[xpath.QualifiedName{URI: xpath.NSFn, Name: lexicon.FnAccumulatorAfter}] = &xsltFunc{min: 1, max: 1, fn: ec.fnAccumulatorAfter}
	ec.cachedFnsNS[xpath.QualifiedName{URI: xpath.NSFn, Name: lexicon.FnCopyOf}] = &xsltFunc{min: 0, max: 1, fn: ec.fnCopyOf}
	ec.cachedFnsNS[xpath.QualifiedName{URI: xpath.NSFn, Name: lexicon.FnSnapshot}] = &xsltFunc{min: 0, max: 1, fn: ec.fnSnapshot}
	ec.cachedFnsNS[xpath.QualifiedName{URI: xpath.NSFn, Name: fnNameTransform}] = &xsltFunc{min: 1, max: 1, fn: ec.fnTransform}

	// Dynamic lookup sees declarations in the calling package, excluding
	// abstract declarations and components accepted from other packages.
	if ec.stylesheet.processorLanguage() >= processorXSLT30 {
		ec.cachedFnsNS[xpath.QualifiedName{URI: xpath.NSFn, Name: fnNameFunctionLookup}] = &xsltFunc{min: 2, max: 2, fn: ec.fnFunctionLookupPackage}
	}

	if ec.currentPackage != nil {
		// Per-package function scope: all functions from the current
		// package (including private), plus public functions from
		// packages it uses.
		for _, def := range ec.currentPackage.functions {
			ec.registerUserFunc(def)
		}
	} else {
		for _, def := range ec.stylesheet.functions {
			ec.registerUserFunc(def)
		}
	}

	if ec.stylesheet.processorLanguage() == processorXSLT20 {
		for name := range ec.cachedFnsNS {
			if name.URI == xpath.NSFn && xslt30Function(name.Name) {
				delete(ec.cachedFnsNS, name)
			}
		}
	}

	for name, function := range ec.cachedFnsNS {
		if name.URI == xpath.NSFn {
			if host, ok := function.(*xsltFunc); ok {
				ec.prepareHostFunction(name.Name, host)
			}
		}
	}

	return ec.cachedFnsNS
}

// xsltEvaluateFunctionsNS returns the namespaced function map for use with
// xsl:evaluate (XSLT 3.0 section 10.4). Filter each overload independently:
// private/hidden functions are unavailable without hiding public siblings.
func (ec *execContext) xsltEvaluateFunctionsNS(ctx context.Context) map[xpath.QualifiedName]xpath.Function {
	result := make(map[xpath.QualifiedName]xpath.Function)

	for name, function := range ec.xsltFunctionsNS(ctx) {
		if _, legacy := function.(legacyNodeSetFunction); legacy {
			continue
		}

		if name.URI == xpath.NSFn && !xpath.StandardFunctionAcceptsArity(name.URI, name.Name, function.MinArity()) {
			continue
		}

		switch fn := function.(type) {
		case *xslUserFunc:
			if fn.def.Visibility == visPublic || fn.def.Visibility == visFinal {
				result[name] = fn
			}
		case *xslMultiArityFunc:
			var visible *xslMultiArityFunc

			for _, variant := range fn.variants {
				if variant.def.Visibility != visPublic && variant.def.Visibility != visFinal {
					continue
				}

				if visible == nil {
					visible = &xslMultiArityFunc{minArity: variant.MinArity(), maxArity: variant.MaxArity()}
				}

				visible.addVariant(variant)
			}

			if visible != nil {
				result[name] = visible
			}
		default:
			result[name] = function
		}
	}

	return result
}

// registerUserFunc registers an XSL user function into cachedFnsNS,
// handling multi-arity overloads by wrapping them in xslMultiArityFunc.
func (ec *execContext) registerUserFunc(def *xslFunction) {
	qn := def.Name

	uf := &xslUserFunc{def: def, ec: ec}
	if existing, ok := ec.cachedFnsNS[qn]; ok {
		if maf, ok := existing.(*xslMultiArityFunc); ok {
			maf.addVariant(uf)
		} else {
			maf := &xslMultiArityFunc{minArity: existing.MinArity(), maxArity: existing.MaxArity()}
			if euf, ok := existing.(*xslUserFunc); ok {
				maf.variants = append(maf.variants, euf)
			}

			maf.addVariant(uf)
			ec.cachedFnsNS[qn] = maf
		}
	} else {
		ec.cachedFnsNS[qn] = uf
	}
}

// fnFunctionLookupPackage preserves the dynamic component scope in 3.5.3.6.
func (ec *execContext) fnFunctionLookupPackage(ctx context.Context, args []xdm.Sequence) (xdm.Sequence, error) {
	result, err := xpath.CallFunctionLookup(ctx, args)
	if err != nil || result == nil || result.Len() == 0 {
		return result, err
	}

	fi, ok := result.Get(0).(xdm.FunctionItem)
	if !ok {
		return result, nil
	}

	qn := xpath.QualifiedName{URI: fi.Namespace, Name: fi.Name}
	if !ec.stylesheetFunctionDefined(qn, fi.Arity) {
		return result, nil
	}

	def := ec.dynamicStylesheetFunction(qn, fi.Arity)
	if def == nil {
		return nil, nil
	}

	fn := &xslUserFunc{def: def, ec: ec}
	item, _ := fn.DynamicRefSnapshot(ctx, fi.Arity)

	return xdm.ItemSlice{item}, nil
}

func (ec *execContext) stylesheetFunctionDefined(qn xpath.QualifiedName, arity int) bool {
	functions := ec.effectiveStylesheet().functions
	if arity >= 0 {
		return functions[funcKey{Name: qn, Arity: arity}] != nil
	}

	for key := range functions {
		if key.Name == qn {
			return true
		}
	}

	return false
}

func (ec *execContext) dynamicStylesheetFunction(qn xpath.QualifiedName, arity int) *xslFunction {
	scope := ec.effectiveStylesheet()
	if arity >= 0 {
		return dynamicDeclaration(scope, scope.functions[funcKey{Name: qn, Arity: arity}])
	}

	for key, def := range scope.functions {
		if key.Name == qn {
			if own := dynamicDeclaration(scope, def); own != nil {
				return own
			}
		}
	}

	return nil
}

func (ec *execContext) findXSLFunctionByArity(qn xpath.QualifiedName, arity int) *xslFunction {
	fk := funcKey{Name: qn, Arity: arity}
	return ec.stylesheet.functions[fk]
}

// xsltEvaluateFunctions keeps only host overrides of standard F&O functions.
// XSLT-specific functions are absent from the target expression's static library.
func (ec *execContext) xsltEvaluateFunctions() map[string]xpath.Function {
	result := make(map[string]xpath.Function)

	for name, function := range ec.xsltFunctions() {
		if xpath.StandardFunctionAcceptsArity(xpath.NSFn, name, function.MinArity()) {
			result[name] = function
		}
	}

	return result
}

// fnTransform implements fn:transform() for the in-stylesheet path. It builds a
// transformFnConfig from the running execution context — inheriting the outer
// stylesheet's resolvers, resource cap and XML limits —
// and delegates to the shared implementation (run), so the in-stylesheet and
// standalone (TransformFunction) paths run identical logic.
func (ec *execContext) fnTransform(ctx context.Context, args []xdm.Sequence) (xdm.Sequence, error) {
	ctx = ec.xpathContext(ctx)

	baseURI := ec.effectiveStaticBaseURI()
	if captured, present := xpath.ContextBaseURI(ctx); present {
		baseURI = captured
	}

	cfg := &transformFnConfig{
		// The static base URI of the fn:transform CALL — used to resolve a
		// relative stylesheet-location, stylesheet-base-uri, and base-output-uri —
		// is the effective static base URI at the call site (honoring an xml:base
		// on the calling template/element), NOT the bare module URI.
		baseURI:            baseURI,
		nestedCompiler:     ec.stylesheet.newNestedCompiler().MaxResourceBytes(ec.resourceLimit()),
		stylesheetResolver: ec.stylesheet.uriResolver,
		packageResolver:    ec.stylesheet.packageResolver,
		maxResourceBytes:   ec.resourceLimit(),

		parseOptions: ec.inputParseOptions(),
	}
	if ec.transformConfig != nil {
		cfg.innerURIResolver = ec.transformConfig.uriResolver
		cfg.collectionResolver = ec.transformConfig.collectionResolver
	}

	return cfg.run(ctx, args)
}

func dynamicDeclaration(scope *Stylesheet, def *xslFunction) *xslFunction {
	if def == nil {
		return nil
	}

	if def.AcceptedFrom != nil {
		if def.Visibility == visAbstract {
			return nil
		}

		return def
	}

	for def.OriginalFunc != nil && def.OwnerPackage != scope {
		def = def.OriginalFunc
	}

	if def.Visibility == visAbstract || def.AcceptedFrom != nil || def.OwnerPackage != nil && def.OwnerPackage != scope {
		return nil
	}

	return def
}

// newNestedCompiler inherits stylesheet and package resolvers, resource limits and XML
// parsing policy for fn:transform compilation.
func (ss *Stylesheet) newNestedCompiler() Compiler {
	c := NewCompiler().Schema(ss.schema).EnableSchemaImports(ss.schemaImportsEnabled)
	if ss.uriResolver != nil {
		c = c.URIResolver(ss.uriResolver)
	}

	if ss.packageResolver != nil {
		c = c.PackageResolver(ss.packageResolver)
	}

	if ss.maxResourceBytes != 0 {
		c = c.MaxResourceBytes(ss.maxResourceBytes)
	}

	if ss.parseOptions != nil {
		c = c.ParseOptions(*ss.parseOptions)
	}

	return c
}

type transformDepthKey struct{}

// Delivery-format selectors and the default principal-result map key belong to
// fn:transform, independently of document() and the xsl:output declaration.
const (
	transformSerialized       = "serialized"
	transformDeliveryDocument = "document"
	transformPrimaryResultKey = "output"
)

// transformFnConfig carries the resolvers, resource caps and XML limits for
// fn:transform. It
// decouples the shared implementation (run) from the running execution context,
// so both the in-stylesheet path (ec.fnTransform) and the standalone
// TransformFunction feed the same logic.
type transformFnConfig struct {
	// baseURI resolves a relative stylesheet-location.
	baseURI string
	// nestedCompiler is the pre-configured compiler used to compile the
	// dynamically-loaded stylesheet/package/stylesheet-text.
	nestedCompiler Compiler
	// stylesheetResolver reads an explicit stylesheet-location.
	stylesheetResolver URIResolver
	// packageResolver resolves a package-name/package-version.
	packageResolver PackageResolver

	// innerURIResolver serves fn:doc/document()/fn:unparsed-text evaluated
	// inside the dynamically-run stylesheet, and external-entity loading during
	// its parse.
	innerURIResolver   xpath.URIResolver
	collectionResolver xpath.CollectionResolver

	// maxResourceBytes is the per-resource read cap (0 = default, <0 = unbounded).
	maxResourceBytes int64

	parseOptions *xdm.ParseOptions
}

// run is the shared fn:transform implementation — it dynamically compiles and
// executes an XSLT stylesheet from the options map, using the resolvers and
// resource policy carried on cfg.
func (cfg *transformFnConfig) run(ctx context.Context, args []xdm.Sequence) (xdm.Sequence, error) {
	config := cfg.invocationConfig(ctx)

	depth, _ := ctx.Value(transformDepthKey{}).(int)
	if depth >= maxTransformDepth {
		return nil, dynamicErrorCause(errCodeFOXT0004, xpath.ErrBudget, "fn:transform: maximum recursion depth (%d) exceeded", maxTransformDepth)
	}

	ctx = context.WithValue(ctx, transformDepthKey{}, depth+1)

	if len(args) != 1 || args[0] == nil || xdm.SequenceLen(args[0]) != 1 {
		return nil, dynamicError(lexicon.ErrXPTY0004, "fn:transform requires a single map argument")
	}

	options, ok := args[0].Get(0).(xdm.MapItem)
	if !ok {
		return nil, dynamicError(lexicon.ErrXPTY0004, "fn:transform argument must be a map")
	}

	options, err := convertTransformOptions(ctx, options)
	if err != nil {
		return nil, err
	}

	request := newTransformRequest(options, config.baseURI)

	schemaAware := config.nestedCompiler.cfg != nil && (config.nestedCompiler.cfg.schema != nil || config.nestedCompiler.cfg.schemaImports)
	if err := validateTransformOptions(ctx, options, request.deliveryFormat, schemaAware); err != nil {
		return nil, err
	}

	assertions, err := transformBooleanOption(ctx, options, transformOptionEnableAssertions)
	if err != nil {
		return nil, err
	}

	ctx = WithAssertions(ctx, assertions)

	compiler, staticParams := transformStaticParameters(config.nestedCompiler, transformMapSeq(options, transformOptionStaticParams))

	processor, err := transformProcessorVersion(options)
	if err != nil {
		return nil, err
	}

	compiler = compiler.ProcessorVersion(processor).MaxResourceBytes(config.programLimit(ctx))

	stylesheet, err := config.compileTransformStylesheet(ctx, compiler, request)
	if err != nil {
		return nil, err
	}

	if stylesheet == nil {
		return nil, dynamicError(errCodeFOXT0002, "fn:transform: no stylesheet specified (stylesheet-location, stylesheet-node, stylesheet-text, or package-name required)")
	}

	invocation := request.newInvocation(ctx, config, staticParams)
	source := request.prepareSource(invocation)

	resultDoc, err := executeTransform(ctx, source, stylesheet, invocation)
	if err != nil {
		return nil, err
	}

	result, err := request.deliver(ctx, resultDoc, invocation)
	if err != nil {
		return nil, err
	}

	if callback, ok := transformPostProcess(options); ok {
		result, err = applyTransformPostProcess(ctx, callback, result, request.baseOutputURI)
		if err != nil {
			return nil, err
		}
	}

	return xdm.ItemSlice{result}, nil
}

func (cfg *transformFnConfig) compileTransformStylesheet(ctx context.Context, compiler Compiler, request transformRequest) (*Stylesheet, error) {
	if request.stylesheetLoc != "" {
		return cfg.compileTransformLocation(ctx, compiler, request.stylesheetLoc)
	}

	if request.packageName != "" {
		return cfg.compileTransformPackage(ctx, compiler, request.packageName, request.packageVersion)
	}

	if text := transformStringOption(request.options, transformOptionStylesheetText); text != "" {
		return cfg.compileTransformText(ctx, compiler, text, request.stylesheetBaseURI)
	}

	return cfg.compileTransformNode(ctx, compiler, transformMapSeq(request.options, transformOptionStylesheetNode), request.stylesheetBaseURI)
}

func (cfg *transformFnConfig) programLimit(ctx context.Context) int64 {
	return dynamicProgramLimit(ctx, cfg.maxResourceBytes)
}

func (cfg *transformFnConfig) compileTransformLocation(ctx context.Context, nestedCompiler Compiler, stylesheetLoc string) (*Stylesheet, error) {
	// Resolve relative to the current stylesheet base URI.
	loc := resolveStylesheetLocation(cfg.baseURI, stylesheetLoc)

	baseURI := loc

	if cfg.stylesheetResolver == nil {
		return nil, dynamicError(errCodeFOXT0002, "fn:transform: cannot read stylesheet %q: no URIResolver configured (filesystem access is opt-in)", stylesheetLoc)
	}

	rc, resolveErr := cfg.stylesheetResolver.Resolve(ctx, loc)
	if resolveErr != nil {
		resolveErr = closeFailedResolution(rc, resolveErr)
		// The supplied stylesheet-location cannot identify a usable source, before
		// invoking the compiler. Report the invalid option rather than a failure
		// of an already invoked transformation (F&O fn:transform error conditions).
		return nil, transformFailureCode(ctx, resolveErr, errCodeFOXT0002, "fn:transform: cannot resolve stylesheet %q: %v", stylesheetLoc, resolveErr)
	}

	doc, parseErr := parseXMLResource(ctx, cfg.parseOptions, rc, baseURI, cfg.programLimit(ctx))
	if parseErr != nil {
		return nil, transformFailure(ctx, parseErr, "fn:transform: cannot parse stylesheet %q: %v", stylesheetLoc, parseErr)
	}

	ss, compileErr := nestedCompiler.BaseURI(baseURI).Compile(ctx, doc)
	if compileErr != nil {
		return nil, transformFailure(ctx, compileErr, "fn:transform: cannot compile stylesheet %q: %v", stylesheetLoc, compileErr)
	}

	return ss, nil
}

func (cfg *transformFnConfig) compileTransformPackage(ctx context.Context, nestedCompiler Compiler, packageName, packageVersion string) (*Stylesheet, error) {
	if !ParseVersionConstraint(packageVersion).Valid() {
		return nil, dynamicError(errCodeFOXT0002, "invalid package version range %q", packageVersion)
	}
	// Resolve via package-name / package-version using the PackageResolver
	// stored on the compiled stylesheet (set at compile time).
	resolver := cfg.packageResolver
	if resolver == nil {
		return nil, dynamicError(errCodeFOXT0002, "fn:transform: package-name specified but no PackageResolver available")
	}

	rc, location, resolveErr := resolver.ResolvePackage(ctx, packageName, packageVersion)
	if resolveErr != nil {
		resolveErr = closeFailedResolution(rc, resolveErr)
		return nil, transformFailure(ctx, resolveErr, "fn:transform: cannot resolve package %q (version %q): %v", packageName, packageVersion, resolveErr)
	}

	doc, parseErr := parseXMLResource(ctx, cfg.parseOptions, rc, location, cfg.programLimit(ctx))
	if parseErr != nil {
		return nil, transformFailure(ctx, parseErr, "fn:transform: cannot parse package %q: %v", packageName, parseErr)
	}

	if err := checkResolvedPackage(doc, packageName, packageVersion); err != nil {
		return nil, err
	}

	compiler := nestedCompiler
	if location != "" {
		compiler = compiler.BaseURI(location)
	}

	ss, compileErr := compiler.Compile(ctx, doc)
	if compileErr != nil {
		return nil, transformFailure(ctx, compileErr, "fn:transform: cannot compile package %q: %v", packageName, compileErr)
	}

	if err := checkCompiledPackage(ss, packageName, packageVersion); err != nil {
		return nil, err
	}

	return ss, nil
}

func (cfg *transformFnConfig) compileTransformText(ctx context.Context, nestedCompiler Compiler, stylesheetText, stylesheetBaseURI string) (*Stylesheet, error) {
	// stylesheet-text: the stylesheet source is supplied inline as a string.
	// Parse it and compile. The base URI comes from the stylesheet-base-uri
	// option when supplied (a relative value resolved against the call's
	// static base URI). Without that option the text has no base URI.
	baseURI := ""
	if stylesheetBaseURI != "" {
		baseURI = resolveStylesheetLocation(cfg.baseURI, stylesheetBaseURI)
	}

	parseOptions := xdm.ParseOptions{}
	if cfg.parseOptions != nil {
		parseOptions = *cfg.parseOptions
	}

	parseOptions.BaseURI = baseURI

	doc, parseErr := parseOptions.WithByteLimit(cfg.programLimit(ctx)).ParseText(ctx, stylesheetText)
	if parseErr != nil {
		return nil, transformFailure(ctx, parseErr, "fn:transform: cannot parse stylesheet-text: %v", parseErr)
	}

	compiler := nestedCompiler.BaseURI(baseURI)

	ss, compileErr := compiler.Compile(ctx, doc)
	if compileErr != nil {
		return nil, transformFailure(ctx, compileErr, "fn:transform: cannot compile stylesheet-text: %v", compileErr)
	}

	return ss, nil
}

func (cfg *transformFnConfig) compileTransformNode(ctx context.Context, compiler Compiler, nodes xdm.Sequence, stylesheetBaseURI string) (*Stylesheet, error) {
	if !transformOptionPresent(nodes) {
		return nil, dynamicError(errCodeFOXT0002, "fn:transform: no stylesheet specified (stylesheet-location, stylesheet-node, stylesheet-text, or package-name required)")
	}

	node, ok := nodes.Get(0).(xdm.NodeItem)
	if !ok {
		return nil, dynamicError(errCodeFOXT0002, "fn:transform: no stylesheet specified (stylesheet-location, stylesheet-node, stylesheet-text, or package-name required)")
	}

	if node.Node.Type() != xdm.DocumentNode && node.Node.Type() != xdm.ElementNode {
		return nil, dynamicError(errCodeFOXT0002, "fn:transform: stylesheet-node must be a document or element node")
	}

	owner := owningDocument(node.Node)

	// Compilation applies the root's own xml:base once. Include inherited and
	// construction bases here, without pre-applying that same attribute.
	baseURI := xdm.NodeGetBaseBeforeXMLBase(node.Node.OwnerDocument(), node.Node)
	if stylesheetBaseURI != "" {
		baseURI = resolveStylesheetLocation(cfg.baseURI, stylesheetBaseURI)
	}

	compileDoc, err := stylesheetNodeCompileDocument(ctx, node.Node, owner)
	if err != nil {
		return nil, transformFailure(ctx, err, "fn:transform: cannot prepare stylesheet node: %v", err)
	}

	sourceDoc := compileDoc

	if limit := cfg.programLimit(ctx); limit > 0 {
		counter := &transformProgramCounter{ctx: ctx, remaining: limit}
		if err := (xdm.XMLSerialization{OmitDeclaration: true}).WriteTo(counter, sourceDoc); err != nil {
			return nil, transformFailure(ctx, err, "fn:transform: stylesheet-node exceeds its program budget: %v", err)
		}
	}

	compileDoc, err = stylesheetNodeXMLSpace(ctx, node.Node, compileDoc)
	if err != nil {
		return nil, transformFailure(ctx, err, "fn:transform: cannot preserve stylesheet whitespace context: %v", err)
	}

	if baseURI != "" {
		compiler = compiler.BaseURI(baseURI)
	}

	stylesheet, err := compiler.Compile(ctx, compileDoc)
	if err != nil {
		return nil, transformFailure(ctx, err, "fn:transform: cannot compile stylesheet: %v", err)
	}

	if compileDoc != sourceDoc {
		stylesheet.sourceDoc = sourceDoc
		for uri, module := range stylesheet.moduleDocs {
			if module == compileDoc {
				stylesheet.moduleDocs[uri] = sourceDoc
			}
		}
	}

	return stylesheet, nil
}

func transformStaticParameters(nestedCompiler Compiler, staticParamsSeq xdm.Sequence) (Compiler, map[string]xdm.Sequence) {
	var staticParamValues map[string]xdm.Sequence

	if staticParamsSeq != nil && xdm.SequenceLen(staticParamsSeq) > 0 {
		if sm, ok := staticParamsSeq.Get(0).(xdm.MapItem); ok {
			staticParamValues = make(map[string]xdm.Sequence, sm.Size())
			_ = sm.ForEach(func(key xdm.AtomicValue, value xdm.Sequence) error {
				if name, err := paramKeyToClark(key); err == nil {
					nestedCompiler = nestedCompiler.SetStaticParameter(name, value)
					staticParamValues[name] = value
				}

				return nil
			})
		}
	}

	return nestedCompiler, staticParamValues
}

// transformPostProcess returns the post-process function item from the
// fn:transform options map, or ok=false when the option is absent or is not a
// function item.
func transformPostProcess(m xdm.MapItem) (xdm.FunctionItem, bool) {
	seq := transformMapSeq(m, transformOptionPostProcess)
	if !transformOptionPresent(seq) {
		return xdm.FunctionItem{}, false
	}

	fi, ok := seq.Get(0).(xdm.FunctionItem)

	return fi, ok
}

// applyTransformPostProcess invokes the post-process callback once per result
// entry, passing (result-URI, result-value), and returns a new result map whose
// values are the callback return values. The principal "output" entry is passed
// the base output URI; each secondary entry is passed its href key.
func applyTransformPostProcess(ctx context.Context, fi xdm.FunctionItem, result xdm.MapItem, baseOutputURI string) (xdm.MapItem, error) {
	if fi.Invoke == nil {
		return result, nil
	}

	out := xdm.MapItem{}

	for _, key := range result.Keys() {
		value, _ := result.Get(key)

		uri := baseOutputURI
		if s, err := xpath.AtomicToString(key); err == nil && s != transformPrimaryResultKey {
			uri = s
		}

		processed, err := fi.Invoke(ctx, []xdm.Sequence{xdm.SingleString(uri), value})
		if err != nil {
			return xdm.MapItem{}, err
		}

		out = out.Put(key, processed)
	}

	return out, nil
}

// lookupTransformCapability reports recognized XSLT processor capabilities for
// fn:transform requested-properties. Schema use requires a pinned schema;
// source and result trees are materialized.
func lookupTransformCapability(ctx context.Context, key string, schemaAware bool) (bool, bool) {
	switch key {
	case nameSupportsDynamicEvaluation:
		return !dynamicEvaluationDisabled(ctx), true
	case nameSupportsSerialization, textSupportsBackwardsCompatibility, nameSupportsNamespaceAxis, textSupportsHigherOrderFunctions:
		return true, true
	case nameIsSchemaAware:
		return schemaAware, true
	case nameSupportsStreaming:
		return false, true
	}

	var zero bool

	return zero, false
}

// transformOptionType records the F&O 3.1 section 16.3.2 required types.
// Unknown keys remain implementation extensions and are not standard aliases.
func transformOptionType(name string) string {
	const (
		transformAtomicSequenceMapType = "map(xs:anyAtomicType, item()*)"
		transformDecimalType           = lexicon.PrefixXS + ":" + lexicon.TypeDecimal
		transformItemSequenceType      = lexicon.NodeTestItem + "*"
		transformOptionEnableMessages  = "enable-messages"
		transformOptionEnableTrace     = "enable-trace"
		transformOptionPackageLocation = "package-location"
		transformOptionPackageNode     = "package-node"
		transformOptionPackageText     = "package-text"
		transformOptionVendorOptions   = "vendor-options"
		transformPostProcessType       = "function(xs:string, item()*) as item()*"
		transformQNameAtomicMapType    = "map(xs:QName, xs:anyAtomicType)"
		transformQNameSequenceMapType  = "map(xs:QName, item()*)"
		transformQNameType             = lexicon.PrefixXS + ":" + lexicon.TypeQName
		transformSequenceArrayType     = "array(item()*)"
	)

	const (
		transformOptionCache = "cache"
	)

	switch name {
	case transformOptionBaseOutputURI, transformOptionDeliveryFormat, transformOptionPackageName, transformOptionPackageVersion, transformOptionPackageLocation, transformOptionPackageText, transformOptionStylesheetBaseURI, transformOptionStylesheetLocation, transformOptionStylesheetText:
		return lexicon.XSString
	case transformOptionCache, transformOptionEnableAssertions, transformOptionEnableMessages, transformOptionEnableTrace:
		return lexicon.XSBoolean
	case transformOptionInitialTemplate, transformOptionInitialMode, transformOptionInitialFunction:
		return transformQNameType
	case transformOptionSourceNode, transformOptionStylesheetNode, transformOptionPackageNode:
		return lexicon.NodeTestNode
	case transformOptionStylesheetParams, transformOptionStaticParams, transformOptionTemplateParams, transformOptionTunnelParams, transformOptionVendorOptions:
		return transformQNameSequenceMapType
	case transformOptionSerializationParams:
		return transformAtomicSequenceMapType
	case transformOptionRequestedProperties:
		return transformQNameAtomicMapType
	case transformOptionFunctionParams:
		return transformSequenceArrayType
	case transformOptionGlobalContextItem:
		return lexicon.NodeTestItem
	case transformOptionInitialMatchSelection:
		return transformItemSequenceType
	case transformOptionPostProcess:
		return transformPostProcessType
	case transformOptionXSLTVersion:
		return transformDecimalType
	default:
		return ""
	}
}

func convertTransformOptions(ctx context.Context, options xdm.MapItem) (xdm.MapItem, error) {
	builder := xdm.NewMapBuilder(xdm.MergeReject, options.Size())

	err := options.ForEachView(func(key xdm.AtomicValue, value xdm.Sequence) error {
		if err := xpath.Charge(ctx, 1); err != nil {
			return err
		}

		name := ""
		if xdm.IsStringDerived(key.TypeName) || key.TypeName == xdm.TypeUntypedAtomic || key.TypeName == xdm.TypeAnyURI {
			name, _ = xpath.AtomicToString(key)
		}

		if err := prevalidateTransformParamMap(name, value); err != nil {
			return err
		}

		if source := transformOptionType(name); source != "" {
			st, err := xpath.ParseSequenceType(source)
			if err != nil {
				return err
			}

			st, err = xpath.BindSequenceType(ctx, st, xpath.PredeclaredNamespaces(), "")
			if err != nil {
				return err
			}

			value, err = xpath.ConvertToSequenceType(ctx, value, st)
			if err != nil {
				return err
			}
		}

		return builder.Add(key, value)
	})
	if err != nil {
		return xdm.MapItem{}, err
	}

	return builder.Build(), nil
}

// Invalid parameter names use FOXT0002. Leave outer type and cardinality errors
// to the required-type conversion, without inspecting keys of multiple maps.
func prevalidateTransformParamMap(name string, value xdm.Sequence) error {
	switch name {
	case transformOptionStylesheetParams, transformOptionStaticParams, transformOptionTemplateParams, transformOptionTunnelParams:
		if xdm.SequenceLen(value) != 1 {
			return nil
		}

		if _, ok := value.Get(0).(xdm.MapItem); !ok {
			return nil
		}

		return validateTransformParamMap(name, value)
	default:
		return nil
	}
}

// validateTransformOptions enforces the fn:transform option-map constraints that
// are independent of the compiled stylesheet (F&O 3.1 §16.3.2): exactly one
// stylesheet source, mutually-exclusive invocation options, a legal
// delivery-format, correctly-typed option values, and satisfiable requested
// properties. The no-invocation check is applied post-compile in run(), because
// it depends on the presence of an xsl:initial-template default template.
func validateTransformOptions(ctx context.Context, m xdm.MapItem, deliveryFormat string, schemaAware bool) error {
	sources := 0

	for _, k := range []string{transformOptionStylesheetLocation, transformOptionStylesheetNode, transformOptionStylesheetText, transformOptionPackageName} {
		if transformOptionPresent(transformMapSeq(m, k)) {
			sources++
		}
	}

	if sources != 1 {
		return dynamicError(errCodeFOXT0002, "fn:transform: exactly one of stylesheet-location, stylesheet-node, stylesheet-text, package-name must be supplied (got %d)", sources)
	}

	entryPoints := 0

	for _, k := range []string{transformOptionInitialTemplate, transformOptionInitialMode, transformOptionInitialFunction} {
		if transformOptionPresent(transformMapSeq(m, k)) {
			entryPoints++
		}
	}

	if entryPoints > 1 {
		return dynamicError(errCodeFOXT0002, "fn:transform: at most one of initial-template, initial-mode, initial-function may be supplied")
	}

	if transformOptionPresent(transformMapSeq(m, transformOptionInitialFunction)) {
		if _, present := m.Get(xdm.AtomicValue{TypeName: xdm.TypeString, Value: transformOptionFunctionParams}); !present {
			return dynamicError(errCodeFOXT0002, "fn:transform: initial-function requires function-params")
		}
	}

	if transformOptionPresent(transformMapSeq(m, transformOptionSourceNode)) && transformOptionPresent(transformMapSeq(m, transformOptionInitialMatchSelection)) {
		return dynamicError(errCodeFOXT0002, "fn:transform: source-node and initial-match-selection are mutually exclusive")
	}

	switch deliveryFormat {
	case "", transformDeliveryDocument, transformSerialized, lexicon.OutputRaw:
	default:
		return dynamicError(errCodeFOXT0002, "fn:transform: delivery-format %q is not one of document, serialized, raw", deliveryFormat)
	}

	if err := validateTransformXSLTVersion(m); err != nil {
		return err
	}

	if err := validateTransformGlobalContextItem(m); err != nil {
		return err
	}

	return checkTransformCapabilities(ctx, transformMapSeq(m, transformOptionRequestedProperties), schemaAware)
}

func transformBooleanOption(ctx context.Context, options xdm.MapItem, key string) (bool, error) {
	seq, present := options.Get(xdm.AtomicValue{TypeName: xdm.TypeString, Value: key})
	if !present {
		return false, nil
	}

	value, err := xpath.ConvertToSequenceType(ctx, seq, xdm.SequenceType{ItemTest: xdm.AtomicOrUnionType{Prefix: lexicon.PrefixXS, Name: lexicon.TypeBoolean}})
	if err != nil {
		return false, err
	}

	atom, ok := value.Get(0).(xdm.AtomicValue)
	if !ok {
		return false, dynamicError(lexicon.ErrXPTY0004, "fn:transform: %s requires one boolean", key)
	}

	return atom.BooleanVal(), nil
}

// validateTransformGlobalContextItem enforces that the global-context-item
// option, when the key is present in the map, holds EXACTLY ONE item (F&O 3.1
// §16.3.2: its required type is item()). A present-but-empty or multi-item value
// is an XPTY0004 type error — it must NOT be silently treated as absent or
// truncated to its first item. An omitted key is fine (the global context item
// then defaults to the source-node root, or is absent).
func validateTransformGlobalContextItem(m xdm.MapItem) error {
	seq, ok := m.Get(xdm.AtomicValue{TypeName: xdm.TypeString, Value: transformOptionGlobalContextItem})
	if !ok {
		return nil
	}

	if seq == nil || xdm.SequenceLen(seq) != 1 {
		return dynamicError(lexicon.ErrXPTY0004, "fn:transform: global-context-item must be exactly one item")
	}

	return nil
}

// validateTransformXSLTVersion validates the requested minimum processor version.
func validateTransformXSLTVersion(m xdm.MapItem) error {
	_, err := transformProcessorVersion(m)
	return err
}

func transformProcessorVersion(m xdm.MapItem) (int, error) {
	seq, present := m.Get(xdm.AtomicValue{TypeName: xdm.TypeString, Value: transformOptionXSLTVersion})
	if !present {
		return processorXSLT30, nil
	}

	if xdm.SequenceLen(seq) != 1 {
		return 0, dynamicError(lexicon.ErrXPTY0004, "fn:transform: xslt-version requires one numeric value")
	}

	av, err := xpath.AtomizeItem(seq.Get(0))
	if err != nil || !av.IsNumeric() {
		return 0, dynamicError(lexicon.ErrXPTY0004, "fn:transform: xslt-version requires one numeric value")
	}

	// The option requests a minimum, not an exact processor. Use the modern
	// processor's backwards-compatible behavior for every supported
	// minimum, consistently with an omitted option.
	compatible, err := xpath.ValueCompare(xpath.TokenLe, av, xdm.AtomicValue{TypeName: xdm.TypeInteger, Value: int64(xsltMajorVersion3)})
	if err != nil {
		return 0, err
	}

	if compatible {
		return processorXSLT30, nil
	}

	text, err := xpath.AtomicToString(av)
	if err != nil {
		return 0, err
	}

	return 0, dynamicError(errCodeFOXT0001, "fn:transform: no processor supports requested XSLT version %s", text)
}

// validateTransformParamMap checks that a parameter-map option
// (stylesheet-params, static-params, template-params, tunnel-params), when
// present, is a map whose keys are all xs:QName. A non-map value is an XPTY0004
// type error; a non-QName key is FOXT0002.
func validateTransformParamMap(name string, seq xdm.Sequence) error {
	if !transformOptionPresent(seq) {
		return nil
	}

	sm, ok := seq.Get(0).(xdm.MapItem)
	if !ok {
		return dynamicError(lexicon.ErrXPTY0004, "fn:transform: %s must be a map", name)
	}

	for _, key := range sm.Keys() {
		if key.TypeName != xdm.TypeQName {
			return dynamicError(errCodeFOXT0002, "fn:transform: %s keys must be supplied as QNames", name)
		}
	}

	return nil
}

// checkTransformCapabilities rejects unsatisfied recognized requested-properties with
// FOXT0001. Non-map input raises XPTY0004; unknown properties and properties outside
// the XSLT namespace are ignored.
func checkTransformCapabilities(ctx context.Context, seq xdm.Sequence, schemaAware bool) error {
	if !transformOptionPresent(seq) {
		return nil
	}

	sm, ok := seq.Get(0).(xdm.MapItem)
	if !ok {
		return dynamicError(lexicon.ErrXPTY0004, "fn:transform: requested-properties must be a map")
	}

	for _, key := range sm.Keys() {
		qv, ok := key.Value.(xdm.QNameValue)
		if !ok || qv.URI != lexicon.NamespaceXSLT {
			continue
		}

		if qv.Local == nameProductName {
			value, _ := sm.Get(key)
			if xdm.SequenceLen(value) != 1 {
				return dynamicError(lexicon.ErrXPTY0004, "fn:transform: product-name must be one string")
			}

			atom, err := xpath.AtomizeItem(value.Get(0))
			if err != nil {
				return err
			}

			name, err := xpath.AtomicToString(atom)
			if err != nil {
				return err
			}

			if name != processorProductName {
				return dynamicError(errCodeFOXT0001, "fn:transform: requested product %q is unavailable", name)
			}

			continue
		}

		want, known := lookupTransformCapability(ctx, qv.Local, schemaAware)

		if !known {
			continue
		}

		val, ok := sm.Get(key)
		if !ok {
			continue
		}

		got, ok := transformSeqBool(val)
		if !ok {
			continue
		}

		if got != want {
			return dynamicError(errCodeFOXT0001, "fn:transform: requested property %q cannot be satisfied", qv.Local)
		}
	}

	return nil
}

func dynamicProgramLimit(ctx context.Context, resourceBytes int64) int64 {
	limit := resolveResourceLimit(resourceBytes)
	if bound, ok := ctx.Value(transformProgramLimitKey{}).(int); ok && bound > 0 && (limit <= 0 || int64(bound) < limit) {
		limit = int64(bound)
	}

	return limit
}

// The XSLT error code takes precedence over the generic FOXT0003 fallback.
func transformFailure(ctx context.Context, cause error, format string, args ...any) error {
	return transformFailureCode(ctx, cause, errCodeFOXT0003, format, args...)
}

func transformFailureCode(ctx context.Context, cause error, fallback, format string, args ...any) error {
	if failure := preserveControlFailure(ctx, cause); failure != nil {
		return failure
	}

	if errors.Is(cause, ErrLanguageUnsupported) {
		return dynamicErrorCause(errCodeFOXT0001, cause, format, args...)
	}

	if specific, ok := errors.AsType[*XSLTError](cause); ok && specific.Code != "" {
		return cause
	}

	if specific, ok := errors.AsType[*xdm.Error](cause); ok && specific.Code != "" {
		return cause
	}

	return dynamicErrorCause(fallback, cause, format, args...)
}

type transformProgramCounter struct {
	ctx       context.Context
	remaining int64
}

func (w *transformProgramCounter) Write(data []byte) (int, error) {
	if err := w.ctx.Err(); err != nil {
		return 0, err
	}

	if int64(len(data)) > w.remaining {
		return 0, xpath.ErrBudget
	}

	w.remaining -= int64(len(data))

	return len(data), nil
}

// stylesheetNodeXMLSpace keeps inherited XML whitespace policy private to the
// compilation tree. Generic element extraction and the original source retain
// their attributes; simplified modules put the policy on a synthetic wrapper.
func stylesheetNodeXMLSpace(ctx context.Context, node xdm.Node, source *xdm.Document) (*xdm.Document, error) {
	elem, ok := node.(*xdm.Element)
	if !ok {
		return source, nil
	}

	if _, own := explicitXMLSpace(elem); own {
		return source, nil
	}

	space := inheritedXMLSpace(elem.Parent())
	if space == "" {
		return source, nil
	}

	if elem.URI() != lexicon.NamespaceXSLT {
		return expandSimplifiedModule(ctx, source, elem)
	}

	private, err := tree.Clone(ctx, source.Reference().Document())
	if err != nil {
		return nil, err
	}

	// An unrecognized local value cannot cancel inherited preservation
	// (XSLT §4.3). Replace it only in the private compilation tree.
	root := tree.Root(private)
	name := tree.Name{Space: lexicon.NamespaceXML, Local: lexicon.AttrSpace}
	root.Attrs = slices.DeleteFunc(root.Attrs, func(a tree.Attribute) bool { return a.Name == name })
	root.Attrs = append(root.Attrs, tree.Attribute{Name: name, Prefix: lexicon.PrefixXML, Value: space})

	prepared, err := xdm.WrapDocument(ctx, private)
	if err != nil {
		return nil, err
	}

	prepared.SetURL(source.URL())

	return prepared, nil
}

// A stylesheet-node element defines the module root, even when it is
// parentless or embedded in a larger input tree. Extraction preserves in-scope
// namespaces and avoids adding a synthetic default namespace declaration.
func stylesheetNodeCompileDocument(ctx context.Context, n xdm.Node, owner *xdm.Document) (*xdm.Document, error) {
	elem, ok := n.(*xdm.Element)
	if !ok {
		return owner, nil
	}

	if owner != nil && owner.DocumentElement() == elem {
		return owner, nil
	}

	return xdm.ElementDocument(ctx, elem, false)
}

// resolveRelativeURI resolves a reference against a base URI.
//
// Absoluteness is decided with [uripath.URIScheme] (RFC 3986): an absolute-URI ref
// (it carries its own scheme, e.g. "urn:shared", "file:/modules/m.xsl") is
// returned unchanged and must never be filepath.Join'ed onto a local base
// (which would corrupt it into "/styles/urn:shared"). A relative ref against a
// URI base is resolved with RFC 3986 semantics (scheme/authority preserved);
// against a local filesystem base it uses filepath.Join semantics.
// Resolution of the URI cases is delegated to the shared canonical
// [uripath.ResolveSchemaURI] helper.
func resolveRelativeURI(base, ref string) string {
	if uripath.URIScheme(ref) != "" || uripath.URIScheme(base) != "" {
		resolved, err := uripath.ResolveSchemaURI(ref, base)
		if err != nil {
			return ref
		}

		return resolved
	}
	// Local filesystem base: resolve with forward-slash (path) semantics so the
	// result uses '/' on every OS; on Windows filepath.Dir/Join would emit '\'.
	return uripath.JoinLocalBaseFile(base, ref)
}

// resolveStylesheetLocation resolves an fn:transform stylesheet-location loc
// against the current stylesheet base URI.
//
// Absoluteness is decided with [uripath.URIScheme] (RFC 3986), not filepath.IsAbs:
// when base is a URI (it has a scheme), a filepath-absolute or root-relative
// loc such as "/inner.xsl" must be resolved against the base scheme/authority
// (mem://pkg/main.xsl + /inner.xsl -> mem://pkg/inner.xsl), and is never passed
// through verbatim. Only a purely-local absolute path against a local base is
// left unchanged.
func resolveStylesheetLocation(base, loc string) string {
	if base == "" {
		return loc
	}
	// uripath.IsAbsolutePath recognizes both POSIX- and Windows-absolute shapes
	// regardless of GOOS, so a purely-local absolute loc against a local base is
	// left unchanged on every OS.
	if uripath.URIScheme(base) != "" || !uripath.IsAbsolutePath(loc) {
		return resolveRelativeURI(base, loc)
	}

	return loc
}

type transformOptionFunc func(*transformFnConfig)

func (f transformOptionFunc) applyTransform(c *transformFnConfig) { f(c) }

type transformRequest struct {
	options               xdm.MapItem
	stylesheetLoc         string
	packageName           string
	packageVersion        string
	stylesheetBaseURI     string
	initialTemplate       string
	initialMode           string
	initialFunction       string
	deliveryFormat        string
	baseOutputURI         string
	initialMatchSelection xdm.Sequence
	sourceNode            xdm.Sequence
	globalContextItem     xdm.Sequence
}

func newTransformRequest(options xdm.MapItem, baseURI string) transformRequest {
	request := transformRequest{
		options:               options,
		stylesheetLoc:         transformStringOption(options, transformOptionStylesheetLocation),
		packageName:           transformStringOption(options, transformOptionPackageName),
		packageVersion:        transformStringOption(options, transformOptionPackageVersion),
		initialTemplate:       transformQNameOption(options, transformOptionInitialTemplate),
		initialMode:           transformQNameOption(options, transformOptionInitialMode),
		initialFunction:       transformQNameOption(options, transformOptionInitialFunction),
		deliveryFormat:        transformStringOption(options, transformOptionDeliveryFormat),
		baseOutputURI:         transformStringOption(options, transformOptionBaseOutputURI),
		stylesheetBaseURI:     transformStringOption(options, transformOptionStylesheetBaseURI),
		initialMatchSelection: transformMapSeq(options, transformOptionInitialMatchSelection),
		sourceNode:            transformMapSeq(options, transformOptionSourceNode),
		globalContextItem:     transformMapSeq(options, transformOptionGlobalContextItem),
	}
	if request.baseOutputURI != "" {
		request.baseOutputURI = canonicalResultURIKey(request.baseOutputURI, baseURI)
	}

	return request
}

func (request transformRequest) newInvocation(ctx context.Context, cfg *transformFnConfig, staticParamValues map[string]xdm.Sequence) *transformConfig {
	outputBaseURI := request.baseOutputURI
	if outputBaseURI == "" {
		outputBaseURI = cfg.baseURI
	}

	invocation := &transformConfig{
		initialTemplate:    request.initialTemplate,
		initialMode:        request.initialMode,
		initialFunction:    request.initialFunction,
		baseOutputURI:      request.baseOutputURI,
		outputBaseURI:      outputBaseURI,
		uriResolver:        cfg.innerURIResolver,
		collectionResolver: cfg.collectionResolver,
		maxResourceBytes:   cfg.maxResourceBytes,
		parseOptions:       cfg.parseOptions,
		rawCapture:         true,
		rawSequence:        true,
		valueResults:       make(map[string]ValueResult),
	}
	if invocation.collectionResolver == nil {
		invocation.collectionResolver = xpath.EvaluationCollections(ctx)
	}

	if transformOptionPresent(request.globalContextItem) {
		invocation.globalContextItem = request.globalContextItem.Get(0)
	}

	request.applyParameters(invocation, staticParamValues)

	return invocation
}

func (request transformRequest) applyParameters(fnTransformCfg *transformConfig, staticParamValues map[string]xdm.Sequence) {
	stylesheetParamsSeq := transformMapSeq(request.options, transformOptionStylesheetParams)
	templateParamsSeq := transformMapSeq(request.options, transformOptionTemplateParams)
	tunnelParamsSeq := transformMapSeq(request.options, transformOptionTunnelParams)
	functionParamsSeq := transformMapSeq(request.options, transformOptionFunctionParams)
	// Apply map-valued options from the fn:transform options map.
	for _, mp := range []struct {
		seq    xdm.Sequence
		target *map[string]xdm.Sequence
	}{
		{stylesheetParamsSeq, &fnTransformCfg.sequenceParams},
		{templateParamsSeq, &fnTransformCfg.initialTemplateParams},
		{tunnelParamsSeq, &fnTransformCfg.initialTemplateTunnel},
	} {
		if mp.seq == nil || xdm.SequenceLen(mp.seq) == 0 {
			continue
		}

		sm, ok := mp.seq.Get(0).(xdm.MapItem)
		if !ok {
			continue
		}

		params := make(map[string]xdm.Sequence, sm.Size())
		_ = sm.ForEach(func(key xdm.AtomicValue, value xdm.Sequence) error {
			if name, err := paramKeyToClark(key); err == nil {
				params[name] = value
			}

			return nil
		})
		*mp.target = params
	}

	// F&O 3.1 supplies these two parameter maps to either template entry.
	// The selected entry owns any changes it makes while binding them.
	fnTransformCfg.initialModeParams = fnTransformCfg.initialTemplateParams
	fnTransformCfg.initialModeTunnel = fnTransformCfg.initialTemplateTunnel

	// Merge static params as runtime params so the externally supplied
	// values override the compiled select="..." defaults at runtime.
	// Explicit stylesheet-params take precedence over static-params.
	if len(staticParamValues) > 0 {
		if fnTransformCfg.sequenceParams == nil {
			fnTransformCfg.sequenceParams = make(map[string]xdm.Sequence, len(staticParamValues))
		}

		for name, val := range staticParamValues {
			if _, exists := fnTransformCfg.sequenceParams[name]; !exists {
				fnTransformCfg.sequenceParams[name] = val
			}
		}
	}

	// Apply function-params (array of sequences) for initial-function.
	if functionParamsSeq != nil && xdm.SequenceLen(functionParamsSeq) > 0 {
		if arr, ok := functionParamsSeq.Get(0).(xdm.ArrayItem); ok {
			fnTransformCfg.initialFunctionParams = arr.Members()
		}
	}
}

func (request transformRequest) prepareSource(invocation *transformConfig) *xdm.Document {
	var sourceDoc *xdm.Document

	var sourceNode xdm.Node

	if transformOptionPresent(request.sourceNode) {
		if item, ok := request.sourceNode.Get(0).(xdm.NodeItem); ok {
			sourceNode = item.Node
			sourceDoc = owningDocument(item.Node)
		}
	}

	if _, provided := request.options.Get(xdm.AtomicValue{TypeName: xdm.TypeString, Value: transformOptionInitialMatchSelection}); provided {
		if xdm.SequenceLen(request.initialMatchSelection) == 1 {
			if item, ok := request.initialMatchSelection.Get(0).(xdm.NodeItem); ok {
				if owner := owningDocument(item.Node); owner != nil {
					sourceDoc = owner
				}
			}
		}

		invocation.initialMatchSelection = request.initialMatchSelection
		if invocation.initialMatchSelection == nil {
			invocation.initialMatchSelection = xdm.ItemSlice{}
		}
	} else if sourceNode != nil {
		if _, document := sourceNode.(*xdm.Document); !document {
			invocation.initialMatchSelection = request.sourceNode
		}
	}

	// Only source-node supplies the default global context. An initial match
	// selection drives template matching independently (F&O 3.1 §16.3.2).
	if invocation.globalContextItem == nil {
		if sourceNode != nil {
			invocation.globalContextItem = xdm.NodeItem{Node: xdm.DocumentRoot(sourceNode)}
		} else {
			invocation.globalContextAbsent = true
		}
	}

	return sourceDoc
}

func (request transformRequest) deliver(ctx context.Context, resultDoc *xdm.Document, cfg *transformConfig) (xdm.MapItem, error) {
	key := xdm.AtomicValue{TypeName: xdm.TypeString, Value: transformPrimaryResultKey}
	if request.baseOutputURI != "" {
		key.Value = request.baseOutputURI
	}

	if request.deliveryFormat == transformSerialized {
		return request.deliverSerialized(ctx, resultDoc, cfg, key)
	}

	execution := &Execution{Primary: ValueResult{Document: resultDoc, Items: cfg.rawCapturedItems, Output: cfg.resolvedOutputDef}, Secondary: cfg.valueResults}

	if request.deliveryFormat != lexicon.OutputRaw {
		var forceTree *bool

		if request.deliveryFormat == transformDeliveryDocument {
			enabled := true
			forceTree = &enabled
		}

		var err error

		execution, err = NormalizeExecution(ctx, execution, forceTree, request.baseOutputURI)
		if err != nil {
			return xdm.MapItem{}, err
		}
	}

	var result xdm.MapItem

	for _, uri := range slices.Sorted(maps.Keys(execution.Secondary)) {
		value := execution.Secondary[uri]
		result = result.Put(xdm.AtomicValue{TypeName: xdm.TypeString, Value: uri}, value.Items)
	}

	return finishTransformMap(result, key, execution.Primary.Items), nil
}

// Keep map traversal and post-processing deterministic. Visit secondary
// documents in URI order before the implicit principal result. An explicit
// result at the principal URI already supplies that entry.
func finishTransformMap(result xdm.MapItem, key xdm.AtomicValue, primary xdm.Sequence) xdm.MapItem {
	if _, found := result.Get(key); found {
		return result
	}

	return result.Put(key, primary)
}

// deliverSerialized uses the same complete value sequences and serializer as
// the public XSLT API, including JSON/adaptive results with no document tree.
func (request transformRequest) deliverSerialized(ctx context.Context, doc *xdm.Document, cfg *transformConfig, key xdm.AtomicValue) (xdm.MapItem, error) {
	params := transformMapSeq(request.options, transformOptionSerializationParams)

	output, err := applySerializationParams(ctx, cfg.resolvedOutputDef, params)
	if err != nil {
		return xdm.MapItem{}, err
	}

	result := xdm.MapItem{}

	value := ValueResult{Document: doc, Items: cfg.rawCapturedItems, Output: output}

	s, err := serializeDeliveredValue(ctx, value)
	if err != nil {
		return xdm.MapItem{}, err
	}

	for _, uri := range slices.Sorted(maps.Keys(cfg.valueResults)) {
		s, err := serializeDeliveredValue(ctx, cfg.valueResults[uri])
		if err != nil {
			return xdm.MapItem{}, err
		}

		result = result.Put(xdm.AtomicValue{TypeName: xdm.TypeString, Value: uri}, xdm.SingleString(s))
	}

	return finishTransformMap(result, key, xdm.SingleString(s)), nil
}

func transformQNameOption(options xdm.MapItem, key string) string {
	seq := transformMapSeq(options, key)
	if !transformOptionPresent(seq) {
		return ""
	}

	value, err := xpath.AtomizeItem(seq.Get(0))
	if err != nil {
		return ""
	}

	if value.TypeName == xdm.TypeQName {
		if name, ok := value.Value.(xdm.QNameValue); ok {
			if name.URI != "" {
				return xdm.ClarkName(name.URI, name.Local)
			}

			return name.Local
		}
	}

	text, err := xpath.AtomicToString(value)
	if err != nil {
		return ""
	}

	return text
}

func serializeDeliveredValue(ctx context.Context, value ValueResult) (string, error) {
	var buf bytes.Buffer
	if err := SerializeValue(ctx, &buf, value); err != nil {
		return "", transformFailure(ctx, err, "fn:transform: serialization error: %v", err)
	}

	return buf.String(), nil
}

// applySerializationParams applies only validated supplied parameters over base.
// Empty-sequence values reset inherited values; empty maps and explicit false
// remain supplied values. QName/name sets and character maps retain augmentation.
func applySerializationParams(ctx context.Context, base *OutputDef, seq xdm.Sequence) (*OutputDef, error) {
	if !transformOptionPresent(seq) {
		return base, nil
	}

	params, ok := seq.Get(0).(xdm.MapItem)
	if !ok || xdm.SequenceLen(seq) != 1 {
		return nil, dynamicError(lexicon.ErrXPTY0004, "serialization-params requires one map")
	}

	validated, err := xpath.ReadSerializationParameterMap(ctx, params, xpathProfile31)
	if err != nil {
		return nil, err
	}

	out := cloneOutputDef(base)
	if out == nil {
		out = defaultOutputDef()
	}

	_, versionExplicit := validated.Strings[lexicon.SerializationVersion]
	for _, name := range validated.Reset {
		versionExplicit = versionExplicit || name == lexicon.SerializationVersion
		resetSerializationParam(out, name)
	}

	for name, value := range validated.Booleans {
		(&parameterDocumentValues{output: out}).applyBoolean(name, value)
	}

	for name, value := range validated.Strings {
		(&parameterDocumentValues{output: out}).applyString(name, value)
	}

	out.CDATASections = unionOutputNames(out.CDATASections, validated.Names[lexicon.SerializationCDATASectionElements])

	out.SuppressIndentation = unionOutputNames(out.SuppressIndentation, validated.Names[lexicon.SerializationSuppressIndentation])
	if validated.CharactersSet {
		if out.ResolvedCharMap == nil {
			out.ResolvedCharMap = make(map[rune]string, len(validated.Characters))
		}

		maps.Copy(out.ResolvedCharMap, validated.Characters)
	}

	if !versionExplicit && out.VersionRaw == "" && out.MethodExplicit && (out.Method == lexicon.MethodHTML || out.Method == lexicon.MethodXHTML) {
		out.Version = ""
	}

	return out, nil
}

// resetSerializationParam resets a recognized serialization parameter (by local
// name) to its serialization default on out. An unrecognized name is ignored.
func resetSerializationParam(out *OutputDef, name string) {
	switch name {
	case lexicon.SerializationMethod:
		out.Method = lexicon.MethodXML
		out.MethodExplicit = false
	case lexicon.SerializationIndent:
		out.Indent = false
	case lexicon.SerializationAllowDuplicateNames:
		out.AllowDuplicateNames = false
	case lexicon.SerializationEscapeURIAttributes:
		out.EscapeURIAttributes = nil
	case lexicon.SerializationIncludeContentType:
		out.IncludeContentType = nil
	case lexicon.SerializationOmitXMLDeclaration:
		out.OmitDeclaration = false
		out.OmitDeclarationExplicit = false
	case lexicon.SerializationByteOrderMark:
		out.ByteOrderMark = false
	case lexicon.SerializationUndeclarePrefixes:
		out.UndeclarePrefixes = false
	case lexicon.SerializationEncoding:
		out.Encoding = lexicon.EncodingUTF8U
	case lexicon.SerializationVersion:
		out.Version, out.VersionRaw = "", ""
	case lexicon.SerializationStandalone:
		out.Standalone = ""
	case lexicon.SerializationMediaType:
		out.MediaType = ""
	case lexicon.SerializationDoctypePublic:
		out.DoctypePublic = ""
	case lexicon.SerializationDoctypeSystem:
		out.DoctypeSystem = ""
	case lexicon.SerializationItemSeparator:
		out.ItemSeparator, out.ItemSeparatorAbsent = nil, true
	case lexicon.SerializationCDATASectionElements:
		out.CDATASections = nil
	case lexicon.SerializationSuppressIndentation:
		out.SuppressIndentation = nil
	case lexicon.SerializationUseCharacterMaps:
		out.UseCharacterMaps, out.ResolvedCharMap = nil, nil
	case lexicon.SerializationNormalizationForm:
		out.NormalizationForm = ""
	case lexicon.SerializationHTMLVersion:
		out.HTMLVersion = ""
	case lexicon.SerializationJSONNodeOutputMethod:
		out.JSONNodeOutputMethod = lexicon.MethodXML
	}
}

func transformStringOption(options xdm.MapItem, key string) string {
	value, _ := transformSeqString(transformMapSeq(options, key))
	return value
}

// owningDocument walks up from n to the document that contains it,
// returning nil when n is not part of any document.
func owningDocument(n xdm.Node) *xdm.Document {
	for n != nil {
		if d, ok := n.(*xdm.Document); ok {
			return d
		}

		n = n.Parent()
	}

	return nil
}

// transformOptionPresent reports whether a sequence-valued fn:transform option
// is present and non-empty.
func transformOptionPresent(seq xdm.Sequence) bool {
	return seq != nil && xdm.SequenceLen(seq) > 0
}

// transformMapSeq returns the raw sequence bound to a string-keyed fn:transform
// option, or nil when the key is absent.
func transformMapSeq(m xdm.MapItem, key string) xdm.Sequence {
	seq, ok := m.Get(xdm.AtomicValue{TypeName: xdm.TypeString, Value: key})
	if !ok {
		return nil
	}

	return seq
}

// transformSeqBool extracts a single boolean item or an accepted string/untypedAtomic
// spelling: true, false, 1, 0, yes or no. Unsupported values return ok=false. The
// yes/no forms are host option aliases rather than xs:boolean lexical forms.
func transformSeqBool(seq xdm.Sequence) (bool, bool) {
	if !transformOptionPresent(seq) {
		return false, false
	}

	av, err := xpath.AtomizeItem(seq.Get(0))
	if err != nil {
		return false, false
	}

	if b, ok := av.Value.(bool); ok {
		return b, true
	}

	if av.TypeName != xdm.TypeString && av.TypeName != xdm.TypeUntypedAtomic {
		return false, false
	}

	s, err := xpath.AtomicToString(av)
	if err != nil {
		return false, false
	}

	return parseXSDBool(s)
}

// transformSeqString extracts a string value from a single-item sequence,
// reporting whether extraction succeeded.
func transformSeqString(seq xdm.Sequence) (string, bool) {
	if !transformOptionPresent(seq) {
		return "", false
	}

	av, err := xpath.AtomizeItem(seq.Get(0))
	if err != nil {
		return "", false
	}

	s, err := xpath.AtomicToString(av)
	if err != nil {
		return "", false
	}

	return s, true
}
