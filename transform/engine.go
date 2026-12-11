package transform

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/nilcheck"
	"github.com/skarm/xmlsec/internal/transform/pattern"
	"github.com/skarm/xmlsec/internal/transform/xdm"
	"github.com/skarm/xmlsec/internal/transform/xpath"
	"github.com/skarm/xmlsec/reference"
	"github.com/skarm/xmlsec/resource"
	"github.com/skarm/xmlsec/xsd"
)

// Zero engine limit fields select these per-invocation defaults. The default
// load, output and work caps cover the pinned XSLT catalog self-checks. The
// node cap covers the largest QT3 map result, including its values.
const (
	defaultInputBytes    = 8 << 20
	defaultResourceBytes = 32 << 20
	defaultResourceLoads = 6_832
	defaultProgramBytes  = 64 << 10
	defaultOutputBytes   = 48_949_386
	defaultNodes         = 999_999
	defaultOperations    = 54_851_990
	defaultDepth         = 128
	defaultTimeout       = 20 * time.Second
	maximumDepth         = 512
)

var (
	// ErrInput reports invalid API input or an invalid zero-value handle.
	ErrInput = errors.New("transform: invalid input")
	// ErrUnsupported reports an unsupported language version or optional feature.
	ErrUnsupported = errors.New("transform: unsupported feature")
	// ErrLimit reports exhaustion of an invocation's resource budget.
	ErrLimit = errors.New("transform: resource limit exceeded")
	// ErrResource reports unavailable or disallowed external resources.
	ErrResource = resource.ErrResource
)

// Limits bounds XPath and XSLT compilation and execution. Zero fields select
// defaults; negative values are rejected. MaxNodes also bounds intermediate
// sequences and trees.
type Limits struct {
	// MaxInputBytes bounds XML input and each resolved resource; the default is 8 MiB.
	MaxInputBytes int
	// MaxResourceBytes bounds aggregate external bytes per invocation; the default is 32 MiB.
	MaxResourceBytes int
	// MaxResources bounds external resource loads per invocation; the default is 6,832.
	MaxResources int
	// MaxProgramBytes bounds a program's source; the default is 64 KiB.
	MaxProgramBytes int
	// MaxOutputBytes bounds serialized output and intermediate value sizes;
	// the default is 48,949,386 bytes. Numeric magnitudes use binary bytes (at least one
	// per integer; decimals count numerator plus denominator). Evaluated numeric
	// occurrences and temporaries share the cumulative string/tree budget.
	// Preflight bounds can exceed reduced results; see docs/transforms.md.
	MaxOutputBytes int
	// MaxNodes bounds input trees, intermediate collections and results; the default is 999,999.
	MaxNodes int
	// MaxOperations bounds evaluation work; the default is 54,851,990 operations.
	MaxOperations int
	// MaxDepth bounds XML depth and evaluation recursion; the default is 128,
	// and values above 512 are rejected.
	MaxDepth int
	// Timeout bounds each compilation or invocation; the default is 20 seconds.
	// Zero selects that default and does not disable the deadline.
	// Trusted AllowedPrograms compilation uses at least three seconds per program;
	// the configured timeout still applies to each runtime invocation.
	Timeout time.Duration
	// MaxAttributesPerElement bounds attributes and namespace declarations per
	// element when parsing XML or checking an existing snapshot; the default is 128.
	MaxAttributesPerElement int
	// MaxInScopeNamespaces bounds namespace bindings visible on each XML
	// element, including the implicit xml binding; the default is 256.
	MaxInScopeNamespaces int
}

// DefaultLimits returns an independent set of bounded defaults.
func DefaultLimits() Limits {
	xmlLimits := document.DefaultLimits()

	return Limits{
		MaxInputBytes: defaultInputBytes, MaxResourceBytes: defaultResourceBytes,
		MaxResources: defaultResourceLoads, MaxProgramBytes: defaultProgramBytes,
		MaxOutputBytes: defaultOutputBytes, MaxNodes: defaultNodes,
		MaxOperations: defaultOperations, MaxDepth: defaultDepth, Timeout: defaultTimeout,
		MaxAttributesPerElement: xmlLimits.MaxAttributesPerElement,
		MaxInScopeNamespaces:    xmlLimits.MaxInScopeNamespaces,
	}
}

// Config supplies immutable engine policy and explicit resource adapters.
// The engine performs no implicit file or network access. Resolver can be called
// concurrently and must honor its context.
type Config struct {
	// Limits bounds compilation, evaluation, resources and serialization. Zero fields
	// select defaults.
	Limits Limits
	// XMLSchemaVersion selects builtin datatype lexical rules and the regular
	// expression range grammar. Zero selects XMLSchema11. This does not enable
	// XML Schema validation or schema-aware XPath/XSLT.
	XMLSchemaVersion XMLSchemaVersion
	// Schema selects an explicitly compiled schema for schema-aware XPath and
	// XSLT. Use ValidateXML to supply a typed XML document to those operations.
	Schema *xsd.Schema
	// EnableXPathSchemaAwareness enables the typed results defined by the
	// standard function library even without application schema declarations.
	EnableXPathSchemaAwareness bool
	// EnableXSLTSchemaImports admits XSLT schema-aware processing with inline
	// schemas and schema resources authorized by Resolver. Basic XSLT and
	// the XMLDSig transform profile never load these schemas implicitly.
	EnableXSLTSchemaImports bool
	// AllowXML11 enables XML 1.1 declarations in language inputs and XML 1.1
	// code points in standalone XPath's codepoints-to-string. The XMLDSig
	// transform parser continues to use XML 1.0.
	AllowXML11 bool
	// EnableXSLTAssertions enables xsl:assert for direct XSLT invocations.
	// Nested fn:transform calls use their own enable-assertions option, default false.
	EnableXSLTAssertions bool
	// DisableXSLTDynamicEvaluation statically disables xsl:evaluate in compiled
	// stylesheets and nested transforms. xsl:fallback remains available.
	DisableXSLTDynamicEvaluation bool
	// EnableXSLTLegacyExtensions exposes Saxon 6 output as an alias of
	// xsl:result-document and EXSLT node-set as an XDM identity function.
	// The modern XSLT processors opt in independently of standalone XPath.
	EnableXSLTLegacyExtensions bool
	// AllowSingleByteEncodings permits ASCII-compatible IANA single-byte XML
	// encodings in addition to UTF-8/UTF-16. Raw and decoded bytes share the
	// input limit. Engine.Parse and the XMLDSig input profile remain DTD-free.
	AllowSingleByteEncodings bool
	// Functions registers callbacks by expanded name. Construction copies the registry.
	// Callbacks must honor context and support concurrent calls.
	Functions []Function
	// PackageResolver enables xsl:use-package. Nil disables package loading.
	PackageResolver PackageResolver
	// CollectionResolver supplies collection() and uri-collection(), including
	// the default collection. Nil leaves collections unavailable.
	CollectionResolver CollectionResolver
	// Resolver authorizes external byte resources. Nil disables resource access.
	Resolver Resolver
	// Environment supplies explicit environment-variable bindings. Construction copies the
	// map and never reads the process environment implicitly.
	Environment map[string]string
	// AllowedPrograms authorizes exact XMLDSig 1.0 transform programs. This application
	// allowlist is independent of Functions registration.
	// NewEngine compiles each program with a timeout of max(Limits.Timeout, 3s),
	// sharing its compilation budget across all expressions in that program.
	AllowedPrograms []reference.Transform
}

// Resolver supplies application-approved bytes for imports and URI functions.
// Implementations must support concurrent calls and honor cancellation while
// resolving and reading. The engine closes every non-nil returned stream,
// including a stream returned with an error.
type Resolver = resource.Resolver

// ResolverFunc adapts a function to Resolver.
type ResolverFunc = resource.ResolverFunc

// Engine retains immutable policy for compilation and execution. Construct it with
// NewEngine; its zero value is invalid.
type Engine struct {
	// packages is the application adapter for explicitly enabled stylesheet
	// packages.
	packages PackageResolver
	// collections is the application adapter for XPath collections.
	collections CollectionResolver
	// functions indexes snapshotted callbacks by expanded function name.
	functions map[xpath.QualifiedName]xpath.Function
	// functionNames indexes callbacks by their expanded-name string representation.
	functionNames map[string]xpath.Function
	// limits retains normalized compilation and invocation budgets.
	limits Limits
	// resolver is the explicit external-resource adapter; nil grants no resource
	// access.
	resolver Resolver
	// environment is the snapshotted environment exposed to transformations.
	environment map[string]string
	// v1 retains the compatibility processor for version 1.0 semantics.
	v1 *v1Processor
	// xmlSchemaVersion selects builtin datatype and regular-expression rules.
	xmlSchemaVersion XMLSchemaVersion
	// schema supplies explicitly selected type declarations.
	schema *xsd.Schema
	// xpathSchemaAware enables the schema-aware standard function library.
	xpathSchemaAware bool
	// xsltSchemaImports permits a stylesheet to import additional schemas.
	xsltSchemaImports bool
	// allowXML11 admits the XML 1.1 language input profile.
	allowXML11 bool
	// xsltAssertions enables xsl:assert for direct invocations.
	xsltAssertions bool
	// xsltDynamicEvaluationDisabled statically disables xsl:evaluate, including
	// nested transforms.
	xsltDynamicEvaluationDisabled bool
	xsltLegacyExtensions          bool
	// allowSingleByteEncodings permits the configured legacy XML input encodings.
	allowSingleByteEncodings bool
}

// Error identifies a failed operation and retains its XPath, XSLT or application
// error code when available. errors.Is preserves underlying cancellation and
// resource-limit errors.
type Error struct {
	// Operation identifies the library operation that failed.
	Operation string
	// Code is the local part of the XPath, XSLT or application error code,
	// or empty when none is available. CodeName also preserves its namespace.
	Code string
	// name retains the expanded XPath or XSLT error code.
	name Name
	// cause retains the wrapped execution or policy error.
	cause error
	// messages retains xsl:message diagnostics produced before failure.
	messages []Message
	// streamedSourceDocument records a completed bounded secondary input read.
	streamedSourceDocument bool
}

// NewEngine validates policy and returns a reusable engine. Config{} is valid.
func NewEngine(config Config) (*Engine, error) {
	if config.XMLSchemaVersion == 0 {
		config.XMLSchemaVersion = XMLSchema11
	}

	if config.XMLSchemaVersion != XMLSchema10 && config.XMLSchemaVersion != XMLSchema11 {
		return nil, wrap(opConfigure, ErrInput)
	}

	limits := config.Limits
	d := DefaultLimits()

	fields := []struct {
		value    *int
		fallback int
	}{
		{
			value:    &limits.MaxInputBytes,
			fallback: d.MaxInputBytes,
		},
		{
			value:    &limits.MaxResourceBytes,
			fallback: d.MaxResourceBytes,
		},
		{
			value:    &limits.MaxResources,
			fallback: d.MaxResources,
		},
		{
			value:    &limits.MaxProgramBytes,
			fallback: d.MaxProgramBytes,
		},
		{
			value:    &limits.MaxOutputBytes,
			fallback: d.MaxOutputBytes,
		},
		{
			value:    &limits.MaxNodes,
			fallback: d.MaxNodes,
		},
		{
			value:    &limits.MaxOperations,
			fallback: d.MaxOperations,
		},
		{
			value:    &limits.MaxDepth,
			fallback: d.MaxDepth,
		},
		{
			value:    &limits.MaxAttributesPerElement,
			fallback: d.MaxAttributesPerElement,
		},
		{
			value:    &limits.MaxInScopeNamespaces,
			fallback: d.MaxInScopeNamespaces,
		},
	}

	for _, field := range fields {
		if *field.value < 0 {
			return nil, wrap(opConfigure, ErrInput)
		}

		if *field.value == 0 {
			*field.value = field.fallback
		}
	}

	if limits.Timeout < 0 || limits.MaxDepth > maximumDepth {
		return nil, wrap(opConfigure, ErrInput)
	}

	if limits.Timeout == 0 {
		limits.Timeout = d.Timeout
	}

	if nilcheck.IsNil(config.Resolver) {
		config.Resolver = nil
	}

	e := &Engine{limits: limits, resolver: config.Resolver, environment: maps.Clone(config.Environment), allowSingleByteEncodings: config.AllowSingleByteEncodings, xmlSchemaVersion: config.XMLSchemaVersion, xsltAssertions: config.EnableXSLTAssertions, xsltDynamicEvaluationDisabled: config.DisableXSLTDynamicEvaluation, xsltLegacyExtensions: config.EnableXSLTLegacyExtensions}

	e.schema, e.allowXML11 = config.Schema, config.AllowXML11
	e.xpathSchemaAware = config.EnableXPathSchemaAwareness

	e.xsltSchemaImports = config.EnableXSLTSchemaImports
	if !nilcheck.IsNil(config.CollectionResolver) {
		e.collections = config.CollectionResolver
	}

	if !nilcheck.IsNil(config.PackageResolver) {
		e.packages = config.PackageResolver
	}

	if err := e.registerFunctions(config.Functions); err != nil {
		return nil, wrap(opConfigure, err)
	}

	if len(config.AllowedPrograms) > 0 {
		var err error

		e.v1, err = newV1Processor(e, config.AllowedPrograms)
		if err != nil {
			return nil, wrap("approve XMLDSig transforms", err)
		}
	}

	return e, nil
}

// Messages returns an owned copy of XSLT diagnostics emitted before failure.
// It exposes no partial primary or secondary result.
func (e *Error) Messages() []Message {
	if e == nil {
		return nil
	}

	return slices.Clone(e.messages)
}

// Error implements error.
func (e *Error) Error() string {
	if e.Code != "" {
		return fmt.Sprintf("transform %s [%s]: %v", e.Operation, e.Code, e.cause)
	}

	return fmt.Sprintf("transform %s: %v", e.Operation, e.cause)
}

// Unwrap exposes the original cause.
func (e *Error) Unwrap() error { return e.cause }

// CodeName returns the expanded error QName, or a zero Name when no code exists.
// Standard codes use http://www.w3.org/2005/xqt-errors. Application errors may
// use another namespace, including the empty namespace.
func (e *Error) CodeName() Name {
	if e == nil || e.Code == "" {
		return Name{}
	}

	if e.name.Local != "" {
		return e.name
	}

	if detail, ok := errors.AsType[*xdm.Error](e.cause); ok {
		name := detail.CodeQName()
		if name.Local != "" {
			return Name{Space: name.URI, Local: name.Local}
		}
	}

	return Name{Space: xpath.NSErr, Local: e.Code}
}

func (e *Engine) invocation(ctx context.Context) (context.Context, context.CancelFunc, error) {
	if e == nil || e.limits.MaxNodes == 0 || ctx == nil {
		return nil, nil, ErrInput
	}

	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}

	// Keep the deadline outside the invocation values: hot cancellation checks
	// can read it directly instead of traversing every value wrapper. Capture
	// its start first so policy setup still counts toward the same timeout.
	deadline := time.Now().Add(e.limits.Timeout)
	ctx = xpath.WithFunctions(ctx, nil)
	ctx = context.WithValue(ctx, resourceBudgetKey{}, &resourceBudget{bytes: e.limits.MaxResourceBytes, loads: e.limits.MaxResources})
	ctx = xpath.WithEnvironment(ctx, e.environment)
	ctx = xpath.WithBudget(ctx, e.limits.MaxOperations, e.limits.MaxNodes, e.limits.MaxOutputBytes, e.limits.MaxDepth)
	ctx, cancel := context.WithDeadline(ctx, deadline)

	return ctx, cancel, nil
}

// xmlLimits projects normalized engine policy onto the shared XML parser and
// immutable snapshot checker. Other XML limits keep their document defaults.
func (l Limits) xmlLimits() document.Limits {
	limits := document.DefaultLimits()
	limits.MaxBytes = l.MaxInputBytes
	limits.MaxDepth = l.MaxDepth
	limits.MaxNodes = l.MaxNodes
	limits.MaxAttributesPerElement = l.MaxAttributesPerElement
	limits.MaxInScopeNamespaces = l.MaxInScopeNamespaces

	return limits
}

func (e *Engine) parseOptions() xdm.ParseOptions {
	return xdm.ParseOptions{Limits: e.limits.xmlLimits(), AllowSingleByteEncodings: e.allowSingleByteEncodings, AllowRelativeNamespaces: true}
}

func (e *Engine) inputParseOptions() xdm.ParseOptions {
	options := e.parseOptions()
	options.AllowXML11 = e.allowXML11

	return options
}

// Language parsing supports DTD semantics; security snapshots and approved
// XMLDSig transforms keep parseOptions' DTD-free input policy.
func (e *Engine) languageParseOptions() xdm.ParseOptions {
	options := e.inputParseOptions()
	options.AllowDTD = true
	options.DTDOpen = resourceAdapter{engine: e}.Resolve

	return options
}

// executionControlCause carries public limits across the internal callback and
// resource interfaces, where language handlers must not recover from exhaustion.
func executionControlCause(err error) error {
	if errors.Is(err, ErrLimit) && !errors.Is(err, xpath.ErrBudget) {
		return errors.Join(xpath.ErrBudget, err)
	}

	return err
}

func wrap(operation string, err error) error {
	if err == nil {
		return nil
	}

	code := ""
	if xp, ok := errors.AsType[*xdm.Error](err); ok {
		code = xp.CodeQName().Local
	}

	if errors.Is(err, pattern.ErrLimit) || errors.Is(err, xpath.ErrBudget) || errors.Is(err, xpath.ErrOpLimit) || errors.Is(err, xpath.ErrRecursionLimit) || errors.Is(err, xpath.ErrNodeSetLimit) || errors.Is(err, document.ErrLimit) {
		err = errors.Join(ErrLimit, err)
	}

	return &Error{Operation: operation, Code: code, cause: err}
}
