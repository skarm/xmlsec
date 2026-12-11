package transform

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"

	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/transform/xdm"
	"github.com/skarm/xmlsec/internal/transform/xpath"
	"github.com/skarm/xmlsec/internal/xmlchar"
	"github.com/skarm/xmlsec/transform/internal/schematypes"
)

// XMLSchemaVersion selects the datatype and regex edition used by an engine.
type XMLSchemaVersion uint8

const (
	// XMLSchema10 rejects +INF, year zero and malformed xs:anyURI escapes;
	// regular expressions use XML Schema 1.0 character range syntax.
	XMLSchema10 XMLSchemaVersion = 10
	// XMLSchema11 permits +INF, year zero and the wider xs:anyURI lexical space;
	// regular expressions use XML Schema 1.1 character range syntax.
	XMLSchema11 XMLSchemaVersion = 11
)

// XPathVersion selects the expression grammar and function library for compilation.
type XPathVersion uint8

const (
	// XPath10 selects XPath 1.0 grammar, functions and IEEE 754 semantics.
	XPath10 XPathVersion = 10
	// XPath20 selects XPath 2.0.
	XPath20 XPathVersion = 20
	// XPath30 selects XPath 3.0.
	XPath30 XPathVersion = 30
	// XPath31 selects XPath 3.1.
	XPath31 XPathVersion = 31
)

// XPathOptions sets the static compilation context. XPath 1.0 rejects a default
// element namespace.
type XPathOptions struct {
	// DefaultCollation selects a supported collation; empty uses Unicode codepoint order.
	DefaultCollation string
	// Version defaults to XPath31.
	Version XPathVersion
	// XPath10Compatibility enables the XPath 1.0 compatibility property in a
	// modern grammar. Zero retains ordinary XPath 2.0+ conversion rules.
	XPath10Compatibility bool
	// Namespaces maps prefixes to namespace URIs and is copied during compilation.
	// The empty prefix sets the default element namespace in XPath 2.0 and newer.
	Namespaces map[string]string
	// BaseURI resolves relative URI references. Empty leaves the static base URI absent.
	BaseURI string
	// DecimalFormats supplies static fn:format-number formats in XPath 3.0/3.1.
	// A zero Name selects the unnamed format. Property names follow the standard
	// decimal-format declaration (for example "decimal-separator" and "NaN").
	// Omitted properties use standard defaults. Maps are copied at compilation;
	// invalid names or properties report ErrInput. XPath 1.0/2.0 reject this option.
	DecimalFormats map[Name]map[string]string
}

// XPathContext supplies variables and initial focus for one invocation.
// In XPath 2.0 and later, Variables must bind every free variable, including those
// in unselected branches. An expression that needs no context item accepts a nil
// document and an absent ContextItem.
type XPathContext struct {
	// Context supplies invocation time, timezone, language and trace output.
	Context DynamicContext
	// Variables binds free variables by expanded name for this invocation.
	Variables Bindings
	// ContextItem overrides the document argument. A zero Value leaves it unspecified.
	ContextItem Value
	// Position sets the initial focus position. Zero selects one. Negative Position
	// or Size and an effective position greater than size are rejected.
	Position int
	// Size sets the initial focus size. Zero selects one.
	Size int
}

// XPath retains an immutable compiled expression and the engine policy that governs
// its execution.
type XPath struct {
	// namespaces retains the compiled expression's static prefix bindings.
	namespaces map[string]string
	// freeVariables lists external variables required by the compiled expression.
	freeVariables []string
	// engine retains immutable policy and application adapters for evaluation.
	engine *Engine
	// expression is the compiled XPath program.
	expression *xpath.Expression
	// evaluator retains the evaluation strategy selected for this program.
	evaluator xpath.Evaluator
	// version selects the expression's XPath language semantics.
	version XPathVersion
}

// Version reports the compiled language version.
func (q *XPath) Version() XPathVersion {
	if q == nil {
		return 0
	}

	return q.version
}

// Evaluate evaluates the reusable program with an independent dynamic context.
// The returned sequence owns its values and never exposes mutable XML nodes.
func (q *XPath) Evaluate(ctx context.Context, d *Document, options XPathContext) (Sequence, error) {
	if q == nil || q.expression == nil {
		return Sequence{}, wrap(opEvaluateXPath, ErrInput)
	}

	ctx, cancel, err := q.engine.invocation(ctx)
	if err != nil {
		return Sequence{}, wrapXPath(opEvaluateXPath, err, q.version)
	}
	defer cancel()

	ctx = q.engine.languageContext(ctx)

	ctx, err = q.engine.dynamicContext(ctx, options.Context)
	if err != nil {
		return Sequence{}, wrapXPath(opEvaluateXPath, err, q.version)
	}

	variables, err := nativeBindings(ctx, options.Variables, q.engine.limits)
	if err != nil {
		return Sequence{}, wrapXPath(opEvaluateXPath, err, q.version)
	}

	for _, name := range q.freeVariables {
		if _, present := variables[name]; !present {
			return Sequence{}, wrapXPath(opEvaluateXPath, xpath.UndefinedVariableError(name, int(q.version)), q.version)
		}
	}

	if returned1, matched := evaluateVersion(ctx, q, variables, &options); matched {
		return Sequence{}, returned1
	}

	position, size, err := xpathFocusPosition(options)
	if err != nil {
		return Sequence{}, wrap(opEvaluateXPath, err)
	}

	evaluator := q.evaluator.Variables(variables).Position(position).Size(size).TraceWriter(io.Discard)
	if q.engine.resolver != nil {
		evaluator = evaluator.URIResolver(resourceAdapter{engine: q.engine})
	}

	var node xdm.Node

	if options.ContextItem.item != nil {
		if err := checkSequence(ctx, xdm.ItemSlice{options.ContextItem.item}, q.engine.limits, true); err != nil {
			return Sequence{}, wrapXPath(opEvaluateXPath, err, q.version)
		}

		evaluator = evaluator.ContextItem(options.ContextItem.item)
	} else if d != nil {
		if d.native == nil {
			return Sequence{}, wrap(opEvaluateXPath, ErrInput)
		}

		if err := checkInputDocument(ctx, d.native, q.engine.limits); err != nil {
			return Sequence{}, wrapXPath(opEvaluateXPath, err, q.version)
		}

		node = d.native
	}

	if q.engine.schema != nil && q.version != XPath10 {
		var metadata *xdm.DocumentValidation
		if selected, ok := options.ContextItem.item.(xdm.NodeItem); ok {
			metadata = selected.Node.OwnerDocument().Validation()
		} else if d != nil {
			metadata = d.native.Validation()
		}

		if metadata != nil && metadata.Identity != q.engine.schema &&
			metadata.Identity != q.engine && metadata.Identity != xpath.IntrinsicSchemaIdentity {
			return Sequence{}, wrapXPath(opEvaluateXPath, ErrInput, q.version)
		}
	}

	result, err := evaluator.Evaluate(ctx, q.expression, node)
	if err != nil {
		return Sequence{}, wrapXPath(opEvaluateXPath, errors.Join(err, ctx.Err()), q.version)
	}

	if err := checkSequence(ctx, result.Sequence(), q.engine.limits, false); err != nil {
		return Sequence{}, wrapXPath(opEvaluateXPath, err, q.version)
	}

	return ownSequence(result.Sequence()), nil
}

func xpathFocusPosition(options XPathContext) (int, int, error) {
	position, size := options.Position, options.Size
	if position < 0 || size < 0 {
		return 0, 0, ErrInput
	}

	if position == 0 {
		position = 1
	}

	if size == 0 {
		size = 1
	}

	if position > size {
		return 0, 0, ErrInput
	}

	return position, size, nil
}

func nativeBindings(ctx context.Context, bindings Bindings, limits Limits) (map[string]xdm.Sequence, error) {
	values := make(map[string]xdm.Sequence, len(bindings))
	checker := sequenceChecker{ctx: ctx, limits: limits, input: true}

	for name, value := range bindings {
		if !xpath.ValidNCName(name.Local) {
			return nil, fmt.Errorf("%w: invalid expanded name", ErrInput)
		}

		if err := checker.walk(value.items, 0); err != nil {
			return nil, err
		}

		values[expandedName(name)] = value.items
	}

	if err := xpath.ChargeString(ctx, checker.size); err != nil {
		return nil, err
	}

	return values, nil
}

func evaluateVersion(ctx context.Context, q *XPath, variables map[string]xdm.Sequence, options *XPathContext) (returned1 error, matched bool) {
	if q.version == XPath10 {
		for name, value := range variables {
			normalized, err := xpath.XPath10Value(ctx, value)
			if err != nil {
				return wrap(opEvaluateXPath, err), true
			}

			variables[name] = normalized
		}

		if options.ContextItem.item != nil {
			if _, ok := options.ContextItem.item.(xdm.NodeItem); !ok {
				return wrap(opEvaluateXPath, ErrInput), true
			}
		}
	}

	return
}

// CompileXPath compiles and validates an expression's static language context.
func (e *Engine) CompileXPath(ctx context.Context, source string, options XPathOptions) (*XPath, error) {
	ctx, cancel, err := e.invocation(ctx)
	if err != nil {
		return nil, wrapXPath(opCompileXPath, err, options.Version)
	}
	defer cancel()

	ctx = e.languageContext(ctx)

	if len(source) > e.limits.MaxProgramBytes {
		return nil, wrapXPath(opCompileXPath, ErrLimit, options.Version)
	}

	version := options.Version
	if version == 0 {
		version = XPath31
	}

	if version != XPath10 && version != XPath20 && version != XPath30 && version != XPath31 {
		return nil, wrapXPath(opCompileXPath, ErrUnsupported, options.Version)
	}

	namespaces, err := xpathCompileNamespaces(options, version)
	if err != nil {
		return nil, err
	}

	expression, err := xpath.NewCompiler().Context(ctx).Language(int(version), namespaces).Compile(source)
	if err != nil {
		return nil, wrapXPath(opCompileXPath, err, options.Version)
	}

	var schema xpath.SchemaDeclarations
	if e.schema != nil && version != XPath10 {
		schema = schematypes.Declarations{Schema: e.schema}
	}

	if err := expression.ValidateWithSchema(namespaces, schema); err != nil {
		return nil, wrapXPath(opCompileXPath, err, options.Version)
	}

	if err := xpath.CheckStandaloneSchemaFunctions(expression, namespaces, schema, e.functionNames); err != nil {
		return nil, wrapXPath(opCompileXPath, err, options.Version)
	}

	if err := ctx.Err(); err != nil {
		return nil, wrapXPath(opCompileXPath, err, options.Version)
	}

	if options.DefaultCollation != "" && !xpath.IsCollationSupported(options.DefaultCollation) {
		return nil, wrapXPath(opCompileXPath, ErrUnsupported, options.Version)
	}

	evaluator := xpath.NewEvaluator(xpath.DefaultEvaluatorOptions).Namespaces(namespaces).DefaultCollation(options.DefaultCollation).BaseURI(options.BaseURI).ParseOptions(e.languageParseOptions()).MaxResourceBytes(int64(e.limits.MaxInputBytes)).OpLimit(e.limits.MaxOperations)
	if schema != nil {
		evaluator = evaluator.SchemaDeclarations(schema).ValidationIdentities(e.schema, e)
	} else if e.xsltSchemaImports && version != XPath10 {
		evaluator = evaluator.ValidationIdentities(nil, e)
	}

	if (e.xpathSchemaAware || schema != nil) && version != XPath10 {
		evaluator = evaluator.SchemaAware(schematypes.ValidateJSONDocument)
	}

	if options.XPath10Compatibility {
		evaluator = evaluator.XPath10Compat()
	}

	if e.allowXML11 {
		evaluator = evaluator.AllowXML11Chars()
	}

	evaluator, err = e.xpathDecimalFormats(ctx, evaluator, options.DecimalFormats, version)
	if err != nil {
		return nil, wrapXPath(opCompileXPath, err, version)
	}

	if version == XPath31 {
		evaluator = evaluator.Functions(nil, map[xpath.QualifiedName]xpath.Function{
			{URI: xpath.NSFn, Name: "transform"}: e.transformFunction(options.BaseURI),
		})
	}

	var freeVariables []string

	if version != XPath10 {
		for _, name := range expression.StaticReferences(namespaces).FreeVariables {
			freeVariables = append(freeVariables, xpath.VariableKey(name, namespaces))
		}
	}

	if err := ctx.Err(); err != nil {
		return nil, wrapXPath(opCompileXPath, err, version)
	}

	return &XPath{engine: e, expression: expression, evaluator: evaluator, version: version, namespaces: namespaces, freeVariables: freeVariables}, nil
}

func xpathCompileNamespaces(options XPathOptions, version XPathVersion) (map[string]string, error) {
	namespaces := maps.Clone(options.Namespaces)
	if namespaces == nil {
		namespaces = make(map[string]string)
	}

	if version != XPath10 {
		for prefix, uri := range namespaces {
			namespaces[prefix] = xmlchar.CollapseSpace(uri)
		}

		if err := xpath.CheckStaticNamespaces(namespaces); err != nil {
			return nil, wrapXPath(opCompileXPath, err, version)
		}
	}

	namespaces[lexicon.PrefixXML] = lexicon.NamespaceXML
	if version == XPath10 && namespaces[""] != "" {
		return nil, wrapXPath(opCompileXPath, fmt.Errorf("%w: XPath 1.0 has no default element namespace", ErrInput), options.Version)
	}

	return namespaces, nil
}

// XPath 3.0/3.1 §2.3 requires XPDY0130 when an implementation limit is
// exceeded. Preserve more specific standard codes and the public ErrLimit cause.
func wrapXPath(operation string, err error, version XPathVersion) error {
	wrapped := wrap(operation, err)
	if version == 0 || version == XPath30 || version == XPath31 {
		if detail, ok := errors.AsType[*Error](wrapped); ok && detail.Code == "" && errors.Is(detail, ErrLimit) {
			detail.Code = "XPDY0130"
		}
	}

	return wrapped
}
