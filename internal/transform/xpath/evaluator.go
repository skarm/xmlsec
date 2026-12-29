// Derived from lestrrat-go/helium at 7362c0a70122a757780f4d0b545a9b370dead6ab.
// Copyright (c) 2015 lestrrat. MIT License; see licenses/MIT-helium.txt at the repository root.

package xpath

import (
	"context"
	"errors"
	"io"
	"maps"
	"time"

	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/transform/unparsedtext"
	"github.com/skarm/xmlsec/internal/transform/xdm"
)

var errTailCall = errors.New("xpath: function tail call deferred to host")

// TailCallHandler may accept a static function call in tail position after
// ordinary argument evaluation, function resolution and conversion.
type TailCallHandler func(function Function, args []xdm.Sequence, cost TailResultCost) bool

// TailResultCost records the result processing a terminal call defers.
// Carriers counts the call and its enclosing XPath result expressions.
// LetScans counts the let expressions that would accumulate the result, and
// LetLimit is the collection limit they share.
type TailResultCost struct {
	Carriers, LetScans, LetLimit int
}

type deferStaticCall func(Function, []xdm.Sequence) bool

// Initial focus defaults are independent position/count values. Positive
// configured positions override their default; size zero selects its default,
// while a negative size retains the host's absent-context-size convention.
const (
	defaultFocusPosition     = 1
	defaultFocusSize         = 1
	configuredPositionFloor  = 0
	defaultFocusSizeSelector = 0
)

// Only positive configured node limits override the package default. This zero
// threshold selects a default, unlike the disabled-bound convention in append
// helpers. Static reference analysis retains at least one logical work operation.
const (
	configuredNodeLimitFloor   = 0
	minimumStaticReferenceWork = 1
)

// DefaultEvaluatorOptions is the zero value — all setters clone by default.
const DefaultEvaluatorOptions EvaluatorOption = 0

// EvaluatorOption controls Evaluator construction behavior.
type EvaluatorOption uint32

const (
	// EvalBorrowing makes all setters skip map/slice cloning.
	// The caller must not mutate borrowed data for the lifetime of
	// derived evaluators, contexts, and eval states.
	EvalBorrowing EvaluatorOption = 1 << iota
	// EvalXSLTMapConstructor selects the duplicate-key diagnostic of XSLT
	// 3.0 §21.4 for map constructors embedded in stylesheet expressions.
	EvalXSLTMapConstructor
)

// Evaluator configures evaluation of compiled XPath expressions. Fluent methods return
// updated copies. Each Evaluate call creates its own mutable evaluation context.
// Supplied nodes and values must remain unchanged during evaluation; callbacks and
// writers shared across evaluations must be safe for concurrent use.
type Evaluator struct {
	// cfg retains configuration copied by fluent setters; evaluation creates separate
	// mutable state.
	cfg *evaluatorCfg
}

type evaluatorCfg struct {
	// uriResolver authorizes and opens external document and text resources.
	uriResolver URIResolver
	// resourceReads shares invocation-local resource access accounting with the host.
	resourceReads unparsedtext.ResourceReadPolicy
	// collectionResolver supplies host-defined collections without implicit retrieval.
	collectionResolver CollectionResolver
	// contextItem supplies an explicit non-node focus when configured.
	contextItem xdm.Item
	// variableResolver resolves variables absent from explicit bindings.
	variableResolver VariableResolver
	// functionResolver resolves host functions absent from explicit registrations.
	functionResolver FunctionResolver
	// schemaDeclarations supplies optional internal type metadata; it does not enable
	// public schema awareness.
	schemaDeclarations SchemaDeclarations
	// traceWriter receives fn:trace output; nil discards it.
	traceWriter io.Writer
	// runtime owns synchronized caches and reusable resources shared by configuration
	// copies.
	runtime *evaluationRuntime
	// namespaces supplies prefix bindings when the expression has no bound context.
	namespaces map[string]string
	// defaultXMLNamespace retains the host XML default for unbound expressions.
	defaultXMLNamespace string
	// variables retains immutable variable sequences keyed by expanded name.
	variables   map[string]xdm.Sequence
	varScope    *variableScope             // root scope built once from variables by Variables(); shared read-only by every evaluation
	functions   map[string]Function        // unqualified calls
	functionsNS map[QualifiedName]Function // namespaced calls
	// currentTime fixes the dynamic clock when non-nil; otherwise evaluation selects its
	// own current time.
	currentTime *time.Time
	// implicitTimezone supplies the dynamic timezone for values without one.
	implicitTimezone *time.Location
	// defaultDecimal overrides the unnamed decimal format when supplied.
	defaultDecimal *DecimalFormat
	// decimalFormats retains named decimal formats by expanded QName.
	decimalFormats map[QualifiedName]DecimalFormat

	// typeAnnotations supplies optional node type metadata from an internal host.
	typeAnnotations        map[xdm.Node]string
	nilledElements         map[xdm.Node]struct{} // elements whose xsi:nil="true" was confirmed by XSD validation
	schemaValues           map[xdm.Node]*xdm.ValidatedValue
	validationIdentities   [2]any
	schemaAware            bool
	jsonDocumentValidator  func(context.Context, *xdm.Document) (*xdm.Document, error)
	preservedIDAnnotations map[xdm.Node]string   // ID/IDREF annotations preserved after input-type-annotations="strip"
	idNodes                map[xdm.Node]struct{} // PSVI is-id nodes (from xsd validation); supplements the type-annotation is-id check for list/union types
	// docOrder optionally shares synchronized document-order indexes across evaluations.
	docOrder *DocOrderCache
	// parseOptions selects XML limits, byte encodings and DTD policy for parsed
	// resources.
	parseOptions *xdm.ParseOptions
	// defaultLanguage supplies the default language for formatting functions.
	defaultLanguage string
	// defaultCollation selects comparison behavior when no static collation is bound.
	defaultCollation string
	// baseURI supplies the static retrieval base for unbound expressions.
	baseURI string
	// opLimit selects the evaluation operation budget.
	opLimit int
	// position supplies the initial focus position.
	position int
	// size supplies the initial focus size.
	size             int
	maxNodes         int   // 0 means use the package default (maxNodeSetLength)
	maxResourceBytes int64 // per-resource read cap for fn:unparsed-text / fn:doc / fn:json-doc; 0 = unparsedtext default
	// options selects configuration borrowing and cloning behavior.
	options EvaluatorOption
	// strictPrefixes requests rejection of unresolved namespace prefixes.
	strictPrefixes bool
	// qnameValueNoDefaultNS suppresses the default namespace when resolving host QName
	// values.
	qnameValueNoDefaultNS bool
	// allowXML11Chars permits XML 1.1 character handling where the host authorizes it.
	allowXML11Chars bool
	xpath10Compat   bool // XPath 1.0 compatibility mode (XSLT backwards-compatible processing)
}

// resultBox holds the Result Evaluate returns and the node list it may
// refer to.
type resultBox struct {
	result Result
	nodes  resultNodes
}

// NewEvaluator creates a new Evaluator with the given options.
// Use DefaultEvaluatorOptions for safe cloning behavior.
// Use EvalBorrowing for internal callers that own their data.
func NewEvaluator(flags EvaluatorOption) Evaluator {
	return Evaluator{cfg: &evaluatorCfg{options: flags, runtime: &evaluationRuntime{}}}
}

// Namespaces binds namespace prefixes to URIs for the evaluation.
// The map is cloned unless EvalBorrowing is set.
func (e Evaluator) Namespaces(ns map[string]string) Evaluator {
	out := e.clone()
	if out.borrowing() {
		out.cfg.namespaces = ns
	} else {
		out.cfg.namespaces = maps.Clone(ns)
	}

	return out
}

// DefaultXMLNamespace supplies the XML default for host expressions without a
// bound namespace context. Bound expressions retain their declaration context.
func (e Evaluator) DefaultXMLNamespace(uri string) Evaluator {
	out := e.clone()
	out.cfg.defaultXMLNamespace = uri

	return out
}

// Variables sets the variable bindings for the evaluation, keyed by
// expanded-QName string. The map is cloned (each value deep-copied) unless
// EvalBorrowing is set, in which case the caller must not mutate it for the
// lifetime of derived evaluators.
func (e Evaluator) Variables(vars map[string]xdm.Sequence) Evaluator {
	out := e.clone()
	if out.borrowing() {
		out.cfg.variables = vars
	} else {
		out.cfg.variables = cloneVariableMap(vars)
	}
	// Build the root variable scope once here instead of per evaluation. A
	// variableScope is never mutated after construction (evaluation only links
	// new child scopes to it), so every evaluation can share it.
	out.cfg.varScope = newVariableScope(out.cfg.variables)

	return out
}

// Functions sets the user-defined functions for the evaluation: byLocal is
// consulted for unqualified calls, byQName for namespaced calls. Both maps are
// cloned unless EvalBorrowing is set.
func (e Evaluator) Functions(byLocal map[string]Function, byQName map[QualifiedName]Function) Evaluator {
	out := e.clone()
	if out.borrowing() {
		out.cfg.functions = byLocal
		out.cfg.functionsNS = byQName
	} else {
		out.cfg.functions = maps.Clone(byLocal)
		out.cfg.functionsNS = maps.Clone(byQName)
	}

	return out
}

// VariableResolver sets a callback for lazy variable resolution.
func (e Evaluator) VariableResolver(r VariableResolver) Evaluator {
	out := e.clone()
	out.cfg.variableResolver = r

	return out
}

// FunctionResolver sets a callback for lazy function resolution.
func (e Evaluator) FunctionResolver(r FunctionResolver) Evaluator {
	out := e.clone()
	out.cfg.functionResolver = r

	return out
}

// OpLimit sets the maximum number of operations before evaluation aborts.
func (e Evaluator) OpLimit(limit int) Evaluator {
	out := e.clone()
	out.cfg.opLimit = limit

	return out
}

// CurrentTime sets the dynamic current time for fn:current-dateTime etc.
func (e Evaluator) CurrentTime(now time.Time) Evaluator {
	out := e.clone()
	t := now
	out.cfg.currentTime = &t

	return out
}

// ImplicitTimezone sets the implicit timezone for the dynamic context.
func (e Evaluator) ImplicitTimezone(loc *time.Location) Evaluator {
	out := e.clone()
	out.cfg.implicitTimezone = loc

	return out
}

// DefaultLanguage sets the default language for fn:default-language.
func (e Evaluator) DefaultLanguage(lang string) Evaluator {
	out := e.clone()
	out.cfg.defaultLanguage = lang

	return out
}

// DefaultCollation sets the default collation URI.
func (e Evaluator) DefaultCollation(uri string) Evaluator {
	out := e.clone()
	out.cfg.defaultCollation = uri

	return out
}

// DefaultDecimalFormat sets the unnamed decimal format.
func (e Evaluator) DefaultDecimalFormat(df DecimalFormat) Evaluator {
	out := e.clone()
	cp := df
	out.cfg.defaultDecimal = &cp

	return out
}

// NamedDecimalFormats sets named decimal formats.
// The map is cloned unless EvalBorrowing is set.
func (e Evaluator) NamedDecimalFormats(dfs map[QualifiedName]DecimalFormat) Evaluator {
	out := e.clone()
	if out.borrowing() {
		out.cfg.decimalFormats = dfs
	} else {
		out.cfg.decimalFormats = maps.Clone(dfs)
	}

	return out
}

// BaseURI sets the static base URI for resolving relative URIs.
func (e Evaluator) BaseURI(uri string) Evaluator {
	out := e.clone()
	out.cfg.baseURI = uri

	return out
}

// ParseOptions selects XML limits, base URI, permitted encodings and DTD policy for
// parse-xml, parse-xml-fragment and doc. External DTD retrieval requires an explicit
// opener in the options.
func (e Evaluator) ParseOptions(p xdm.ParseOptions) Evaluator {
	out := e.clone()
	out.cfg.parseOptions = &p

	return out
}

// URIResolver sets a custom URI resolver for fn:unparsed-text, fn:doc, etc.
func (e Evaluator) URIResolver(r URIResolver) Evaluator {
	out := e.clone()
	out.cfg.uriResolver = r

	return out
}

// ResourceReads installs the current host invocation's read/write guard.
func (e Evaluator) ResourceReads(policy unparsedtext.ResourceReadPolicy) Evaluator {
	out := e.clone()
	out.cfg.resourceReads = policy

	return out
}

// CollectionResolver sets a custom resolver for fn:collection.
func (e Evaluator) CollectionResolver(r CollectionResolver) Evaluator {
	out := e.clone()
	out.cfg.collectionResolver = r

	return out
}

// MaxResourceBytes sets the maximum number of bytes read from a single
// external resource fetched through the URIResolver by
// fn:unparsed-text, fn:unparsed-text-lines, fn:unparsed-text-available,
// fn:doc, fn:doc-available, and fn:json-doc. A value of 0 selects the default cap; a
// negative value disables the bound. Reads exceeding the cap fail before an unbounded body is
// buffered. fn:unparsed-text and fn:unparsed-text-lines
// surface the over-cap error as FOUT1170 (fn:unparsed-text-available returns
// false); fn:doc and fn:json-doc surface it as a retrieval error (FODC0002),
// and fn:doc-available returns false.
func (e Evaluator) MaxResourceBytes(n int64) Evaluator {
	out := e.clone()
	out.cfg.maxResourceBytes = n

	return out
}

// Position sets the initial context position.
func (e Evaluator) Position(pos int) Evaluator {
	out := e.clone()
	out.cfg.position = pos

	return out
}

// Size sets the initial context size.
func (e Evaluator) Size(size int) Evaluator {
	out := e.clone()
	out.cfg.size = size

	return out
}

// ContextItem sets the context item to an atomic value instead of a node.
func (e Evaluator) ContextItem(item xdm.Item) Evaluator {
	out := e.clone()
	out.cfg.contextItem = item

	return out
}

// Focus sets the whole dynamic focus — context item, context position, and
// context size — in one step. It gives the same configuration as
// ContextItem(item).Position(position).Size(size) but copies the evaluator
// configuration once instead of three times, for callers that set a new focus
// on every evaluation. A nil item leaves the context to the node passed to
// Evaluate, a nonpositive position and zero size select the default of 1. A negative size
// represents an absent context size (for a streamable XSLT merge action), or
// a size supplied on demand when set to DeferredFocusSize with a provider.
func (e Evaluator) Focus(item xdm.Item, position, size int) Evaluator {
	out := e.clone()
	out.cfg.contextItem = item
	out.cfg.position = position
	out.cfg.size = size

	return out
}

// TypeAnnotations sets the type annotation map for schema-aware evaluation.
// The map is cloned unless EvalBorrowing is set.
func (e Evaluator) TypeAnnotations(annotations map[xdm.Node]string) Evaluator {
	out := e.clone()
	if out.borrowing() {
		out.cfg.typeAnnotations = annotations
	} else {
		out.cfg.typeAnnotations = maps.Clone(annotations)
	}

	return out
}

// NilledElements sets the set of element nodes whose xsi:nil="true" was
// confirmed valid by XSD validation (the element declaration is nillable). It
// makes fn:nilled return true for those elements, gives them the empty typed
// value () under fn:data / atomization (a nilled element has no typed value),
// and excludes them from an element(name, type) instance-of test (a nilled
// element matches element(name, type?) but not element(name, type)). The map is
// cloned unless EvalBorrowing is set. Non-schema-aware evaluation leaves it nil
// and behavior is unchanged.
func (e Evaluator) NilledElements(nodes map[xdm.Node]struct{}) Evaluator {
	out := e.clone()
	if out.borrowing() {
		out.cfg.nilledElements = nodes
	} else {
		out.cfg.nilledElements = maps.Clone(nodes)
	}

	return out
}

// SchemaValues supplies typed values produced by validation of this exact view.
func (e Evaluator) SchemaValues(values map[xdm.Node]*xdm.ValidatedValue) Evaluator {
	out := e.clone()
	out.cfg.schemaValues = values

	return out
}

// ValidationIdentities accepts the immutable metadata of documents validated
// by the selected schema or produced by the schema-aware host.
func (e Evaluator) ValidationIdentities(schema, host any) Evaluator {
	out := e.clone()
	out.cfg.validationIdentities = [2]any{schema, host}

	return out
}

// SchemaAware enables typed results of the standard function library even
// when the application or stylesheet has no additional schema declarations.
func (e Evaluator) SchemaAware(validateJSON func(context.Context, *xdm.Document) (*xdm.Document, error)) Evaluator {
	out := e.clone()
	out.cfg.schemaAware = true
	out.cfg.jsonDocumentValidator = validateJSON

	return out
}

// PreservedIDAnnotations sets the preserved ID/IDREF annotations map for use
// by fn:id and fn:idref when input-type-annotations="strip" has removed the
// regular type annotations. The is-id and is-idref properties are preserved
// per the XSLT spec even when type annotations are stripped.
func (e Evaluator) PreservedIDAnnotations(annotations map[xdm.Node]string) Evaluator {
	out := e.clone()
	if out.borrowing() {
		out.cfg.preservedIDAnnotations = annotations
	} else {
		out.cfg.preservedIDAnnotations = maps.Clone(annotations)
	}

	return out
}

// IDNodes sets the PSVI is-id node set for schema-aware fn:id / fn:element-with-id.
// A node in this set is treated as an is-id node in addition to those whose type
// annotation is xs:ID or derived from it, so a schema-validated element/attribute
// whose is-id property arises from a SINGLETON list of xs:ID or a union that
// selects an xs:ID-derived member (neither of which is a name-level subtype of
// xs:ID) is recognized. The map is cloned unless EvalBorrowing is set.
func (e Evaluator) IDNodes(ids map[xdm.Node]struct{}) Evaluator {
	out := e.clone()
	if out.borrowing() {
		out.cfg.idNodes = ids
	} else {
		out.cfg.idNodes = maps.Clone(ids)
	}

	return out
}

// SchemaDeclarations sets the schema declarations provider.
func (e Evaluator) SchemaDeclarations(d SchemaDeclarations) Evaluator {
	out := e.clone()
	out.cfg.schemaDeclarations = d

	return out
}

// StrictPrefixes disables the default prefix→namespace fallback.
func (e Evaluator) StrictPrefixes() Evaluator {
	out := e.clone()
	out.cfg.strictPrefixes = true

	return out
}

// QNameValueNoDefaultNamespace makes the atomization of a QName/NOTATION-typed
// node resolve an UNPREFIXED lexical value to NO namespace, instead of the node's
// in-scope default namespace. This is XSD value-space semantics — a QName VALUE,
// unlike an element/attribute NAME, does not pick up the default namespace — used
// by xsd assertion evaluation. Off by default, so general XPath/XQuery and XSLT
// atomization keep resolving an unprefixed QName value against the default
// namespace.
func (e Evaluator) QNameValueNoDefaultNamespace() Evaluator {
	out := e.clone()
	out.cfg.qnameValueNoDefaultNS = true

	return out
}

// AllowXML11Chars enables XML 1.1 restricted characters.
func (e Evaluator) AllowXML11Chars() Evaluator {
	out := e.clone()
	out.cfg.allowXML11Chars = true

	return out
}

// XPath10Compat enables XPath 1.0 compatibility mode, the evaluation semantics
// selected by XSLT backwards-compatible processing (an effective [xsl:]version
// below 2.0). When on: a single-item function parameter supplied more than one
// item keeps only the first; an xs:string(?) parameter coerces its value with
// fn:string and an xs:double(?)/xs:numeric parameter with fn:number (lexically
// invalid or empty → NaN); arithmetic operands are converted to xs:double
// (division by zero yields ±INF, non-numeric operands NaN); and general
// comparisons apply the 1.0 boolean/numeric/string conversion rules. Off by
// default, so ordinary XPath 3.1 / XSLT 3.0 / XSD evaluation is unchanged.
func (e Evaluator) XPath10Compat() Evaluator {
	out := e.clone()
	out.cfg.xpath10Compat = true

	return out
}

// DocOrderCache attaches a shared document-order cache.
func (e Evaluator) DocOrderCache(cache *DocOrderCache) Evaluator {
	out := e.clone()
	out.cfg.docOrder = cache

	return out
}

// TraceWriter sets the destination for fn:trace output. Nil discards trace output. A
// writer shared by concurrent evaluations must be safe for concurrent use.
func (e Evaluator) TraceWriter(w io.Writer) Evaluator {
	out := e.clone()
	out.cfg.traceWriter = w

	return out
}

// Evaluate evaluates the compiled expression against the given context node.
// ctx is used for cancellation/deadlines only, not for configuration.
func (e Evaluator) Evaluate(ctx context.Context, expr *Expression, node xdm.Node) (*Result, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	if expr == nil {
		return nil, errors.New("xpath: expression has no compiled program")
	}

	// A bare context item needs no variable scopes, document caches or runtime
	// state. XSLT evaluates it once per selected item. Keep annotated nodes on
	// the normal path, where nodeItemFor supplies their complete type metadata.
	if expr.deferred == nil && expr.program != nil && expr.program.stream.isContextItem &&
		(e.cfg == nil || e.cfg.typeAnnotations == nil && e.cfg.validationIdentities == [2]any{} && !e.cfg.schemaAware) {
		var item xdm.Item
		if e.cfg != nil {
			item = e.cfg.contextItem
		}

		if item == nil {
			if xdm.IsNilNode(node) {
				return nil, &xdm.Error{Code: lexicon.ErrXPDY0002, Message: errMsgContextItemAbsent}
			}

			item = xdm.NodeItem{Node: node}
		}

		if value, ok := item.(xdm.AtomicValue); ok {
			if err := ChargeNumber(ctx, value); err != nil {
				return nil, err
			}
		}

		return &Result{seq: xdm.ItemSlice{item}}, nil
	}

	ec, err := e.prepareEvaluation(ctx, expr, node)
	if err != nil {
		return nil, err
	}

	seq, nodes, isNodes, err := expr.evaluate(ctx, ec)
	if err != nil {
		return nil, err
	}

	if !isNodes {
		return &Result{seq: seq}, nil
	}
	// One allocation holds the Result and its node list.
	box := &resultBox{nodes: resultNodes{nodes: nodes}}
	box.result.seq = &box.nodes

	return &box.result, nil
}

// ValidateExpression checks all static references against this evaluator's
// explicit variables and functions, including references in unevaluated branches.
// Host languages use this after compiling dynamically supplied expression text.
func (e Evaluator) ValidateExpression(ctx context.Context, expr *Expression) error {
	if err := expr.requireCompiledProgram(); err != nil {
		return err
	}

	ec := e.newEvalCtx(nil)
	bindInvocationScope(ctx, ec)

	ec.version = expr.version

	if expr.staticCollation != "" {
		ec.defaultCollation = expr.staticCollation
	}

	if expr.staticNamespaces != nil {
		ec.defaultXMLNamespace = expr.defaultXMLNamespace
		ec.namespaces = expr.staticNamespaces
	}

	applyBudget(ctx, ec)

	if err := expr.prefixPlan.Validate(ec.namespaces, ec.strictPrefixes, ec.schemaDeclarations, ec.version); err != nil {
		return err
	}

	collector := staticRefCollector{bound: map[string]int{}, namespaces: ec.namespaces}
	collector.walk(expr.astExpr())

	if err := ec.countOps(ctx, max(minimumStaticReferenceWork, collector.visits)); err != nil {
		return err
	}

	if ec.schemaDeclarations == nil {
		if len(collector.schemaComponentTests) > 0 {
			return &xdm.Error{Code: lexicon.ErrXPST0008, Message: "no schema declarations in the static context"}
		}

		for _, typ := range collector.typeNames {
			if typ.URI != NSXS || (!knownXSTypeForVersion(typ.Name, ec.version) && typ.Name != lexicon.TypeAnyType && typ.Name != lexicon.TypeAnySimpleType && typ.Name != lexicon.TypeUntyped) {
				return &xdm.Error{Code: errCodeXPST0051, Message: "unknown type in the static context: " + typ.Name}
			}
		}
	}

	for _, name := range collector.freeVars {
		if _, exists := ec.vars.Lookup(VariableKey(name, ec.namespaces)); !exists {
			return &xdm.Error{Code: lexicon.ErrXPST0008, Message: "undeclared variable: $" + name}
		}
	}

	for _, function := range collector.funcNames {
		if _, err := resolveFunctionByURIInfo(ctx, ec, function.URI, function.Name, function.Arity); err != nil {
			return err
		}
	}

	return nil
}

// EvaluateTailCall evaluates expr, allowing the host to take over a static
// call that supplies the expression's entire result. When deferred is true,
// the handler accepted that call and there is no expression value yet.
func (e Evaluator) EvaluateTailCall(ctx context.Context, expr *Expression, node xdm.Node, tail TailCallHandler) (seq xdm.Sequence, deferred bool, err error) {
	ec, err := e.prepareEvaluation(ctx, expr, node)
	if err != nil {
		return nil, false, err
	}

	machine := vm{program: expr.program}

	seq, err = machine.evalTailExpr(ctx, ec, compiledExprRef{index: expr.program.root}, tail, TailResultCost{Carriers: 1})
	if errors.Is(err, errTailCall) {
		return nil, true, nil
	}

	return seq, false, err
}

// EvaluateEBV evaluates the compiled expression against the given context
// node and returns the effective boolean value of its result (XPath 3.1
// §2.4.3): the value and errors that Evaluate followed by Result.EBV give.
// ctx is used for cancellation/deadlines only, not for configuration.
//
// Because only the boolean is needed, a location path or path expression
// E1/path that is the whole expression stops at the first node it selects,
// as it does in a predicate or as the argument of fn:exists. When it stops
// early, the OpLimit and node-set-limit errors and the predicate errors
// (XPath 3.1 §2.3.4) of the nodes it did not reach do not fire. A node
// result never builds node items, with or without type annotations.
func (e Evaluator) EvaluateEBV(ctx context.Context, expr *Expression, node xdm.Node) (bool, error) {
	ec, err := e.prepareEvaluation(ctx, expr, node)
	if err != nil {
		return false, err
	}

	return expr.program.executeEBV(ctx, ec)
}

// EvaluateRangeOperands checks the operands of a compiled integer range
// without constructing its sequence when the host discards every item.
func (e Evaluator) EvaluateRangeOperands(ctx context.Context, expr *Expression, node xdm.Node) error {
	ec, err := e.prepareEvaluation(ctx, expr, node)
	if err != nil {
		return err
	}

	program := expr.program
	machine := vm{program: program}
	plan := machine.rangePlan(ec, compiledExprRef{index: program.root})

	if plan == nil || plan.leaf == nil {
		return errors.New("xpath: expression is not an integer range")
	}

	_, err = machine.evalRangePlan(ctx, ec, plan)

	return err
}

func (e Evaluator) prepareEvaluation(ctx context.Context, expr *Expression, node xdm.Node) (*evalContext, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	if err := expr.requireCompiledProgram(); err != nil {
		return nil, err
	}

	ec := e.newEvalCtx(node)
	bindInvocationScope(ctx, ec)

	ec.version = expr.version

	if expr.staticCollation != "" {
		ec.defaultCollation = expr.staticCollation
	}

	if expr.staticNamespaces != nil {
		ec.defaultXMLNamespace = expr.defaultXMLNamespace
		ec.namespaces = expr.staticNamespaces
	}

	if expr.version == xpathVersion10 {
		ec.xpath10Compat = true
	}

	applyBudget(ctx, ec)

	if err := expr.prefixPlan.Validate(ec.namespaces, expr.staticNamespaces != nil || ec.strictPrefixes || ec.version == xpathVersion10, ec.schemaDeclarations, ec.version); err != nil {
		return nil, err
	}

	return ec, nil
}

func (e Evaluator) borrowing() bool {
	return e.cfg != nil && e.cfg.options&EvalBorrowing != 0
}

func (e Evaluator) clone() Evaluator {
	if e.cfg == nil {
		return Evaluator{cfg: &evaluatorCfg{runtime: &evaluationRuntime{}}}
	}

	cp := *e.cfg

	return Evaluator{cfg: &cp}
}

func (e Evaluator) newEvalCtx(node xdm.Node) *evalContext {
	opCount := 0

	cfg := e.cfg
	if cfg == nil {
		cfg = &evaluatorCfg{runtime: &evaluationRuntime{}}
	}

	maxNodes := maxNodeSetLength
	if cfg.maxNodes > configuredNodeLimitFloor {
		maxNodes = cfg.maxNodes
	}

	ec := &evalContext{
		node:              node,
		runtime:           cfg.runtime,
		invocation:        &invocationState{},
		position:          defaultFocusPosition,
		size:              defaultFocusSize,
		opCount:           &opCount,
		maxNodes:          maxNodes,
		docCache:          make(map[string]xdm.Node),
		documentSnapshots: &documentSnapshotStore{},
	}

	if ec.runtime == nil {
		ec.runtime = &evaluationRuntime{}
	}

	// namespaces
	ec.namespaces = cfg.namespaces
	ec.defaultXMLNamespace = cfg.defaultXMLNamespace

	// variables: the root scope is built once by Variables() and shared.
	ec.vars = cfg.varScope

	// functions
	ec.functions = cfg.functions
	ec.fnsNS = cfg.functionsNS

	// resolvers
	ec.variableResolver = cfg.variableResolver
	ec.functionResolver = cfg.functionResolver
	ec.uriResolver = cfg.uriResolver
	ec.resourceReads = cfg.resourceReads
	ec.collectionResolver = cfg.collectionResolver
	ec.maxResourceBytes = cfg.maxResourceBytes
	ec.parseOptions = cfg.parseOptions

	// limits
	ec.opLimit = cfg.opLimit
	ec.maxRecursionDepth = DefaultMaxRecursionDepth

	// time
	if cfg.currentTime != nil {
		ec.currentTime = cfg.currentTime
	} else {
		now := time.Now()
		ec.currentTime = &now
	}

	ec.implicitTimezone = cfg.implicitTimezone

	// locale / formatting
	ec.defaultLanguage = cfg.defaultLanguage

	ec.defaultCollation = cfg.defaultCollation
	if cfg.defaultDecimal != nil {
		df := *cfg.defaultDecimal
		ec.defaultDecimalFormat = &df
	}

	ec.decimalFormats = cfg.decimalFormats

	// base URI
	ec.baseURI = cfg.baseURI

	// schema / typing
	ec.typeAnnotations = cfg.typeAnnotations
	ec.nilledElements = cfg.nilledElements
	ec.schemaValues = cfg.schemaValues
	ec.validationIdentities = cfg.validationIdentities
	ec.schemaAware = cfg.schemaAware
	ec.jsonDocumentValidator = cfg.jsonDocumentValidator
	ec.schemaDeclarations = cfg.schemaDeclarations
	ec.preservedIDAnnotations = cfg.preservedIDAnnotations
	ec.idNodes = cfg.idNodes
	ec.strictPrefixes = cfg.strictPrefixes
	ec.qnameValueNoDefaultNS = cfg.qnameValueNoDefaultNS
	ec.allowXML11Chars = cfg.allowXML11Chars
	ec.xsltMapConstructor = cfg.options&EvalXSLTMapConstructor != 0
	ec.xpath10Compat = cfg.xpath10Compat

	// dynamic focus overrides
	if cfg.position > configuredPositionFloor {
		ec.position = cfg.position
	}

	if cfg.size != defaultFocusSizeSelector {
		ec.size = cfg.size
	}

	if cfg.contextItem != nil {
		ec.contextItem = cfg.contextItem

		ec.node = nil
		if item, ok := cfg.contextItem.(xdm.NodeItem); ok {
			ec.node = item.Node
		}
	}
	// Allocate a private document-order cache only when no shared one is
	// configured.
	ec.docOrder = cfg.docOrder
	if ec.docOrder == nil {
		ec.docOrder = &xdm.DocOrderCache{}
	}

	ec.traceWriter = cfg.traceWriter

	return ec
}

// cloneVariableMap deep-copies a variable binding map, copying each Sequence
// value (preserving the previous Variables.Clone semantics).
func cloneVariableMap(vars map[string]xdm.Sequence) map[string]xdm.Sequence {
	if vars == nil {
		return nil
	}

	cp := make(map[string]xdm.Sequence, len(vars))
	for name, seq := range vars {
		cp[name] = xdm.CloneSequence(seq)
	}

	return cp
}
