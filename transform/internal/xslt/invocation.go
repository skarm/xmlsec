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
	"sync"

	"github.com/skarm/xmlsec/internal/transform/xdm"
	"github.com/skarm/xmlsec/internal/transform/xpath"
)

// OnMultipleMatchMode controls behavior when multiple templates match.
type OnMultipleMatchMode uint8

const (
	// OnMultipleMatchDefault uses the stylesheet's declared behavior.
	OnMultipleMatchDefault OnMultipleMatchMode = iota
	// OnMultipleMatchUseLast selects the last matching template.
	OnMultipleMatchUseLast
	// OnMultipleMatchFail raises XTDE0540 on ambiguous matches.
	OnMultipleMatchFail
)

// String returns the stylesheet option spelling, or empty for the default mode.
func (m OnMultipleMatchMode) String() string {
	switch m {
	case OnMultipleMatchUseLast:
		return onMultipleMatchUseLast
	case OnMultipleMatchFail:
		return onNoMatchFail
	default:
		return ""
	}
}

// Invocation configures and executes an XSLT transformation.
// It is a value-style wrapper: fluent methods return updated copies
// and the original is never mutated. Terminal methods (Do, Serialize,
// WriteTo) create an internal execCtx immediately.
type Invocation struct {
	// cfg retains fluent configuration and synchronized output-definition state.
	cfg *invocationConfig
}

type invocationConfig struct {
	// matchSelection supplies the explicit initial apply-templates selection.
	matchSelection xdm.Sequence
	// msgHandler receives xsl:message content on the executing goroutine.
	msgHandler MessageHandler
	// onWarning receives mode warnings on the executing goroutine.
	onWarning func(string)
	// resultDocHandler receives secondary result trees and serialization settings.
	resultDocHandler ResultDocumentHandler
	// rawResultHandler receives principal XDM items before tree serialization.
	rawResultHandler RawResultHandler
	// primaryItemsHandler receives principal items retained for JSON or adaptive output.
	primaryItemsHandler PrimaryItemsHandler
	// annotationHandler receives optional internal type metadata when supplied.
	annotationHandler AnnotationHandler
	// collectionResolver supplies host-defined collections during execution.
	collectionResolver xpath.CollectionResolver
	// uriResolver authorizes and opens external resources used by dynamic functions.
	uriResolver xpath.URIResolver
	// traceWriter receives fn:trace output; nil discards it.
	traceWriter io.Writer
	// globalContextItem supplies the configured global focus independently of match
	// selection.
	globalContextItem xdm.Item
	// ss retains the immutable compiled stylesheet used by this invocation.
	ss *Stylesheet
	// source borrows the principal source document read-only.
	source *xdm.Document
	// parameters supplies external global parameter values.
	parameters *Parameters
	// tunnelParameters supplies tunnel parameters at invocation entry.
	tunnelParameters *Parameters
	// initialTemplateParams and initialModeParams hold non-tunnel
	// xsl:with-param values for the initial template/mode invocation.
	initialTemplateParams *Parameters
	// initialModeParams supplies non-tunnel parameters for the initial mode.
	initialModeParams *Parameters

	// parseOptions overrides inherited parsing limits, encodings and DTD policy.
	parseOptions *xdm.ParseOptions
	// resolved holds the effective output definition for the primary result
	// after a terminal method (Do/Serialize/WriteTo) completes. It is stored
	// behind a pointer with its own mutex so that concurrent terminal-method
	// calls on the same Invocation value (which share this *invocationConfig)
	// do not race when recording/reading the resolved output def.
	resolved *resolvedOutputState
	// initialTemplate identifies the expanded name used by named-template entry.
	initialTemplate string
	// initialFunction identifies the expanded name used by function entry.
	initialFunction string
	// mode identifies the initial apply-templates mode.
	mode string
	// baseOutputURI supplies the base for result URIs and current-output-uri().
	baseOutputURI       string
	globalContextSelect string // XPath for global context item (evaluated post-strip-space)
	// initialArgs supplies positional arguments for initial function entry.
	initialArgs      []xdm.Sequence
	maxResourceBytes int64 // per-resource read cap; 0 = inherit compiler/default, <0 = unbounded
	// globalContextAbsent distinguishes an explicitly absent global focus from an
	// unspecified one.
	globalContextAbsent bool
	// kind selects apply-templates, named-template or function entry.
	kind invocationKind
	// onMultipleMatch overrides ambiguity handling for matching templates.
	onMultipleMatch     OnMultipleMatchMode
	maxResourceBytesSet bool // true once MaxResourceBytes is explicitly configured
}

// invocationKind identifies the entry mode for a stylesheet invocation.
type invocationKind uint8

const (
	// invocationTransform is the default apply-templates entry with a source document.
	invocationTransform invocationKind = iota + 1
	// invocationApplyTemplates applies templates with explicit mode/selection control.
	invocationApplyTemplates
	// invocationCallTemplate calls a named template directly.
	invocationCallTemplate
	// invocationCallFunction calls a named function directly.
	invocationCallFunction
)

func newInvocation(ss *Stylesheet, kind invocationKind) Invocation {
	return Invocation{cfg: &invocationConfig{ss: ss, kind: kind, resolved: &resolvedOutputState{}}}
}

// SourceDocument sets the source document for the invocation.
// This is needed for CallTemplate/CallFunction when the transform
// requires a source document for fn:doc("") or similar.
func (inv Invocation) SourceDocument(doc *xdm.Document) Invocation {
	out := inv.clone()
	out.cfg.source = doc

	return out
}

// Mode sets the initial mode for template matching.
func (inv Invocation) Mode(name string) Invocation {
	out := inv.clone()
	out.cfg.mode = name

	return out
}

// Selection sets the initial match selection.
// Only valid for ApplyTemplates invocations; rejected at validation
// time for Transform, CallTemplate, and CallFunction.
func (inv Invocation) Selection(seq xdm.Sequence) Invocation {
	out := inv.clone()
	out.cfg.matchSelection = seq

	return out
}

// GlobalParameters sets the global stylesheet parameters.
// The Parameters collection is cloned.
func (inv Invocation) GlobalParameters(p *Parameters) Invocation {
	out := inv.clone()
	out.cfg.parameters = p.Clone()

	return out
}

// TunnelParameters sets the tunnel parameters.
// The Parameters collection is cloned.
func (inv Invocation) TunnelParameters(p *Parameters) Invocation {
	out := inv.clone()
	out.cfg.tunnelParameters = p.Clone()

	return out
}

// SetParameter sets a single global parameter value.
func (inv Invocation) SetParameter(name string, value xdm.Sequence) Invocation {
	out := inv.clone()
	out.cfg.parameters = out.cfg.parameters.with(name, value)

	return out
}

// SetTunnelParameter sets a single tunnel parameter value.
func (inv Invocation) SetTunnelParameter(name string, value xdm.Sequence) Invocation {
	out := inv.clone()
	out.cfg.tunnelParameters = out.cfg.tunnelParameters.with(name, value)

	return out
}

// SetInitialTemplateParameter sets a non-tunnel xsl:with-param for the
// initial template call (CallTemplate entry).
func (inv Invocation) SetInitialTemplateParameter(name string, value xdm.Sequence) Invocation {
	out := inv.clone()
	out.cfg.initialTemplateParams = out.cfg.initialTemplateParams.with(name, value)

	return out
}

// SetInitialModeParameter sets a non-tunnel xsl:with-param for the
// initial mode invocation (Transform / ApplyTemplates entry).
func (inv Invocation) SetInitialModeParameter(name string, value xdm.Sequence) Invocation {
	out := inv.clone()
	out.cfg.initialModeParams = out.cfg.initialModeParams.with(name, value)

	return out
}

// MessageHandler sets the handler for xsl:message output.
func (inv Invocation) MessageHandler(r MessageHandler) Invocation {
	out := inv.clone()
	out.cfg.msgHandler = r

	return out
}

// OnWarning sets the callback for requested mode warnings.
func (inv Invocation) OnWarning(warn func(string)) Invocation {
	out := inv.clone()
	out.cfg.onWarning = warn

	return out
}

// ResultDocumentHandler sets the handler for secondary result documents
// produced by xsl:result-document.
func (inv Invocation) ResultDocumentHandler(r ResultDocumentHandler) Invocation {
	out := inv.clone()
	out.cfg.resultDocHandler = r

	return out
}

// RawResultHandler sets the handler that receives the raw XDM result
// sequence from the primary output before serialization.
func (inv Invocation) RawResultHandler(r RawResultHandler) Invocation {
	out := inv.clone()
	out.cfg.rawResultHandler = r

	return out
}

// PrimaryItemsHandler sets the handler that receives non-node items
// captured from the primary output (needed for json/adaptive serialization).
func (inv Invocation) PrimaryItemsHandler(r PrimaryItemsHandler) Invocation {
	out := inv.clone()
	out.cfg.primaryItemsHandler = r

	return out
}

// AnnotationHandler sets the handler that receives type annotations and
// schema declarations from schema-aware transformations.
func (inv Invocation) AnnotationHandler(r AnnotationHandler) Invocation {
	out := inv.clone()
	out.cfg.annotationHandler = r

	return out
}

// CollectionResolver sets a custom resolver for fn:collection.
func (inv Invocation) CollectionResolver(r xpath.CollectionResolver) Invocation {
	out := inv.clone()
	out.cfg.collectionResolver = r

	return out
}

// URIResolver sets a custom URI resolver used by fn:doc, fn:unparsed-text,
// fn:unparsed-text-lines, fn:unparsed-text-available, fn:doc-available,
// and fn:json-doc during the transformation. Without a resolver, retrieval
// fails. Explicit adapters own filesystem and network policy; the processor
// owns decoding, operation-local resource accounting and cancellation checks.
func (inv Invocation) URIResolver(r xpath.URIResolver) Invocation {
	out := inv.clone()
	out.cfg.uriResolver = r

	return out
}

// ParseOptions overrides XML parsing policy for this invocation and nested transforms,
// including limits, base URI, permitted encodings and DTD handling. External DTD
// access requires an explicit resolver in the options.
func (inv Invocation) ParseOptions(p xdm.ParseOptions) Invocation {
	out := inv.clone()
	out.cfg.parseOptions = &p

	return out
}

// BaseOutputURI sets the base output URI for current-output-uri().
func (inv Invocation) BaseOutputURI(uri string) Invocation {
	out := inv.clone()
	out.cfg.baseOutputURI = uri

	return out
}

// OnMultipleMatch sets the on-multiple-match behavior.
func (inv Invocation) OnMultipleMatch(mode OnMultipleMatchMode) Invocation {
	out := inv.clone()
	out.cfg.onMultipleMatch = mode

	return out
}

// TraceWriter sets the destination for fn:trace output during transformation. Nil
// discards trace output. A writer shared between invocations must be safe for
// concurrent use.
func (inv Invocation) TraceWriter(w io.Writer) Invocation {
	out := inv.clone()
	out.cfg.traceWriter = w

	return out
}

// GlobalContextSelect sets an XPath expression whose result (evaluated
// against the source document after whitespace stripping) determines the
// global context item.  If the expression evaluates to an empty sequence,
// the global context item is absent and global variables referencing "."
// will raise XPDY0002.
func (inv Invocation) GlobalContextSelect(expr string) Invocation {
	out := inv.clone()
	out.cfg.globalContextSelect = expr

	return out
}

// GlobalContextItem supplies a typed global context independently of the match
// selection. A nil item explicitly selects an absent global context.
func (inv Invocation) GlobalContextItem(item xdm.Item) Invocation {
	out := inv.clone()
	out.cfg.globalContextItem, out.cfg.globalContextAbsent = item, item == nil

	return out
}

// MaxResourceBytes sets the maximum number of bytes read from a single
// external resource fetched at runtime through the configured URIResolver.
// It governs the resource reads performed by XSLT's own loader —
// fn:doc / document(), fn:doc-available, xsl:source-document, xsl:merge,
// xsl:result-document parameter documents, xsi:schemaLocation source schemas,
// and fn:transform stylesheet / package sources — which fail with
// [ErrResourceTooLarge] when the cap is exceeded.
//
// A value of 0 inherits the cap configured on the Compiler (or the
// [MaxResourceBytes] default); a negative value disables the bound. The same
// cap also bounds xsl:analyze-string match enumeration: an empty- or
// near-empty-matching regex over a large input is rejected with
// [ErrResourceTooLarge] once the running match count exceeds the cap, so the
// work stays bounded regardless of input size.
//
// The XPath built-ins fn:unparsed-text, fn:unparsed-text-lines, and
// fn:json-doc read through the xpath layer, and never the XSLT loader: they
// honor the same byte cap but do NOT surface [ErrResourceTooLarge]. An over-cap
// fn:unparsed-text / fn:unparsed-text-lines read surfaces FOUT1170
// (fn:unparsed-text-available returns false), and an over-cap fn:json-doc read
// surfaces FODC0002.
func (inv Invocation) MaxResourceBytes(n int64) Invocation {
	out := inv.clone()
	out.cfg.maxResourceBytes = n
	out.cfg.maxResourceBytesSet = true

	return out
}

// Do executes the transformation and returns the principal result document.
func (inv Invocation) Do(ctx context.Context) (*xdm.Document, error) {
	if err := inv.validate(); err != nil {
		return nil, err
	}

	tcfg := inv.toTransformConfig()
	doc, err := executeTransform(ctx, inv.cfg.source, inv.cfg.ss, tcfg)
	inv.cfg.resolved.store(tcfg.resolvedOutputDef)

	return doc, err
}

// Execute collects complete sequences without applying serialization rules.
func (inv Invocation) Execute(ctx context.Context) (*Execution, error) {
	if err := inv.validate(); err != nil {
		return nil, err
	}

	return inv.execute(ctx, inv.cfg.source, inv.toTransformConfig())
}

func (inv Invocation) execute(ctx context.Context, source *xdm.Document, cfg *transformConfig) (*Execution, error) {
	cfg.rawCapture, cfg.rawSequence = true, true
	cfg.valueResults = make(map[string]ValueResult)

	doc, err := executeTransform(ctx, source, inv.cfg.ss, cfg)
	if err != nil {
		return nil, err
	}

	return &Execution{Primary: ValueResult{Document: doc, Items: cfg.rawCapturedItems, Output: cfg.resolvedOutputDef}, Secondary: cfg.valueResults}, nil
}

// ResolvedOutputDef returns the effective output definition for the primary
// result after a terminal method (Do, Serialize, WriteTo) has been called.
// It includes runtime overrides from xsl:result-document targeting the
// primary output. Returns nil if no terminal method has been called yet.
func (inv Invocation) ResolvedOutputDef() *OutputDef {
	if inv.cfg == nil || inv.cfg.resolved == nil {
		return nil
	}
	// Return an independent snapshot so callers cannot mutate shared state and
	// so concurrent terminal-method calls remain safe.
	return inv.cfg.resolved.snapshot()
}

// Serialize executes the transformation and returns the serialized result.
// Secondary result documents are delivered through the handler only.
func (inv Invocation) Serialize(ctx context.Context) (string, error) {
	var buf strings.Builder
	if err := inv.WriteTo(ctx, &buf); err != nil {
		return "", err
	}

	return buf.String(), nil
}

// WriteTo executes the transformation and writes the serialized result to w.
// Secondary result documents are delivered through the handler only. When the
// json or adaptive method produces only captured items, those items are
// serialized as the principal result.
func (inv Invocation) WriteTo(ctx context.Context, w io.Writer) error {
	if err := inv.validate(); err != nil {
		return err
	}

	tcfg := inv.toTransformConfig()
	resultDoc, err := executeTransform(ctx, inv.cfg.source, inv.cfg.ss, tcfg)
	inv.cfg.resolved.store(tcfg.resolvedOutputDef)

	if err != nil {
		return err
	}

	if outDef := tcfg.resolvedOutputDef; outDef != nil && resultDoc.FirstChild() == nil &&
		isItemSerializationMethod(outDef.Method) &&
		xdm.SequenceLen(tcfg.primaryItems) > 0 {
		return SerializeItems(ctx, w, tcfg.primaryItems, resultDoc, outDef)
	}

	return serializeResult(ctx, w, resultDoc, tcfg.resolvedOutputDef)
}

func (inv Invocation) clone() Invocation {
	if inv.cfg == nil {
		return Invocation{cfg: &invocationConfig{resolved: &resolvedOutputState{}}}
	}

	cp := *inv.cfg
	// A cloned invocation is a distinct invocation; give it its own resolved
	// slot so recording a terminal result on the clone never writes through
	// to the source invocation's shared state.
	cp.resolved = &resolvedOutputState{}

	return Invocation{cfg: &cp}
}

// validate checks that the invocation config is valid for the entry kind.
func (inv Invocation) validate() error {
	c := inv.cfg
	if c == nil {
		return errZeroInvocation
	}

	if c.ss == nil {
		return errNilStylesheet
	}

	switch c.kind {
	case invocationTransform:
		// nil source is allowed: the stylesheet may use xsl:source-document,
		// global-context-item use="absent", or an initial template.
		// executeTransform will raise XTDE0040 if source is truly needed.
		if c.matchSelection != nil {
			return errors.New("xslt: Selection is not valid for Transform (use ApplyTemplates)")
		}

		if c.initialTemplateParams != nil {
			return errors.New("xslt: SetInitialTemplateParameter is not valid for Transform (use CallTemplate)")
		}
	case invocationApplyTemplates:
		// nil source is allowed when a match selection is provided, or when
		// the stylesheet does not require a source document.
		// executeTransform will raise XTDE0040 if needed.
		if c.initialTemplateParams != nil {
			return errors.New("xslt: SetInitialTemplateParameter is not valid for ApplyTemplates (use CallTemplate)")
		}
	case invocationCallTemplate:
		if c.initialTemplate == "" {
			return errors.New("xslt: CallTemplate requires a template name")
		}

		if c.mode != "" {
			return errors.New("xslt: Mode is not valid for CallTemplate")
		}

		if c.matchSelection != nil {
			return errors.New("xslt: Selection is not valid for CallTemplate")
		}

		if c.initialModeParams != nil {
			return errors.New("xslt: SetInitialModeParameter is not valid for CallTemplate (use Transform or ApplyTemplates)")
		}
	case invocationCallFunction:
		if c.initialFunction == "" {
			return errors.New("xslt: CallFunction requires a function name")
		}

		if c.mode != "" {
			return errors.New("xslt: Mode is not valid for CallFunction")
		}

		if c.matchSelection != nil {
			return errors.New("xslt: Selection is not valid for CallFunction")
		}

		if c.initialTemplateParams != nil {
			return errors.New("xslt: SetInitialTemplateParameter is not valid for CallFunction (use CallTemplate)")
		}

		if c.initialModeParams != nil {
			return errors.New("xslt: SetInitialModeParameter is not valid for CallFunction (use Transform or ApplyTemplates)")
		}

		if c.tunnelParameters != nil {
			return errors.New("xslt: TunnelParameters is not valid for CallFunction")
		}
	default:
		return fmt.Errorf("xslt: invalid invocation kind %d", c.kind)
	}

	return nil
}

// toTransformConfig converts the Invocation config to the internal
// transformConfig used by executeTransform.
func (inv Invocation) toTransformConfig() *transformConfig {
	c := inv.cfg
	tcfg := &transformConfig{
		collectionResolver: c.collectionResolver,
		uriResolver:        c.uriResolver,
		baseOutputURI:      c.baseOutputURI,

		onMultipleMatch: c.onMultipleMatch.String(),
		traceWriter:     c.traceWriter,
	}

	// Resource cap: a non-zero explicit per-invocation setting wins; an explicit
	// 0 (or no setting at all) inherits the cap configured on the Compiler
	// (stored on the stylesheet). A negative value disables the bound; a stylesheet
	// value of 0 then falls through to the MaxResourceBytes default at the read
	// sites. This keeps MaxResourceBytes(0) meaning "inherit" per its contract.
	switch {
	case c.maxResourceBytesSet && c.maxResourceBytes != 0:
		tcfg.maxResourceBytes = c.maxResourceBytes
	case c.ss != nil:
		tcfg.maxResourceBytes = c.ss.maxResourceBytes
	}

	// Injected parseOptions: an explicit per-invocation parseOptions wins; otherwise inherit
	// the parseOptions compiled into the stylesheet (Compiler.ParseOptions). nil = hardened
	// default.
	switch {
	case c.parseOptions != nil:
		tcfg.parseOptions = c.parseOptions
	case c.ss != nil:
		tcfg.parseOptions = c.ss.parseOptions
	}

	// Entry mode
	switch c.kind {
	case invocationCallTemplate:
		tcfg.initialTemplate = c.initialTemplate
	case invocationCallFunction:
		tcfg.initialFunction = c.initialFunction
		tcfg.initialFunctionParams = c.initialArgs
	case invocationApplyTemplates:
		if c.mode != "" {
			tcfg.initialMode = c.mode
		}

		if c.matchSelection != nil {
			tcfg.initialMatchSelection = c.matchSelection
		}
	case invocationTransform:
		if c.mode != "" {
			tcfg.initialMode = c.mode
		}
	}

	// Parameters: map from Parameters carrier to the three-tier param maps
	if c.parameters != nil {
		tcfg.sequenceParams = maps.Clone(c.parameters.toMap())
	}

	// Initial template/mode non-tunnel params
	if c.initialTemplateParams != nil {
		tcfg.initialTemplateParams = maps.Clone(c.initialTemplateParams.toMap())
	}

	if c.initialModeParams != nil {
		tcfg.initialModeParams = maps.Clone(c.initialModeParams.toMap())
	}

	// Tunnel parameters → initial mode tunnel or initial template tunnel
	if c.tunnelParameters != nil {
		tunnel := maps.Clone(c.tunnelParameters.toMap())
		switch c.kind {
		case invocationCallTemplate:
			tcfg.initialTemplateTunnel = tunnel
		default:
			tcfg.initialModeTunnel = tunnel
		}
	}

	// Handlers
	tcfg.msgHandler = c.msgHandler
	tcfg.onWarning = c.onWarning
	tcfg.resultDocHandler = c.resultDocHandler
	tcfg.rawResultHandler = c.rawResultHandler
	tcfg.primaryItemsHandler = c.primaryItemsHandler
	tcfg.annotationHandler = c.annotationHandler

	// Global context select
	tcfg.globalContextSelect = c.globalContextSelect
	tcfg.globalContextItem, tcfg.globalContextAbsent = c.globalContextItem, c.globalContextAbsent

	return tcfg
}

// ValueResult retains XDM values and serialization metadata for one output.
type ValueResult struct {
	// Document retains the tree representation when execution constructed one.
	Document *xdm.Document
	// Items retains the ordered XDM result sequence, including raw atomic or container
	// values.
	Items xdm.Sequence
	// Output supplies the effective serialization definition for this value.
	Output *OutputDef
}

// Execution is an invocation-local result, before serialization.
type Execution struct {
	// Primary contains the principal result before serialization.
	Primary ValueResult
	// Secondary maps resolved secondary result URIs to their values and serialization
	// definitions.
	Secondary map[string]ValueResult
}

// resolvedOutputState guards the effective output definition recorded by a
// terminal method. The mutex lives behind a pointer so copying
// invocationConfig (in clone) never copies a lock.
type resolvedOutputState struct {
	mu sync.Mutex
	// def is an immutable owned snapshot; store only replaces the pointer.
	def *OutputDef
}

// store records the resolved primary output def. It deep-clones so the stored
// snapshot is independent of the per-call transformConfig.
func (r *resolvedOutputState) store(def *OutputDef) {
	def = cloneOutputDef(def)

	r.mu.Lock()
	r.def = def
	r.mu.Unlock()
}

// snapshot returns an independent clone of the recorded output def, or nil if
// no terminal method has recorded one yet.
func (r *resolvedOutputState) snapshot() *OutputDef {
	r.mu.Lock()
	def := r.def
	r.mu.Unlock()

	return cloneOutputDef(def)
}
