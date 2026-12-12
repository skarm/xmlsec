// Derived from lestrrat-go/helium at 7362c0a70122a757780f4d0b545a9b370dead6ab.
// Copyright (c) 2015 lestrrat. MIT License; see licenses/MIT-helium.txt at the repository root.

package xslt

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"

	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/nilcheck"
	"github.com/skarm/xmlsec/internal/transform/unparsedtext"
	"github.com/skarm/xmlsec/internal/transform/uripath"
	"github.com/skarm/xmlsec/internal/transform/xdm"
	"github.com/skarm/xmlsec/internal/transform/xpath"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/internal/xmlchar"
)

// XPath function local names used by XSLT expression/pattern handling, distinct from identically spelled XML attributes.
const (
	fnNameFormatDate     = "format-date"
	fnNameFormatDateTime = "format-dateTime"
	fnNameFormatTime     = "format-time"
	fnNameFunctionLookup = "function-lookup"
	fnNameUnparsedText   = "unparsed-text"
)

// Exact diagnostic identifiers shared by these XSLT checks; naming a code does not change its selected error path or message.
const (
	errCodeFODF1280 = "FODF1280"
	errCodeFODF1310 = "FODF1310"
	errCodeFOFD1340 = "FOFD1340"
	errCodeFOFD1350 = "FOFD1350"
	errCodeXTDE1280 = "XTDE1280"
	errCodeXTDE1310 = "XTDE1310"
	errCodeXTDE1340 = "XTDE1340"
	errCodeXTDE1350 = "XTDE1350"
)

// XPath function local names used by XSLT expression/pattern handling, distinct from identically spelled XML attributes.
const (
	fnNameID = "id"
)

// XSLT/XPath function names referenced from multiple sites. Kept as constants
// alongside lookupXSLTFunctionArity (the single source of truth for arities) so the
// repeated literals stay consistent across the package.
const (
	fnNameDocument          = "document"
	fnNameElementAvailable  = "element-available"
	fnNameFunctionAvailable = "function-available"
	fnNameTypeAvailable     = "type-available"
	fnNameTransform         = "transform"
	fnNameCurrentOutputURI  = "current-output-uri"
)

// xsltFunctions returns the XSLT-specific functions that need to be
// registered with the XPath evaluator by local name (no namespace prefix).
// The map is cached on ec after the first call.
func (ec *execContext) xsltFunctions() map[string]xpath.Function {
	if ec.cachedFns != nil && ec.cachedFnsPackage == ec.effectiveStylesheet() {
		return ec.cachedFns
	}

	ec.cachedFnsPackage = ec.effectiveStylesheet()

	ec.cachedFns = map[string]xpath.Function{
		lexicon.FnCurrent:             &xsltFunc{min: 0, max: 0, fn: ec.fnCurrent, noDynRef: true, dynRefError: errCodeXTDE1360},
		fnNameDocument:                &xsltFunc{min: 1, max: 2, fn: ec.fnDocument},
		keyLocalName:                  &keyFunction{ec: ec, scope: ec.effectiveStylesheet()},
		lexicon.FnGenerateID:          xpath.HostBuiltin(ec.stylesheet.xpathVersion(), lexicon.FnGenerateID),
		funcSystemProperty:            newIntrospectionFunc(funcSystemProperty, ec.fnSystemProperty),
		nameUnparsedEntityURI:         &xsltFunc{min: 1, max: 2, fn: ec.fnUnparsedEntityURI},
		nameUnparsedEntityPublicID:    &xsltFunc{min: 1, max: 2, fn: ec.fnUnparsedEntityPublicID},
		fnNameElementAvailable:        newIntrospectionFunc(fnNameElementAvailable, ec.fnElementAvailable),
		fnNameFunctionAvailable:       newIntrospectionFunc(fnNameFunctionAvailable, ec.fnFunctionAvailable),
		fnNameTypeAvailable:           newIntrospectionFunc(fnNameTypeAvailable, ec.fnTypeAvailable),
		lexicon.FnCurrentGroup:        &xsltFunc{min: 0, max: 0, fn: ec.fnCurrentGroup, noDynRef: true, dynRefError: errCodeXTDE1061},
		lexicon.FnCurrentGroupingKey:  &xsltFunc{min: 0, max: 0, fn: ec.fnCurrentGroupingKey, noDynRef: true, dynRefError: errCodeXTDE1071},
		lexicon.FnAccumulatorBefore:   &xsltFunc{min: 1, max: 1, fn: ec.fnAccumulatorBefore},
		lexicon.FnAccumulatorAfter:    &xsltFunc{min: 1, max: 1, fn: ec.fnAccumulatorAfter},
		lexicon.FnCopyOf:              &xsltFunc{min: 0, max: 1, fn: ec.fnCopyOf},
		lexicon.FnSnapshot:            &xsltFunc{min: 0, max: 1, fn: ec.fnSnapshot},
		nameRegexGroup:                &xsltFunc{min: 1, max: 1, fn: ec.fnRegexGroup},
		fnNameTransform:               &xsltFunc{min: 1, max: 1, fn: ec.fnTransform},
		funcAvailableSystemProperties: &xsltFunc{min: 0, max: 0, fn: fnAvailableSystemProperties},
		nameStreamAvailable:           &xsltFunc{min: 1, max: 1, fn: ec.fnStreamAvailable},
		fnNameCurrentOutputURI:        &xsltFunc{min: 0, max: 0, fn: ec.fnCurrentOutputURI},
	}
	if ec.stylesheet.processorLanguage() <= processorXSLT20 {
		for _, name := range []string{lexicon.FnFormatNumber, fnNameFormatDate, fnNameFormatDateTime, fnNameFormatTime} {
			ec.cachedFns[name] = newLegacyFormatFunction(ec.stylesheet.xpathVersion(), name)
		}
	}

	if ec.stylesheet.processorLanguage() == processorXSLT20 {
		for _, name := range []string{fnNameUnparsedText, fnNameUnparsedTextAvailable} {
			ec.cachedFns[name] = newLegacyTextFunction(name)
		}
	}

	if ec.stylesheet.processorLanguage() == processorXSLT10 {
		for name, fn := range ec.cachedFns {
			if _, ok := lookupXSLT10FunctionArity(name); ok {
				ec.cachedFns[name] = function10{name, fn}
			} else {
				delete(ec.cachedFns, name)
			}
		}
	}

	if ec.stylesheet.processorLanguage() == processorXSLT20 {
		for name := range ec.cachedFns {
			if xslt30Function(name) {
				delete(ec.cachedFns, name)
			}
		}
	}

	for name, function := range ec.cachedFns {
		if host, ok := function.(*xsltFunc); ok {
			ec.prepareHostFunction(name, host)
		}
	}

	return ec.cachedFns
}

func (ec *execContext) prepareHostFunction(name string, function *xsltFunc) {
	function.name = name
	switch name {
	case nameDoc, fnNameDocument, fnNameTransform, nameStreamAvailable:
		function.resourceOwner = ec
		function.resourceScope = ec.effectiveStylesheet()
	}

	if ec.stylesheet.processorLanguage() < processorXSLT30 && (name == nameUnparsedEntityURI || name == nameUnparsedEntityPublicID) {
		function.max = 1
	}

	if function.signature == nil {
		function.signature = xpath.HostBuiltin(ec.stylesheet.xpathVersion(), name)
	}
}

// current() returns the current item (node or atomic value being processed).
func (ec *execContext) fnCurrent(_ context.Context, _ []xdm.Sequence) (xdm.Sequence, error) {
	// For-each over atomic values: return the current atomic item
	if ec.contextItem != nil {
		return xdm.ItemSlice{ec.contextItem}, nil
	}

	if ec.currentNode == nil {
		// XTDE1360: current() called when context item is absent
		return nil, dynamicError(errCodeXTDE1360,
			"current() called when context item is absent")
	}

	return xdm.SingleNode(ec.currentNode), nil
}

// document(uri, base?) loads an external XML document.
// fnDocument resolves string-like references against their argument node or
// captured static base (XSLT 2.0 section 16.1; XSLT 3.0 section 20.1).
// Fragments select nodes only after the absolute document URI is loaded.
func (ec *execContext) fnDocument(ctx context.Context, args []xdm.Sequence) (xdm.Sequence, error) {
	if xdm.SequenceLen(args[0]) == 0 {
		return nil, nil
	}

	var nodes []xdm.Node

	for item := range xdm.SequenceItems(args[0]) {
		selected, err := ec.documentItemNodes(ctx, item, args)
		if err != nil {
			return nil, err
		}

		if len(selected) > xpath.NodeLimit(ctx, xdm.DefaultMaxNodeSetLength)-len(nodes) {
			return nil, xpath.ErrNodeSetLimit
		}

		nodes = append(nodes, selected...)
	}

	// Different fragments may select different nodes in the same document.
	// Deduplicate the selected nodes, then return them in document order.
	if ec.docOrderCache == nil {
		ec.docOrderCache = xpath.NewDocOrderCache()
	}

	nodes, err := xdm.DeduplicateNodes(nodes, ec.docOrderCache, xpath.NodeLimit(ctx, xdm.DefaultMaxNodeSetLength))
	if err != nil {
		return nil, err
	}

	result := make(xdm.ItemSlice, len(nodes))
	for i, node := range nodes {
		result[i] = xdm.NodeItem{Node: node}
	}

	return result, nil
}

func (ec *execContext) documentItemNodes(ctx context.Context, item xdm.Item, args []xdm.Sequence) ([]xdm.Node, error) {
	var nodes []xdm.Node

	switch item.(type) {
	case xdm.AtomicValue, xdm.NodeItem:
	default:
		return nil, dynamicError(lexicon.ErrXPTY0004, "document() requires string-like values or nodes")
	}

	atoms, err := xpath.FnAtomize(ctx, xdm.ItemSlice{item})
	if err != nil {
		return nil, err
	}

	for _, atom := range atoms {
		if !isStringLikeType(atom.TypeName) {
			return nil, dynamicError(lexicon.ErrXPTY0004, "document() requires string-like URI values")
		}

		atom, err = xpath.CastAtomic(atom, xdm.TypeAnyURI)
		if err != nil {
			return nil, err
		}

		uri, err := xpath.AtomicToString(atom)
		if err != nil {
			return nil, err
		}

		resolved, err := ec.documentItemURI(ctx, uri, item, args)
		if err != nil {
			return nil, err
		}

		doc, err := ec.loadDocument(ctx, resolved, "")
		if err != nil {
			return nil, err
		}

		var node xdm.Node = doc

		if _, fragment, found := strings.Cut(resolved, "#"); found && fragment != "" {
			fragment, err = url.PathUnescape(fragment)
			if err != nil {
				return nil, dynamicErrorCause(errCodeXTDE1160, err, "invalid document URI fragment")
			}

			node = findElementByID(doc, fragment)
			if xdm.IsNilNode(node) {
				continue
			}
		}

		if err := xpath.Charge(ctx, 1); err != nil {
			return nil, err
		}

		if len(nodes) >= xpath.NodeLimit(ctx, xdm.DefaultMaxNodeSetLength) {
			return nil, xpath.ErrNodeSetLimit
		}

		nodes = append(nodes, node)
	}

	return nodes, nil
}

// documentItemURI resolves only relative references against the selected node
// or expression base. Absolute URIs do not require a base node to have a URI.
func (ec *execContext) documentItemURI(ctx context.Context, uri string, item xdm.Item, args []xdm.Sequence) (string, error) {
	uri = uripath.EscapeResourceReference(uri)

	if uripath.URIScheme(uri) != "" {
		return xpath.ResolveURIReference(uri, "")
	}

	base := ec.effectiveStaticBaseURI()
	if captured, present := xpath.ContextBaseURI(ctx); present {
		base = captured
	}

	if len(args) >= 2 {
		if node, ok := args[1].Get(0).(xdm.NodeItem); ok {
			base = xpath.NodeBaseURI(node.Node)
		}
	} else if node, ok := item.(xdm.NodeItem); ok {
		base = xpath.NodeBaseURI(node.Node)
	} else if uri == "" {
		// An empty reference names the stylesheet itself. Opaque module URIs
		// can identify that document even without a hierarchical URI base.
		if parsed, err := url.Parse(base); base == "" || err == nil && parsed.Opaque != "" {
			return base, nil
		}
	}

	if base == "" {
		return "", dynamicError(errCodeXTDE1162, "document() relative reference has no base URI")
	}

	if uripath.URIScheme(base) == "" {
		// Compiler.BaseURI also accepts application-owned local file paths.
		if uri == "" {
			return base, nil
		}

		return resolveModuleURI(uri, base)
	}

	return xpath.ResolveURIReference(uri, uripath.EscapeResourceReference(base))
}

// fnDoc is an XSLT-aware wrapper around fn:doc() that applies
// xsl:strip-space rules to loaded documents.
func (ec *execContext) fnDoc(ctx context.Context, args []xdm.Sequence) (xdm.Sequence, error) {
	if len(args) == 0 || (args[0] == nil || xdm.SequenceLen(args[0]) == 0) {
		return xdm.EmptySequence(), nil
	}

	av, err := xpath.AtomizeItem(args[0].Get(0))
	if err != nil {
		return nil, err
	}

	uri, err := xpath.AtomicToString(av)
	if err != nil {
		return nil, err
	}

	uri, err = xpath.ResolveDocumentURI(ctx, uripath.EscapeResourceReference(uri))
	if err != nil {
		return nil, err
	}

	if err := ec.checkIndependentStreamSourceURI(uri); err != nil {
		return nil, err
	}

	baseDir := ec.baseDir()

	doc, err := ec.loadDocument(ctx, uri, baseDir)
	if err != nil {
		return nil, err
	}

	return xdm.SingleNode(doc), nil
}

// loadDocument loads a single XML document by URI, using baseDir for
// resolving relative paths.
func (ec *execContext) loadDocument(ctx context.Context, uri string, baseDir string) (*xdm.Document, error) {
	// Empty string means the stylesheet module itself (XSLT spec 14.1).
	// When called from an included/imported module, return that module's
	// document, not the top-level stylesheet.
	// However, if xml:base changes the effective base URI, resolve against
	// that URI instead (the base URI may point to a different file).
	if uri == "" {
		sheet := ec.effectiveStylesheet()

		effectiveBase := ec.effectiveStaticBaseURI()
		if ec.currentTemplate != nil && ec.currentTemplate.BaseURI != "" {
			if modDoc, ok := sheet.moduleDocs[ec.currentTemplate.BaseURI]; ok {
				// Only return the module doc if the effective base URI
				// matches the template's module. If xml:base overrides,
				// fall through to load the overridden URI.
				if effectiveBase == ec.currentTemplate.BaseURI || effectiveBase == "" {
					return ec.existingDocumentRead(ctx, modDoc)
				}
			} else if effectiveBase == ec.currentTemplate.BaseURI || effectiveBase == "" {
				return ec.existingDocumentRead(ctx, sheet.sourceDoc)
			}
		} else if effectiveBase == "" || effectiveBase == sheet.baseURI {
			return ec.existingDocumentRead(ctx, sheet.sourceDoc)
		}
		// xml:base overrides the base URI — resolve the empty string
		// against the effective base URI to load the target document.
		uri = effectiveBase
		baseDir = documentBaseDir(effectiveBase)
	}

	// Strip fragment identifier before loading.
	cleanURI := uri
	if idx := strings.IndexByte(cleanURI, '#'); idx >= 0 {
		cleanURI = cleanURI[:idx]
	}

	resolvedURI := ec.resolveDocumentURI(cleanURI, baseDir)
	if err := ec.CheckRead(ctx, resolvedURI); err != nil {
		return nil, &unparsedtext.ResourceAccessError{Cause: err}
	}

	// If the resolved URI matches the source document, return it directly
	// to preserve node identity (spec: doc(document-uri(X)) is X).
	if ec.sourceDoc != nil && !ec.sourceDoc.HasProperty(xdm.DocInternal) && ec.resolveDocumentURI(ec.sourceDoc.URL(), "") == resolvedURI {
		return ec.cachedDocumentRead(ctx, resolvedURI, ec.sourceDoc)
	}

	cacheKey := ec.docCacheKey(resolvedURI)
	if doc, ok := ec.docCache[cacheKey]; ok {
		return ec.cachedDocumentRead(ctx, resolvedURI, doc)
	}

	module, err := ec.stylesheetDocument(ctx, cleanURI, resolvedURI)
	if err != nil {
		return nil, err
	}

	if module != nil {
		if ec.docCache == nil {
			ec.docCache = make(map[string]*xdm.Document)
		}

		ec.docCache[cacheKey] = module

		return ec.cachedDocumentRead(ctx, resolvedURI, module)
	}

	doc, err := ec.loadDocumentResource(ctx, uri, resolvedURI, cacheKey)
	if err != nil {
		return nil, err
	}

	// Retain the original tree for packages with different preprocessing rules.
	doc, err = ec.existingDocumentRead(ctx, doc)
	if err != nil {
		return nil, err
	}

	if ec.docCache == nil {
		ec.docCache = make(map[string]*xdm.Document)
	}

	ec.docCache[cacheKey] = doc

	// Pre-compute accumulator states for documents loaded via doc()/document()
	// so that accumulator-before()/accumulator-after() work when processing
	// these documents (XSLT 3.0 §14.1: accumulators are always applicable).
	if err := ec.ensureAccumulatorStates(ctx, doc); err != nil {
		return nil, err
	}

	return doc, nil
}

func (ec *execContext) loadDocumentResource(ctx context.Context, uri, resolved, cacheKey string) (*xdm.Document, error) {
	doc, err := xpath.DocumentLoadSnapshot(ctx, ec, cacheKey, func() (*xdm.Document, error) {
		return ec.retrieveDocumentSnapshot(ctx, resolved)
	})
	if failure, ok := errors.AsType[*documentSnapshotError](err); ok {
		if failure.parsing {
			return nil, documentParsingError(uri, failure.err)
		}

		return nil, documentRetrievalError(uri, failure.err)
	}

	return doc, err
}

func (ec *execContext) retrieveDocumentSnapshot(ctx context.Context, uri string) (*xdm.Document, error) {
	reader, err := ec.retrieveDocumentReader(ctx, uri)
	if err != nil {
		return nil, documentSnapshotFailure(ctx, err, false)
	}

	doc, err := parseXMLResource(ctx, ec.inputParseOptions(), reader, uri, ec.resourceLimit())
	if err != nil {
		return nil, documentSnapshotFailure(ctx, err, true)
	}

	doc.SetURL(uri)

	validated, err := xpath.ValidateResolvedDocument(ctx, ec.transformConfig.uriResolver, uripath.EscapeResourceReference(uri), doc)
	if err != nil {
		return nil, documentSnapshotFailure(ctx, err, true)
	}

	return validated, nil
}

// Stylesheet modules are already available XML resources in their declaring
// package. Cache a normalized alias after the first lookup; graph traversal is
// charged to the same operation budget as document retrieval.
func (ec *execContext) stylesheetDocument(ctx context.Context, uri, resolved string) (*xdm.Document, error) {
	sheet := ec.effectiveStylesheet()
	if doc := sheet.moduleDocs[uri]; doc != nil {
		return doc, nil
	}

	if doc := sheet.moduleDocs[resolved]; doc != nil {
		return doc, nil
	}

	for key, doc := range sheet.moduleDocs {
		if err := xpath.Charge(ctx, 1); err != nil {
			return nil, err
		}

		if ec.resolveDocumentURI(key, "") == resolved {
			return doc, nil
		}
	}

	return nil, nil
}

func (ec *execContext) existingDocumentRead(ctx context.Context, doc *xdm.Document) (*xdm.Document, error) {
	if doc != nil {
		prepared, err := ec.prepareInputNode(ctx, doc)
		if err != nil {
			return nil, err
		}

		doc = prepared.(*xdm.Document) //nolint:forcetypeassert // preprocessing retains node kinds
	}

	if doc != nil && !doc.HasProperty(xdm.DocInternal) {
		if err := ec.RecordRead(ctx, doc.URL()); err != nil {
			return nil, &unparsedtext.ResourceAccessError{Cause: err}
		}
	}

	return doc, nil
}

func (ec *execContext) cachedDocumentRead(ctx context.Context, uri string, doc *xdm.Document) (*xdm.Document, error) {
	if err := ec.RecordRead(ctx, uri); err != nil {
		return nil, &unparsedtext.ResourceAccessError{Cause: err}
	}

	return ec.existingDocumentRead(ctx, doc)
}

func (ec *execContext) retrieveDocumentReader(ctx context.Context, uri string) (io.ReadCloser, error) {
	if err := ec.CheckRead(ctx, uri); err != nil {
		return nil, &unparsedtext.ResourceAccessError{Cause: err}
	}

	if ec.transformConfig == nil {
		return nil, fmt.Errorf("no URIResolver configured for %q", uri)
	}

	reader, err := openDocumentVia(ctx, uri, ec.transformConfig.uriResolver)
	if err != nil {
		if reader != nil && !nilcheck.IsNil(reader) {
			err = errors.Join(err, reader.Close())
		}

		return nil, err
	}

	if nilcheck.IsNil(reader) {
		return nil, fmt.Errorf("resource %q returned a nil reader", uri)
	}

	if err := ec.RecordRead(ctx, uri); err != nil {
		return nil, errors.Join(&unparsedtext.ResourceAccessError{Cause: err}, reader.Close())
	}

	return reader, nil
}

// resourceLimit returns the per-resource read cap for runtime resolver
// reads, taken from the transformConfig (0 = MaxResourceBytes default).
func (ec *execContext) resourceLimit() int64 {
	if ec != nil && ec.transformConfig != nil {
		return ec.transformConfig.maxResourceBytes
	}

	return 0
}

// inputParseOptions returns the caller-injected base parseOptions governing parse policy
// for runtime XML parses (nil = hardened default).
func (ec *execContext) inputParseOptions() *xdm.ParseOptions {
	if ec != nil && ec.transformConfig != nil {
		if configured := ec.transformConfig.parseOptions; configured != nil {
			options := *configured
			if options.AllowDTD {
				options.DTDOpen = ec.retrieveDocumentReader
			}

			return &options
		}
	}

	return nil
}

// resolveDocumentURI resolves a URI against a base directory.
func (ec *execContext) resolveDocumentURI(uri string, baseDir string) string {
	uri = uripath.EscapeResourceReference(uri)
	baseDir = escapeResourceBase(baseDir)

	if uri == "" {
		return ""
	}
	// Strip fragment identifier.
	cleanURI := uri
	if idx := strings.IndexByte(cleanURI, '#'); idx >= 0 {
		cleanURI = cleanURI[:idx]
	}
	// Keep file: references as URIs, including drive letters and escaped path
	// characters. The application resolver owns local-path conversion and its
	// authority/UNC policy; converting here would also change document identity.
	// Decide absoluteness with uripath.URIScheme (RFC 3986), not a "://" substring
	// check or filepath.IsAbs: an absolute-URI ref may carry a scheme with no
	// "//" authority (e.g. document('urn:doc'), doc('file:/x.xml')) and must be
	// returned unchanged, while a relative ref against a URI base must keep the
	// base scheme/authority (resolved per RFC 3986) instead of being joined as a
	// local path. Only when both base and ref are local filesystem paths is
	// filepath.Join used. Resolution of the URI cases is delegated to the shared
	// canonical uripath.ResolveSchemaURI helper.
	if uripath.URIScheme(cleanURI) != "" || (baseDir != "" && uripath.URIScheme(baseDir) != "") {
		resolved, err := uripath.ResolveSchemaURI(cleanURI, baseDir)
		if err != nil {
			return cleanURI
		}

		return resolved
	}
	// Both local: resolve with forward-slash (path) semantics so the result uses
	// '/' on every OS. uripath.IsAbsolutePath recognizes both POSIX- and
	// Windows-absolute refs regardless of GOOS.
	if uripath.IsAbsolutePath(cleanURI) {
		return cleanURI
	}

	if baseDir != "" {
		return uripath.JoinLocalBaseDir(baseDir, cleanURI)
	}

	return cleanURI
}

// Preserve the XSLT 2.0 error vocabulary while reusing F&O conversion and
// formatting. A 3.0 processor uses the F&O codes even for a 2.0 declaration.
type legacyFormatFunction struct {
	xpath.TypedFunctionByArity
	name string
}

func (f *legacyFormatFunction) AcceptsArity(arity int) bool {
	return xpath.BuiltinFunctionAcceptsArity(xpath.NSFn, f.name, arity)
}

func (f *legacyFormatFunction) Call(ctx context.Context, args []xdm.Sequence) (xdm.Sequence, error) {
	if f.name == lexicon.FnFormatNumber && len(args) == 3 {
		name, err := xpath.XPath10String(args[2])
		if err != nil {
			return nil, err
		}

		if !xmlchar.IsValidQName(name) {
			return nil, dynamicError(errCodeXTDE1280, "invalid decimal format QName %q", name)
		}
	}

	value, err := f.TypedFunctionByArity.Call(ctx, args)
	if failure := preserveControlFailure(ctx, err); failure != nil {
		return nil, failure
	}

	if detail, ok := errors.AsType[*xdm.Error](err); ok && detail.CodeQName().URI == lexicon.NamespaceErr {
		code := ""

		switch detail.Code {
		case errCodeFODF1280:
			code = errCodeXTDE1280
		case errCodeFODF1310:
			code = errCodeXTDE1310
		case errCodeFOFD1340:
			code = errCodeXTDE1340
		case errCodeFOFD1350:
			code = errCodeXTDE1350
		}

		if code != "" {
			return nil, dynamicErrorCause(code, err, "%s: %s", f.name, detail.Message)
		}
	}

	return value, err
}

func newLegacyFormatFunction(version int, name string) xpath.Function {
	return &legacyFormatFunction{TypedFunctionByArity: xpath.HostBuiltin(version, name), name: name}
}

func xslt30Function(name string) bool {
	switch name {
	case lexicon.FnAccumulatorBefore, lexicon.FnAccumulatorAfter, lexicon.FnCopyOf, lexicon.FnSnapshot,
		fnNameTransform, funcAvailableSystemProperties, nameStreamAvailable,
		fnNameCurrentOutputURI, lexicon.FnCurrentMergeGroup, lexicon.FnCurrentMergeKey:
		return true
	default:
		return false
	}
}

type documentSnapshotError struct {
	err     error
	parsing bool
}

func (e *documentSnapshotError) Error() string { return e.err.Error() }

func (e *documentSnapshotError) Unwrap() error { return e.err }

func documentSnapshotFailure(ctx context.Context, err error, parsing bool) error {
	if failure := preserveControlFailure(ctx, err); failure != nil {
		return &unparsedtext.ResourceAccessError{Cause: failure}
	}

	if errors.Is(err, tree.ErrLimit) {
		return &unparsedtext.ResourceAccessError{Cause: err}
	}

	return &documentSnapshotError{err: err, parsing: parsing}
}

func documentParsingError(uri string, err error) error {
	if _, hostFailure := errors.AsType[*unparsedtext.ResourceAccessError](err); hostFailure {
		return err
	}

	return dynamicErrorCause(lexicon.ErrFODC0002, err, "cannot parse document %q: %v", uri, err)
}

func documentRetrievalError(uri string, err error) error {
	if _, hostFailure := errors.AsType[*unparsedtext.ResourceAccessError](err); hostFailure {
		return err
	}

	if strings.ContainsRune(uri, '#') {
		return dynamicErrorCause(errCodeXTDE1160, err, "cannot load document %q with fragment identifier: %v", uri, err)
	}

	return dynamicErrorCause(lexicon.ErrFODC0002, err, "cannot load document %q: %v", uri, err)
}

// resourceURIResolver leaves the XPath/static IRI context intact and applies
// XSLT resource escaping only when the application is asked to fetch a resource.
type resourceURIResolver struct{ xpath.URIResolver }

func (r resourceURIResolver) Resolve(ctx context.Context, reference string) (io.ReadCloser, error) {
	return r.URIResolver.Resolve(ctx, uripath.EscapeResourceReference(reference))
}

func (r resourceURIResolver) ValidateResolvedDocument(ctx context.Context, reference string, doc *xdm.Document) (*xdm.Document, error) {
	return xpath.ValidateResolvedDocument(ctx, r.URIResolver, uripath.EscapeResourceReference(reference), doc)
}

// A document loaded by xsl:evaluate also requires the stylesheet's input
// type-annotation and whitespace processing before XPath reads its metadata.
type dynamicDocumentResolver struct {
	resourceURIResolver
	execution *execContext
}

func (r dynamicDocumentResolver) ValidateResolvedDocument(ctx context.Context, reference string, doc *xdm.Document) (*xdm.Document, error) {
	validated, err := r.resourceURIResolver.ValidateResolvedDocument(ctx, reference, doc)
	if err != nil || validated.Validation() == nil {
		return validated, err
	}

	prepared, err := r.execution.prepareInputNode(ctx, validated)
	if err != nil {
		return nil, err
	}

	return prepared.(*xdm.Document), nil //nolint:forcetypeassert // preprocessing retains node kinds
}

func openDocumentVia(ctx context.Context, uri string, resolver xpath.URIResolver) (io.ReadCloser, error) {
	uri = uripath.EscapeResourceReference(uri)
	if resolver == nil {
		return nil, fmt.Errorf("no URIResolver configured for %q", uri)
	}

	return resolver.Resolve(ctx, uri)
}

// documentBaseDir derives the base passed to resolveDocumentURI /
// resolveAgainstBaseURI for a runtime document base such as a stylesheet or
// node base URI.
//
// For a URI base (it has a scheme per [uripath.URIScheme]) the FULL base URI is
// returned unchanged: the URI-aware resolvers delegate to [uripath.ResolveSchemaURI],
// which performs RFC 3986 resolution and replaces the base's last path segment
// itself. Applying filepath.Dir here would instead collapse the "//" authority
// separator (e.g. "mem://pkg/main.xsl" -> "mem:/pkg"), dropping the host so a
// sibling "doc.xml" wrongly resolves to "mem:/pkg/doc.xml" instead of
// "mem://pkg/doc.xml".
//
// Local filesystem bases use the same directory rules as compile-time module
// resolution, retaining drive and UNC roots. A trailing slash denotes a
// directory; otherwise the last segment is treated as a filename.
func documentBaseDir(base string) string {
	if base == "" {
		return ""
	}

	if uripath.URIScheme(base) != "" {
		return base
	}

	return uripath.LocalFileDir(base)
}

// A caller-supplied Windows base uses backslashes as separators. Normalize
// them before escaping the IRI; otherwise they become literal %5C bytes.
func escapeResourceBase(base string) string {
	if !uripath.HasURIScheme(base) {
		base = uripath.ToSlash(base)
	}

	return uripath.EscapeResourceReference(base)
}

// lookupXSLTFunctionArity returns the static arities for XSLT-defined functions that
// live in the fn: namespace. It is the single source of truth consulted by
// compile-time checks (e.g. validatePatternFunctions) that run without an
// execContext. The runtime registries in xsltFunctions / xsltFunctionsNS must
// stay consistent with these arities; TestXSLTFunctionAritiesMatchRegistry guards
// against drift.
func lookupXSLTFunctionArity(key string) ([2]int, bool) {
	switch key {
	case lexicon.FnGenerateID, lexicon.FnCurrentMergeGroup, lexicon.FnCopyOf, lexicon.FnSnapshot:
		return [2]int{0, 1}, true
	case lexicon.FnCurrent, lexicon.FnCurrentGroup, lexicon.FnCurrentGroupingKey, lexicon.FnCurrentMergeKey, funcAvailableSystemProperties, fnNameCurrentOutputURI:
		return [2]int{0, 0}, true
	case fnNameDocument, nameUnparsedEntityURI, nameUnparsedEntityPublicID, fnNameFunctionAvailable:
		return [2]int{1, 2}, true
	case nameDoc, funcSystemProperty, fnNameElementAvailable, fnNameTypeAvailable, lexicon.FnAccumulatorBefore, lexicon.FnAccumulatorAfter, nameRegexGroup, fnNameTransform, nameStreamAvailable:
		return [2]int{1, 1}, true
	case keyLocalName:
		return [2]int{2, 3}, true
	}

	var zero [2]int

	return zero, false
}

func xsltFunctionAcceptsVersionArity(version int, name string, arity int) bool {
	if version < processorXSLT30 && (name == nameUnparsedEntityURI || name == nameUnparsedEntityPublicID) && arity > 1 {
		return false
	}

	return xsltFunctionAcceptsArity(name, arity)
}

// xsltFunctionAcceptsArity reports whether an XSLT-defined function (fn:
// namespace) with the given local name exists and accepts the given arity.
func xsltFunctionAcceptsArity(name string, arity int) bool {
	bounds, ok := lookupXSLTFunctionArity(name)
	if !ok {
		return false
	}

	return arity >= bounds[0] && arity <= bounds[1]
}

type xsltFunc struct {
	name          string
	min           int
	max           int
	fn            func(ctx context.Context, args []xdm.Sequence) (xdm.Sequence, error)
	noDynRef      bool   // true if the function must not be called via dynamic function reference
	dynRefError   string // error code to raise on dynamic call
	signature     xpath.TypedFunctionByArity
	resourceOwner *execContext
	resourceScope *Stylesheet
}

func (f *xsltFunc) FuncParamTypesForArity(arity int) []xdm.SequenceType {
	if f.signature != nil {
		return f.signature.FuncParamTypesForArity(arity)
	}

	return xsltFunctionTypes()[functionTypeKey{f.name, arity}].params
}

func (f *xsltFunc) FuncReturnTypeForArity(arity int) *xdm.SequenceType {
	if f.signature != nil {
		return f.signature.FuncReturnTypeForArity(arity)
	}

	return xsltFunctionTypes()[functionTypeKey{f.name, arity}].result
}

func (f *xsltFunc) MinArity() int { return f.min }

func (f *xsltFunc) MaxArity() int { return f.max }

func (f *xsltFunc) Call(ctx context.Context, args []xdm.Sequence) (xdm.Sequence, error) {
	if f.resourceOwner != nil {
		ec, err := functionExecution(ctx, f.resourceOwner)
		if err != nil {
			return nil, err
		}

		ctx = withExecContext(ctx, ec)
		defer ec.pushPackage(f.resourceScope)()

		switch f.name {
		case nameDoc:
			return ec.fnDoc(ctx, args)
		case fnNameDocument:
			return ec.fnDocument(ctx, args)
		case fnNameTransform:
			return ec.fnTransform(ctx, args)
		case nameStreamAvailable:
			return ec.fnStreamAvailable(ctx, args)
		}
	}

	return f.fn(ctx, args)
}

// BindFunctionReference captures lexical state while XPath retains the static
// context of this reference. Runtime resources and caches come from its caller.
func (f *xsltFunc) BindFunctionReference() xpath.Function {
	if f.resourceOwner == nil {
		return f
	}

	bound := *f
	bound.resourceOwner = f.resourceOwner.captureFunctionContext()

	return &bound
}

// NoDynamicRef returns true if this function should not be available
// for named function references (e.g. current-group#0).
func (f *xsltFunc) NoDynamicRef() bool { return f.noDynRef }

// DynRefErrorCode returns the error code to raise when this function
// is called via dynamic reference.
func (f *xsltFunc) DynRefErrorCode() string { return f.dynRefError }

type introspectionFunc struct {
	*xsltFunc
	params []xdm.SequenceType
	result xdm.SequenceType
}

// BindFunctionReference keeps this wrapper's specific type metadata. Its
// introspection closure already retains the static context it describes.
func (f *introspectionFunc) BindFunctionReference() xpath.Function { return f }

func (f *introspectionFunc) FuncParamTypesForArity(arity int) []xdm.SequenceType {
	return f.params[:arity]
}

func (f *introspectionFunc) FuncReturnTypeForArity(_ int) *xdm.SequenceType { return &f.result }

func newIntrospectionFunc(name string, call func(context.Context, []xdm.Sequence) (xdm.Sequence, error)) xpath.Function {
	atomic := func(local string) xdm.SequenceType {
		return xdm.SequenceType{ItemTest: xdm.AtomicOrUnionType{Name: lexicon.EQNamePrefix + lexicon.NamespaceXSD + "}" + local}}
	}

	params := []xdm.SequenceType{atomic(lexicon.TypeString)}
	if name == fnNameFunctionAvailable {
		params = append(params, atomic(lexicon.TypeInteger))
	}

	result := atomic(lexicon.TypeBoolean)
	if name == funcSystemProperty {
		result = atomic(lexicon.TypeString)
	}

	return &introspectionFunc{xsltFunc: &xsltFunc{min: 1, max: len(params), fn: call}, params: params, result: result}
}

// resolveAgainstBaseURI resolves URI references with uripath.ResolveSchemaURI.
// If both arguments are local paths, it joins them with portable slash semantics,
// treating a base whose last segment contains a dot as a file. Absolute references
// remain unchanged; a failed URI resolution returns the original reference.
func resolveAgainstBaseURI(uri string, baseURI string) string {
	if uri == "" || baseURI == "" {
		return uri
	}
	// Absolute-URI ref, or any ref against a URI base: defer to the shared
	// canonical resolver (RFC 3986 + OmitHost preservation). On error, fall
	// back to the raw ref, producing no host-dropping filepath join.
	if uripath.URIScheme(uri) != "" || uripath.URIScheme(baseURI) != "" {
		resolved, err := uripath.ResolveSchemaURI(uri, baseURI)
		if err != nil {
			return uri
		}

		return resolved
	}
	// Both base and ref are local filesystem paths. Resolve with forward-slash
	// (path) semantics so the result uses '/' on every OS; uripath.IsAbsolutePath
	// recognizes both POSIX- and Windows-absolute refs regardless of GOOS.
	if uripath.IsAbsolutePath(uri) {
		return uri
	}

	baseDir := baseURIDir(baseURI)

	return uripath.JoinLocalBaseDir(baseDir, uri)
}

func splitURIFragment(uri string) (string, string) {
	base, fragment, found := strings.Cut(uri, "#")
	if !found {
		return uri, ""
	}

	return base, fragment
}

// baseURIDir extracts the directory from a local-filesystem base URI in
// forward-slash form. If the base looks like a file path (last segment contains
// a dot) the last segment is dropped; otherwise the base itself is treated as a
// directory. uripath.LocalBaseDir performs this in slash space on every OS, so
// the result never gains backslashes on Windows.
func baseURIDir(baseURI string) string {
	return uripath.LocalBaseDir(baseURI)
}
