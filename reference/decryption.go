package reference

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"iter"
	"net/url"
	"unicode/utf8"

	"github.com/skarm/xmlsec/c14n"
	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/tree"
)

const (
	// DecryptionNamespace is the W3C Decryption Transform parameter namespace.
	DecryptionNamespace = "http://www.w3.org/2002/07/decrypt#"
	// DecryptXML replaces encrypted XML and produces a derived node set.
	DecryptXML = DecryptionNamespace + "XML"
	// DecryptBinary concatenates decrypted payloads in document order.
	DecryptBinary = DecryptionNamespace + "Binary"

	encryptionNamespace     = "http://www.w3.org/2001/04/xmlenc#"
	decryptionElementType   = encryptionNamespace + "Element"
	decryptionContentType   = encryptionNamespace + "Content"
	maximumDecryptionExcept = 128
	maximumDecryptionURI    = 4096
	maximumDecryptionCalls  = 128
	maximumDecryptionDepth  = 16
)

// DecryptionProcessor supplies an explicit plaintext decryption operation for the
// selected EncryptedData. The application authorizes each operation and supplies
// its key, resource and algorithm policy. It must enforce maxBytes before returning
// owned plaintext and may use the complete immutable snapshot of selected. It
// must support concurrency and cooperative cancellation.
type DecryptionProcessor interface {
	Decrypt(context.Context, document.Element, int) ([]byte, error)
}

// DecryptionProcessorFunc adapts an explicitly authorized decryption callback.
type DecryptionProcessorFunc func(context.Context, document.Element, int) ([]byte, error)

// Decrypt calls the supplied callback.
func (f DecryptionProcessorFunc) Decrypt(ctx context.Context, selected document.Element, maxBytes int) ([]byte, error) {
	if f == nil {
		return nil, ErrPolicy
	}

	return f(ctx, selected, maxBytes)
}

// IsDecryptionTransform reports whether the URI selects a W3C decryption mode.
func IsDecryptionTransform(uri string) bool { return uri == DecryptXML || uri == DecryptBinary }

func validateDecryptionParameters(t Transform) error {
	if len(t.XPath) != 0 || len(t.Stylesheet) != 0 || len(t.InclusivePrefixes) != 0 {
		return fmt.Errorf("%w: foreign decryption parameters", ErrInput)
	}

	_, err := parseDecryptionExceptions(context.Background(), t.ExceptURIs)

	return err
}

type decryptionException struct {
	id    string
	parts []pointerPart
}

func parseDecryptionExceptions(ctx context.Context, uris []string) ([]decryptionException, error) {
	if len(uris) > maximumDecryptionExcept {
		return nil, fmt.Errorf("%w: decryption exception count", ErrLimit)
	}

	exceptions := make([]decryptionException, 0, len(uris))
	for _, uri := range uris {
		if len(uri) > maximumDecryptionURI {
			return nil, fmt.Errorf("%w: decryption exception URI", ErrLimit)
		}

		fragment, err := decodeExceptionURI(uri)
		if err != nil {
			return nil, err
		}

		if tree.NCName(fragment) {
			exceptions = append(exceptions, decryptionException{id: fragment})
			continue
		}

		parts, err := pointerParts(ctx, fragment)
		if err != nil {
			return nil, err
		}

		if err := validateExceptionPointer(parts); err != nil {
			return nil, err
		}

		exceptions = append(exceptions, decryptionException{parts: parts})
	}

	return exceptions, nil
}

func decodeExceptionURI(uri string) (string, error) {
	if len(uri) < 2 || uri[0] != '#' {
		return "", fmt.Errorf("%w: decryption exception requires a same-document fragment", ErrInput)
	}

	fragment, err := url.PathUnescape(uri[1:])
	if err != nil || !utf8.ValidString(fragment) {
		return "", fmt.Errorf("%w: malformed decryption exception fragment", ErrInput)
	}

	return fragment, nil
}

func validateExceptionPointer(parts []pointerPart) error {
	p := newPointerScope(nil, 0, true)
	selectable := false

	for _, part := range parts {
		switch part.scheme {
		case lexicon.PrefixXMLNS:
			p.bindNamespace(part.data)
		case "element":
			id, positions, err := elementPointer(part.data)
			if err != nil {
				return err
			}

			selectable = selectable || id != "" || len(positions) != 0
		case "xpointer":
			ok, err := p.checkExceptionPath(part.data)
			if err != nil {
				return err
			}

			selectable = selectable || ok
		}
	}

	if !selectable {
		return fmt.Errorf("%w: decryption exception XPointer form", ErrUnsupported)
	}

	return nil
}

func (p *pointerScope) checkExceptionPath(data string) (bool, error) {
	if data == "/" {
		return true, nil
	}

	path, _, ok := pointerPath(data)
	if !ok || path == "" {
		return ok, nil
	}

	steps, err := p.pathSteps(path)

	return len(steps) != 0, err
}

func encryptedDataName() document.Name {
	return document.Name{Space: encryptionNamespace, Local: "EncryptedData"}
}

type decryptionState struct {
	ctx       context.Context
	processor *processor
	except    []decryptionException
}

type decryptionScope struct {
	doc         *document.Document
	set         document.NodeSet
	excluded    map[*tree.Node]bool
	replacement bool
}

func (p *processor) applyDecryption(ctx context.Context, set document.NodeSet, tr Transform) (Data, error) {
	exceptions, err := parseDecryptionExceptions(ctx, tr.ExceptURIs)
	if err != nil {
		return Data{}, err
	}

	state := decryptionState{ctx: ctx, processor: p, except: exceptions}

	scope := decryptionScope{doc: set.Document(), set: set}
	if err := state.prepare(&scope); err != nil {
		return Data{}, err
	}

	if tr.Algorithm == DecryptBinary {
		return state.binary(scope)
	}

	return state.xml(scope)
}

// prepare accounts for physical traversal even when a previous XPath transform
// left a sparse node set. The encrypted element itself must be selected, but its
// ciphertext descendants need not be selected.
func (s *decryptionState) prepare(scope *decryptionScope) error {
	count := 0
	remaining := s.processor.opt.MaxNodeVisits - s.processor.out.visits

	for range decryptionNodes(tree.Children(scope.doc)) {
		if err := s.ctx.Err(); err != nil {
			return err
		}

		count++
		if count > remaining {
			return fmt.Errorf("%w: decryption node visits", ErrLimit)
		}
	}

	s.processor.out.visits += count

	if len(s.except) == 0 {
		return nil
	}

	excluded, err := s.exceptionTargets(*scope)
	if err != nil {
		return err
	}

	scope.excluded = excluded

	return nil
}

func (s *decryptionState) exceptionTargets(scope decryptionScope) (map[*tree.Node]bool, error) {
	rules := []IDAttributeRule{{Attribute: document.Name{Local: lexicon.SecurityAttrID}, Elements: []document.Name{encryptedDataName()}}}
	if !scope.replacement {
		rules = append(cloneRules(s.processor.opt.IDRules), rules...)
	}

	resolver, err := NewSameDocumentResolverWithRules(s.ctx, scope.doc, rules)
	if err != nil {
		return nil, err
	}

	out := make(map[*tree.Node]bool, len(s.except))
	for _, except := range s.except {
		if err := s.ctx.Err(); err != nil {
			return nil, err
		}

		if except.id != "" {
			_, n := tree.Unwrap(resolver.ids[except.id])
			addEncryptedException(out, n)

			continue
		}
		// In super-decryption the new plaintext lives in a replacement document.
		// W3C requires barename matching there; full path resolution is optional.
		if scope.replacement {
			continue
		}

		remaining := min(maximumPointerVisits, s.processor.opt.MaxNodeVisits-s.processor.out.visits)
		p := newPointerScope(resolver, remaining, true)
		nodes, _, err := p.resolve(s.ctx, except.parts)
		s.processor.out.visits += remaining - p.remaining

		if err != nil {
			return nil, err
		}

		for _, n := range nodes {
			addEncryptedException(out, n)
		}
	}

	return out, nil
}

func addEncryptedException(out map[*tree.Node]bool, node *tree.Node) {
	if node != nil && node.Name == encryptedDataName() {
		out[node] = true
	}
}

func decryptionNodes(nodes []*tree.Node) iter.Seq[*tree.Node] {
	return func(yield func(*tree.Node) bool) {
		walkDecryptionNodes(nodes, yield)
	}
}

func walkDecryptionNodes(nodes []*tree.Node, yield func(*tree.Node) bool) bool {
	for _, n := range nodes {
		if !yield(n) || !walkDecryptionNodes(n.Children, yield) {
			return false
		}
	}

	return true
}

func (s decryptionScope) contains(n *tree.Node) bool {
	return n != nil && (s.replacement && n != tree.Root(s.doc) || s.set.Contains(tree.WrapNode(s.doc, n)))
}

func (s decryptionScope) decrypts(n *tree.Node) bool {
	return n.Kind == tree.ElementNode && n.Name == encryptedDataName() && s.contains(n) && !s.excluded[n]
}

func (s *decryptionState) binary(scope decryptionScope) (Data, error) {
	var plain bytes.Buffer
	defer func() { clear(plain.Bytes()) }()

	for n := range decryptionNodes(tree.Children(scope.doc)) {
		if err := s.ctx.Err(); err != nil {
			return Data{}, err
		}

		if !scope.decrypts(n) {
			continue
		}

		raw, err := s.decrypt(scope.doc, n, s.processor.opt.MaxOutputBytes-plain.Len())
		if err != nil {
			return Data{}, err
		}

		plain.Write(raw)
		clear(raw)
	}

	return Octets(plain.Bytes()), s.ctx.Err()
}

func (s *decryptionState) decrypt(doc *document.Document, n *tree.Node, maximum int) ([]byte, error) {
	if err := s.ctx.Err(); err != nil {
		return nil, err
	}

	if s.processor.decryptions == maximumDecryptionCalls {
		return nil, fmt.Errorf("%w: encrypted element count", ErrLimit)
	}

	s.processor.decryptions++
	limit := min(maximum, s.processor.capacity())

	raw, err := s.processor.opt.Decryption.Decrypt(s.ctx, tree.Wrap(doc, n), limit)
	if ctxErr := s.ctx.Err(); ctxErr != nil {
		clear(raw)
		return nil, ctxErr
	}

	if err != nil {
		clear(raw)
		return nil, err
	}

	if len(raw) > limit {
		clear(raw)
		return nil, fmt.Errorf("%w: decrypted data", ErrLimit)
	}

	if err := s.processor.produce(len(raw)); err != nil {
		clear(raw)
		return nil, err
	}

	return raw, nil
}

func (s *decryptionState) xml(scope decryptionScope) (Data, error) {
	capacity := s.processor.capacity()
	if capacity < 1 {
		return Data{}, fmt.Errorf("%w: replacement serialization", ErrLimit)
	}

	var out bytes.Buffer
	defer func() { clear(out.Bytes()) }()

	err := tree.CanonicalWithReplacement(s.ctx, &out, scope.set,
		tree.CanonicalOptions{Algorithm: c14n.Canonical10, Comments: true, MaxBytes: capacity}, s.replacer(scope, 0))
	if err != nil {
		return Data{}, mapDecryptionLimit(err)
	}

	if err := s.processor.produce(out.Len()); err != nil {
		return Data{}, err
	}

	limits := s.processor.opt.XMLLimits
	limits.MaxBytes = min(limits.MaxBytes, capacity)

	doc, err := document.Parse(s.ctx, out.Bytes(), limits)
	if err != nil {
		return Data{}, invalidDecryptedXML(s.ctx, err)
	}

	set, err := doc.AllNodes(s.ctx)
	if err != nil {
		return Data{}, mapDecryptionLimit(err)
	}

	value, _ := Nodes(set)

	return value, s.processor.visit(value)
}

func (s *decryptionState) replacer(scope decryptionScope, depth int) func(*tree.Node, io.Writer) (bool, error) {
	return func(n *tree.Node, w io.Writer) (bool, error) {
		if !scope.decrypts(n) {
			return false, nil
		}

		return true, s.replaceXML(scope, n, w, depth)
	}
}

func (s *decryptionState) replaceXML(scope decryptionScope, n *tree.Node, w io.Writer, depth int) error {
	nested, err := s.openXML(scope, n, depth)
	if err != nil {
		return err
	}

	// Canonicalization stops at a replaced element. Decryption still covers all
	// selected EncryptedData, including selected descendants of that element.
	if err := s.decryptShadowed(scope, n.Children, depth); err != nil {
		return err
	}

	return mapDecryptionLimit(tree.CanonicalReplacementContent(s.ctx, w, nested.doc,
		tree.CanonicalOptions{Algorithm: c14n.Canonical10, Comments: true, MaxBytes: s.processor.opt.MaxOutputBytes}, s.replacer(nested, depth+1)))
}

func (s *decryptionState) decryptShadowed(scope decryptionScope, roots []*tree.Node, depth int) error {
	for n := range decryptionNodes(roots) {
		if err := s.ctx.Err(); err != nil {
			return err
		}

		if !scope.decrypts(n) {
			continue
		}

		nested, err := s.openXML(scope, n, depth)
		if err != nil {
			return err
		}

		if err := s.decryptShadowed(nested, tree.Root(nested.doc).Children, depth+1); err != nil {
			return err
		}
	}

	return nil
}

func (s *decryptionState) openXML(scope decryptionScope, n *tree.Node, depth int) (decryptionScope, error) {
	if depth == maximumDecryptionDepth {
		return decryptionScope{}, fmt.Errorf("%w: nested encrypted XML", ErrLimit)
	}

	typ, _ := tree.Wrap(scope.doc, n).Attribute(document.Name{Local: lexicon.SecurityAttrType})
	if typ != decryptionElementType && typ != decryptionContentType {
		return decryptionScope{}, fmt.Errorf("%w: encrypted XML Type", ErrInput)
	}

	limits := s.processor.opt.XMLLimits

	raw, err := s.decrypt(scope.doc, n, limits.MaxBytes)
	if err != nil {
		return decryptionScope{}, err
	}

	defer clear(raw)

	fragment, err := parseDecryptionFragment(s.ctx, raw, n.Parent, !scope.contains(n.Parent), typ, limits, tree.Policy(scope.doc).MaxBytes)
	if err != nil {
		return decryptionScope{}, err
	}

	nested := decryptionScope{doc: fragment, replacement: true}
	if err := s.prepare(&nested); err != nil {
		return decryptionScope{}, err
	}

	return nested, nil
}

func mapDecryptionLimit(err error) error {
	if errors.Is(err, document.ErrLimit) {
		return fmt.Errorf("%w: decryption XML bounds", ErrLimit)
	}

	return err
}

func invalidDecryptedXML(ctx context.Context, err error) error {
	if canceled := ctx.Err(); canceled != nil {
		return canceled
	}

	if errors.Is(err, document.ErrLimit) {
		return fmt.Errorf("%w: decrypted XML", ErrLimit)
	}

	return fmt.Errorf("%w: decryption did not yield well-formed XML", ErrInput)
}
