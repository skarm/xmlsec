package tree

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/nilcheck"
	"github.com/skarm/xmlsec/internal/streamio"
	"github.com/skarm/xmlsec/internal/xmlchar"
)

// Canonical output bytes and the exclusive-prefix vector are independent admission bounds.
const (
	defaultCanonicalBytes    = 32 << 20
	maximumInclusivePrefixes = 128
)

const (
	// AlgorithmExclusive is the Exclusive C14N 1.0 algorithm URI.
	AlgorithmExclusive = "http://www.w3.org/2001/10/xml-exc-c14n#"
	// AlgorithmCanonical10 is the Canonical XML 1.0 algorithm URI.
	AlgorithmCanonical10 = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315"
	// AlgorithmCanonical11 is the Canonical XML 1.1 algorithm URI.
	AlgorithmCanonical11 = "http://www.w3.org/2006/12/xml-c14n11"
)

// CanonicalOptions sets the private canonicalization algorithm, selection and output
// budget.
type CanonicalOptions struct {
	// AllowXML11 admits XML 1.1 snapshots representable in XML 1.0.
	AllowXML11 bool
	// XML11Fragment preserves XML 1.1 values in a local fragment format.
	XML11Fragment bool
	// Include further restricts an explicit node set during canonical output.
	Include func(NodeRef) bool
	// Algorithm selects the canonicalization algorithm URI.
	Algorithm string
	// Comments includes selected comment nodes in canonical output.
	Comments bool
	// InclusivePrefixes retains these prefixes for Exclusive C14N; #default selects
	// the default namespace.
	InclusivePrefixes []string
	// MaxBytes bounds canonical output bytes. Zero selects 32 MiB.
	MaxBytes int
	// Exclude removes a whole subtree for the restricted enveloped profile.
	// It is not an XPath filter and is not exposed as a general transform API.
	Exclude *Node
}

// ExclusiveOptions is retained for the existing signing implementation.
type ExclusiveOptions struct {
	// Comments includes selected comment nodes in canonical output.
	Comments bool
	// InclusivePrefixes retains these prefixes in Exclusive C14N output.
	InclusivePrefixes []string
	// MaxBytes bounds canonical output bytes. Zero selects 32 MiB.
	MaxBytes int
	// Exclude removes the entire selected subtree for enveloped signatures.
	Exclude *Node
}

// Exclusive writes Exclusive C14N using the private subtree selection options.
func Exclusive(ctx context.Context, w io.Writer, d *Document, start *Node, opt ExclusiveOptions) error {
	return Canonical(ctx, w, d, start, nil, CanonicalOptions{
		Algorithm: AlgorithmExclusive, Comments: opt.Comments,
		InclusivePrefixes: opt.InclusivePrefixes, MaxBytes: opt.MaxBytes, Exclude: opt.Exclude,
	})
}

// Canonical writes the selected nodes in original document order. For a nil set,
// start selects a full subtree (nil start = full document), without materializing
// expanded namespace nodes. Both paths use the same processing implementation.
func Canonical(ctx context.Context, w io.Writer, d *Document, start *Node, set *NodeSet, opt CanonicalOptions) error {
	return canonical(ctx, w, d, start, set, opt, nil, false)
}

// CanonicalWithReplacement streams a selection in document order, allowing an
// explicitly replaced visible element to emit different content. A replaced
// element's own attributes, namespace declarations and descendants are omitted.
// The callback borrows the bounded canonical output writer within the call.
func CanonicalWithReplacement(ctx context.Context, w io.Writer, set NodeSet, opt CanonicalOptions, replace func(*Node, io.Writer) (bool, error)) error {
	return canonical(ctx, w, set.doc, nil, &set, opt, replace, false)
}

// CanonicalReplacementContent canonicalizes the contents of a synthetic fragment
// wrapper. The wrapper supplies namespace and xml:* context but is outside the
// output selection. Each apex element explicitly undeclares an absent default
// namespace so the fragment can be inserted under an unrelated default binding.
func CanonicalReplacementContent(ctx context.Context, w io.Writer, d *Document, opt CanonicalOptions, replace func(*Node, io.Writer) (bool, error)) error {
	return canonical(ctx, w, d, nil, nil, opt, replace, true)
}

func canonical(ctx context.Context, w io.Writer, d *Document, start *Node, set *NodeSet, opt CanonicalOptions, replace func(*Node, io.Writer) (bool, error), content bool) error {
	if ctx == nil || nilcheck.IsNil(w) || d == nil || d.root == nil {
		return fmt.Errorf("%w: nil canonicalization input", ErrMalformed)
	}

	if err := ctx.Err(); err != nil {
		return err
	}

	if opt.XML11Fragment && (!d.xml11 || opt.Algorithm != AlgorithmCanonical11) {
		return fmt.Errorf("%w: XML 1.1 fragment requires an XML 1.1 document and inclusive 1.1 rules", ErrUnsupported)
	}

	if d.xml11 && !opt.AllowXML11 && !opt.XML11Fragment {
		return fmt.Errorf("%w: XML 1.1 canonicalization input", ErrUnsupported)
	}

	if set != nil && (!set.Valid() || set.doc != d || start != nil || opt.Exclude != nil) {
		return fmt.Errorf("%w: invalid node-set canonicalization input", ErrMalformed)
	}

	opt, err := normalizeCanonicalOptions(opt)
	if err != nil {
		return err
	}

	inclusive, err := canonicalInclusivePrefixes(opt.InclusivePrefixes)
	if err != nil {
		return err
	}

	// Canonical XML requires failure for a document containing relative
	// namespace names, including declarations outside the selected node set.
	// Language snapshots can contain them; validate before emitting any bytes.
	if err := canonicalInput(ctx, d.children, d.xml11, opt); err != nil {
		return err
	}

	if d.contextual {
		if err := canonicalInput(ctx, d.contextSource.children, d.contextSource.xml11, opt); err != nil {
			return err
		}
	}

	var parent *Node
	if content {
		parent = d.root
	} else if start != nil {
		parent = start.Parent
	} else if d.contextual {
		parent = d.root.Parent
	}

	writer := canonicalWriter{
		ctx: ctx, opt: opt, inclusive: inclusive,
		sel:     canonicalSelection{doc: d, start: start, set: set, content: content, include: opt.Include},
		out:     streamio.Writer{Context: ctx, Target: w, Limit: int64(opt.MaxBytes), LimitError: fmt.Errorf("%w: output bytes", ErrLimit)},
		scope:   newNamespaceContext(parent),
		replace: replace,
	}
	if content {
		err = writer.writeReplacementContent(d.root)
	} else if start != nil {
		err = writer.visit(start, canonicalFrame{}, 0)
	} else {
		err = writer.writeDocument(d)
	}

	return errors.Join(err, ctx.Err())
}

// XML 1.0 Fifth Edition and XML 1.1 share Name productions. The parser
// already normalized physical line ends. Only values outside Char and
// prefixed namespace undeclarations cannot be carried across unchanged.
func canonicalInput(ctx context.Context, nodes []*Node, xml11 bool, opt CanonicalOptions) error {
	for _, node := range nodes {
		if err := ctx.Err(); err != nil {
			return err
		}

		if xml11 && !opt.XML11Fragment {
			if err := checkXML10Node(node); err != nil {
				return err
			}
		}

		if opt.XML11Fragment && (node.Kind == PINode || node.Kind == CommentNode && opt.Comments) {
			if err := checkXML11Markup(node.Data); err != nil {
				return err
			}
		}

		for _, binding := range node.NS {
			if binding.URI != "" && !absoluteNamespaceURI(binding.URI) {
				return fmt.Errorf("%w: canonicalization requires absolute namespace names", ErrUnsupported)
			}
		}

		if err := canonicalInput(ctx, node.Children, xml11, opt); err != nil {
			return err
		}
	}

	return nil
}

// In comments and PIs a reference would become literal text. Entity
// expansion can introduce line ends after source normalization.
func checkXML11Markup(value string) error {
	for _, r := range value {
		if r == '\r' || xmlchar.IsXML11SerializeAsCharRef(r) {
			return fmt.Errorf("%w: XML 1.1 markup cannot preserve U+%04X", ErrUnsupported, r)
		}
	}

	return nil
}

func canonicalXML10Value(value string) error {
	for _, r := range value {
		if !xmlchar.IsChar(r) {
			return fmt.Errorf("%w: character U+%04X outside XML 1.0", ErrUnsupported, r)
		}
	}

	return nil
}

// The snapshot already contains parsed namespace names. Checking only the URI
// scheme avoids allocating a url.URL for every declaration on every sibling.
func absoluteNamespaceURI(uri string) bool {
	scheme, _, found := strings.Cut(uri, ":")
	if !found || scheme == "" {
		return false
	}

	for i := range len(scheme) {
		c := scheme[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' {
			continue
		}

		if i == 0 || !(c >= '0' && c <= '9' || c == '+' || c == '-' || c == '.') {
			return false
		}
	}

	return true
}

func normalizeCanonicalOptions(opt CanonicalOptions) (CanonicalOptions, error) {
	if opt.Algorithm == "" {
		opt.Algorithm = AlgorithmExclusive
	}

	switch opt.Algorithm {
	case AlgorithmExclusive + "WithComments":
		opt.Algorithm = AlgorithmExclusive
		opt.Comments = true
	case AlgorithmCanonical10 + "#WithComments":
		opt.Algorithm = AlgorithmCanonical10
		opt.Comments = true
	case AlgorithmCanonical11 + "#WithComments":
		opt.Algorithm = AlgorithmCanonical11
		opt.Comments = true
	}

	if opt.Algorithm != AlgorithmExclusive && opt.Algorithm != AlgorithmCanonical10 && opt.Algorithm != AlgorithmCanonical11 {
		return opt, fmt.Errorf("%w: canonicalization algorithm", ErrUnsupported)
	}

	if opt.Algorithm != AlgorithmExclusive && len(opt.InclusivePrefixes) != 0 {
		return opt, fmt.Errorf("%w: InclusiveNamespaces only applies to Exclusive C14N", ErrUnsupported)
	}

	if opt.MaxBytes == 0 {
		opt.MaxBytes = defaultCanonicalBytes
	}

	if opt.MaxBytes < 0 {
		return opt, fmt.Errorf("%w: output budget", ErrLimit)
	}

	if len(opt.InclusivePrefixes) > maximumInclusivePrefixes {
		return opt, fmt.Errorf("%w: inclusive prefixes", ErrLimit)
	}

	return opt, nil
}

func canonicalInclusivePrefixes(prefixes []string) (map[string]struct{}, error) {
	inclusive := make(map[string]struct{}, len(prefixes))

	for _, prefix := range prefixes {
		if prefix == lexicon.C14NDefaultPrefixToken {
			prefix = ""
		} else if !NCName(prefix) || prefix == lexicon.PrefixXMLNS {
			return nil, fmt.Errorf("%w: inclusive namespace prefix", ErrMalformed)
		}

		inclusive[prefix] = struct{}{}
	}

	return inclusive, nil
}

type canonicalSelection struct {
	include func(NodeRef) bool
	doc     *Document
	start   *Node
	set     *NodeSet
	content bool
}

func (s canonicalSelection) has(n *Node) bool {
	if n == nil {
		return false
	}

	if s.content && n == s.doc.root {
		return false
	}

	if s.doc.contextual {
		for parent := s.doc.root.Parent; parent != nil; parent = parent.Parent {
			if parent == n {
				return false
			}
		}
	}

	if s.set != nil {
		return s.contains(ref(s.doc, n))
	}

	if s.start == nil {
		return true
	}

	for p := n; p != nil; p = p.Parent {
		if p == s.start {
			return true
		}
	}

	return false
}

func (s canonicalSelection) attribute(n *Node, i int) bool {
	return s.set == nil || s.contains(attributeRef(s.doc, n, i))
}

func (s canonicalSelection) namespace(n *Node, p string) bool {
	return s.set == nil || s.contains(namespaceRef(s.doc, n, p))
}

// canonicalFrame captures the *selected namespace axis* of the nearest output
// ancestor as well as Exclusive C14N's nearest visibly-utilizing ancestors.
// Using only a map of declarations already printed is incorrect for sparse
// node-sets which intentionally omit individual namespace nodes.
type canonicalFrame struct {
	selected map[string]string
	utilized map[string]string // empty value = no selected namespace at that use
	rendered map[string]string
}

type canonicalWriter struct {
	ctx       context.Context
	opt       CanonicalOptions
	sel       canonicalSelection
	out       streamio.Writer
	escaper   xmlEscaper
	scope     namespaceContext
	inclusive map[string]struct {
		// Attributes are emitted before children, so one buffer serves the walk.
	}
	replace func(*Node, io.Writer) (bool, error)

	attrs          []Attribute
	namespaceNames []string
	// Scratch maps are private to a recursion depth and reused across siblings.
	frames []canonicalFrame
	// Namespace work sets are consumed before descending into children too.
	prefixes     map[string]struct{}
	declarations map[string]string
	err          error
}

func (w *canonicalWriter) put(s string) {
	if w.err == nil {
		_, w.err = io.WriteString(&w.out, s)
	}
}

func (w *canonicalWriter) escape(value string, attribute bool) {
	if w.err != nil {
		return
	}

	replace := func(c byte) string { return xmlEscape(c, attribute) }

	if w.opt.XML11Fragment {
		start := 0

		for i, r := range value {
			if !xmlchar.IsXML11SerializeAsCharRef(r) {
				continue
			}

			w.err = w.escaper.write(&w.out, value[start:i], replace)
			w.put(fmt.Sprintf("&#x%X;", r))

			if w.err != nil {
				return
			}

			start = i + utf8.RuneLen(r)
		}

		value = value[start:]
	}

	w.err = w.escaper.write(&w.out, value, replace)
}

func (w *canonicalWriter) carriage(value string) {
	if w.err == nil {
		w.err = w.escaper.write(&w.out, value, func(c byte) string {
			if c == '\r' {
				return escapeCarriageReturn
			}

			return ""
		})
	}
}

func (w *canonicalWriter) putNamespace(prefix, uri string) {
	w.put(" xmlns")

	if prefix != "" {
		w.put(":")
		w.put(prefix)
	}

	w.put("=\"")
	w.escape(uri, true)
	w.put("\"")
}

func (w *canonicalWriter) writeDocument(d *Document) error {
	before := true

	for _, n := range d.children {
		if n.Kind == ElementNode {
			if err := w.visit(n, canonicalFrame{}, 0); err != nil {
				return err
			}

			before = false

			continue
		}

		if !w.sel.has(n) || !(n.Kind == PINode || n.Kind == CommentNode && w.opt.Comments) {
			continue
		}

		if !before {
			w.put("\n")
		}

		if err := w.visit(n, canonicalFrame{}, 0); err != nil {
			return err
		}

		if before {
			w.put("\n")
		}
	}

	return w.err
}

func (w *canonicalWriter) visit(n *Node, frame canonicalFrame, depth int) error {
	if err := w.ctx.Err(); err != nil {
		return err
	}

	if n == w.opt.Exclude {
		return nil
	}

	visible := w.sel.set == nil || w.sel.has(n)
	if n.Kind == ElementNode {
		if visible && w.replace != nil {
			replaced, err := w.replace(n, &w.out)
			if replaced || err != nil {
				return err
			}
		}

		return w.visitElement(n, frame, visible, depth)
	}

	if visible {
		w.writeLeaf(n)
	}

	return w.err
}

func (w *canonicalWriter) writeReplacementContent(wrapper *Node) error {
	for _, n := range wrapper.Children {
		if err := w.visit(n, canonicalFrame{}, 0); err != nil {
			return err
		}
	}

	return w.err
}

func (w *canonicalWriter) writeLeaf(n *Node) {
	switch n.Kind {
	case TextNode:
		w.escape(n.Data, false)
	case CommentNode:
		if w.opt.Comments {
			w.put(dtdCommentOpen)
			w.carriage(n.Data)
			w.put("-->")
		}
	case PINode:
		w.put(dtdPIOpen)
		w.put(n.Name.Local)

		if n.Data != "" {
			w.put(" ")
			w.carriage(n.Data)
		}

		w.put("?>")
	}
}

func (w *canonicalWriter) visitElement(n *Node, frame canonicalFrame, visible bool, depth int) error {
	mark := w.scope.push(n.NS)
	defer w.scope.pop(mark)

	if depth == len(w.frames) {
		w.frames = append(w.frames, canonicalFrame{})
	}

	scratch := &w.frames[depth]
	selected := frame.selected
	// Full selections have the same namespace axis until a declaration changes.
	// Sparse selections may choose different namespace nodes on every element.
	if w.sel.set != nil || len(n.NS) != 0 || selected == nil {
		scratch.selected = w.selectedNamespaces(n, scratch.selected)
		selected = scratch.selected
	}

	utilized := w.utilizedPrefixes(n, visible)

	toRender := w.namespaceDeclarations(selected, utilized, frame, visible)

	// A prefix can disappear on an omitted ancestor. Reset only a binding
	// actually rendered above us and absent from the source scope. A sparse
	// selection omitting an in-scope namespace node is not an undeclaration.
	if visible && w.opt.XML11Fragment {
		for prefix, uri := range frame.rendered {
			if prefix != "" && uri != "" && w.scope.bindings[prefix] == "" {
				toRender[prefix] = ""
			}
		}
	}

	if w.sel.content && depth == 0 && selected[""] == "" {
		toRender[""] = ""
	}

	if err := w.writeElementStart(n, visible, toRender); err != nil {
		return err
	}

	next := nextCanonicalFrame(frame, selected, utilized, toRender, visible, scratch)
	for _, child := range n.Children {
		if err := w.visit(child, next, depth+1); err != nil {
			return err
		}
	}

	if visible {
		w.put("</")
		w.put(QName(n.Prefix, n.Name.Local))
		w.put(">")
	}

	return w.err
}

func (w *canonicalWriter) selectedNamespaces(n *Node, selected map[string]string) map[string]string {
	if selected == nil {
		selected = make(map[string]string)
	} else {
		clear(selected)
	}

	for prefix, uri := range w.scope.bindings {
		if uri != "" && w.sel.namespace(n, prefix) {
			selected[prefix] = uri
		}
	}

	return selected
}

func (w *canonicalWriter) utilizedPrefixes(n *Node, visible bool) map[string]struct{} {
	if w.prefixes == nil {
		w.prefixes = make(map[string]struct{})
	}

	clear(w.prefixes)

	utilized := w.prefixes
	if !visible {
		return utilized
	}

	utilized[n.Prefix] = struct{}{}

	for i, attribute := range n.Attrs {
		if attribute.Prefix != "" && w.sel.attribute(n, i) {
			utilized[attribute.Prefix] = struct{}{}
		}
	}

	return utilized
}

func (w *canonicalWriter) namespaceDeclarations(selected map[string]string, utilized map[string]struct{}, frame canonicalFrame, visible bool) map[string]string {
	if w.declarations == nil {
		w.declarations = make(map[string]string)
	}

	clear(w.declarations)
	toRender := w.declarations

	for prefix, uri := range selected {
		if prefix == lexicon.PrefixXML {
			continue
		}

		inclusive := w.opt.Algorithm != AlgorithmExclusive
		if !inclusive {
			_, inclusive = w.inclusive[prefix]
		}

		if inclusive {
			if frame.selected[prefix] != uri {
				toRender[prefix] = uri
			}

			continue
		}

		if visible {
			if _, exists := utilized[prefix]; exists {
				_, rendered := frame.rendered[prefix]
				if !rendered || frame.utilized[prefix] != uri {
					toRender[prefix] = uri
				}
			}
		}
	}

	if !visible || selected[""] != "" {
		return toRender
	}

	inclusive := w.opt.Algorithm != AlgorithmExclusive
	if !inclusive {
		_, inclusive = w.inclusive[""]
	}

	if inclusive {
		if frame.selected[""] != "" {
			toRender[""] = ""
		}
	} else if _, exists := utilized[""]; exists && frame.utilized[""] != "" {
		toRender[""] = ""
	}

	return toRender
}

func (w *canonicalWriter) writeElementStart(n *Node, visible bool, toRender map[string]string) error {
	if visible {
		w.put("<")
		w.put(QName(n.Prefix, n.Name.Local))
	}

	prefixes := w.namespaceNames[:0]
	for prefix := range toRender {
		prefixes = append(prefixes, prefix)
	}

	w.namespaceNames = prefixes
	sort.Strings(prefixes)

	for _, prefix := range prefixes {
		w.putNamespace(prefix, toRender[prefix])
	}

	if cap(w.attrs) < len(n.Attrs) {
		w.attrs = make([]Attribute, 0, len(n.Attrs))
	}

	var err error

	w.attrs, err = canonicalAttributes(w.attrs[:0], n, visible, w.sel, w.opt.Algorithm)
	if err != nil {
		return err
	}

	slices.SortFunc(w.attrs, func(a, b Attribute) int { return compareNames(a.Name, b.Name) })

	for _, attribute := range w.attrs {
		w.put(" ")
		w.put(QName(attribute.Prefix, attribute.Name.Local))
		w.put("=\"")
		w.escape(attribute.Value, true)
		w.put("\"")
	}

	if visible {
		w.put(">")
	}

	return w.err
}

func copyBindings(dst, src map[string]string) map[string]string {
	if dst == nil {
		dst = make(map[string]string, len(src))
	} else {
		clear(dst)
	}

	maps.Copy(dst, src)

	return dst
}

func nextCanonicalFrame(frame canonicalFrame, selected map[string]string, utilized map[string]struct{}, toRender map[string]string, visible bool, scratch *canonicalFrame) canonicalFrame {
	if !visible {
		return frame
	}

	next := canonicalFrame{selected: selected, utilized: frame.utilized, rendered: frame.rendered}
	copied := false

	for prefix := range utilized {
		uri := selected[prefix]
		if previous, ok := next.utilized[prefix]; ok && previous == uri {
			continue
		}

		if !copied {
			scratch.utilized = copyBindings(scratch.utilized, frame.utilized)
			next.utilized = scratch.utilized
			copied = true
		}

		next.utilized[prefix] = uri
	}

	if len(toRender) != 0 {
		scratch.rendered = copyBindings(scratch.rendered, frame.rendered)
		next.rendered = scratch.rendered
		maps.Copy(next.rendered, toRender)
	}

	return next
}

func canonicalAttributes(attrs []Attribute, n *Node, visible bool, sel canonicalSelection, algorithm string) ([]Attribute, error) {
	for i, attribute := range n.Attrs {
		if sel.attribute(n, i) {
			attrs = append(attrs, attribute)
		}
	}
	// Inclusive inheritance applies to orphan ELEMENTS only, not loose attrs.
	if !visible || algorithm == AlgorithmExclusive || n.Parent == nil || sel.has(n.Parent) {
		return attrs, nil
	}

	attrs = inheritedXMLAttributes(attrs, n, algorithm)
	if algorithm != AlgorithmCanonical11 {
		return attrs, nil
	}

	value, omittedBase, err := canonicalBase(n, sel)
	if err != nil {
		return nil, err
	}

	if !omittedBase {
		return attrs, nil
	}

	filtered := attrs[:0]
	for _, attribute := range attrs {
		if attribute.Name.Space != XMLNamespace || attribute.Name.Local != lexicon.AttrBase {
			filtered = append(filtered, attribute)
		}
	}

	if value != "" {
		filtered = append(filtered, Attribute{Name: Name{Space: XMLNamespace, Local: lexicon.AttrBase}, Prefix: lexicon.PrefixXML, Value: value})
	}

	return filtered, nil
}

func inheritedXMLAttributes(attrs []Attribute, n *Node, algorithm string) []Attribute {
	have := make(map[string]struct{})

	for _, attribute := range n.Attrs {
		if attribute.Name.Space == XMLNamespace {
			have[attribute.Name.Local] = struct{}{}
		}
	}

	for parent := n.Parent; parent != nil; parent = parent.Parent {
		for _, attribute := range parent.Attrs {
			if attribute.Name.Space != XMLNamespace {
				continue
			}

			if _, exists := have[attribute.Name.Local]; exists {
				continue
			}

			if algorithm == AlgorithmCanonical11 && attribute.Name.Local != lexicon.AttrLang && attribute.Name.Local != xmlSpaceName {
				continue
			}

			have[attribute.Name.Local] = struct{}{}
			attrs = append(attrs, attribute)
		}
	}

	return attrs
}

func canonicalBase(n *Node, sel canonicalSelection) (string, bool, error) {
	// Only contiguous omitted ancestors contribute xml:base, not every ancestor.
	// E11-01 corrects the example in C14N 1.1 section 3.8 accordingly.
	value, hasValue := xmlAttribute(n, lexicon.AttrBase)
	omittedBase := false

	for parent := n.Parent; parent != nil && !sel.has(parent); parent = parent.Parent {
		base, ok := xmlAttribute(parent, lexicon.AttrBase)
		if !ok {
			continue
		}

		omittedBase = true

		if !hasValue {
			value = base
			hasValue = true

			continue
		}

		joined, err := joinURIReferences(base, value)
		if err != nil {
			return "", false, err
		}

		value = joined
	}

	return value, omittedBase, nil
}

func xmlAttribute(n *Node, name string) (string, bool) {
	for _, a := range n.Attrs {
		if a.Name.Space == XMLNamespace && a.Name.Local == name {
			return a.Value, true
		}
	}

	return "", false
}

func (s canonicalSelection) contains(n NodeRef) bool {
	return s.set.Contains(n) && (s.include == nil || s.include(n))
}

func checkXML10Node(node *Node) error {
	if err := canonicalXML10Value(node.Data); err != nil {
		return err
	}

	for _, attr := range node.Attrs {
		if err := canonicalXML10Value(attr.Value); err != nil {
			return err
		}
	}

	for _, binding := range node.NS {
		if binding.Prefix != "" && binding.URI == "" {
			return fmt.Errorf("%w: XML 1.1 prefix undeclaration", ErrUnsupported)
		}

		if err := canonicalXML10Value(binding.URI); err != nil {
			return err
		}
	}

	return nil
}
