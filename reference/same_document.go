package reference

import (
	"context"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/tree"
)

const (
	defaultIDAttribute    = "ID"
	xpointerIDPrefix      = "xpointer(id("
	xpointerWholeDocument = "xpointer(/)"
	maximumIDRuleElements = 64
	maximumIDRules        = 32
)

// ErrUnresolvedID identifies a missing target in an otherwise valid ID scope.
// It also matches ErrInput through errors.Is.
var ErrUnresolvedID = fmt.Errorf("%w: unresolved ID", ErrInput)

// SameDocumentResolver indexes explicitly typed IDs in one immutable snapshot.
// IDs must be unique NCNames. Resolve supports concurrent calls; it performs no
// schema-based typing or XPath evaluation.
type SameDocumentResolver struct {
	// doc is the immutable document in which references are resolved.
	doc *document.Document
	// ids indexes unique IDs accepted under the configured attribute rules.
	ids map[string]document.Element
	// allowXPointerSchemes enables the bounded scheme-based pointer profile.
	allowXPointerSchemes bool
}

// SameDocumentOptions configures the ID scope and optional addressing forms.
type SameDocumentOptions struct {
	// IDRules sets explicit, application-trusted ID typing. An empty slice
	// supplies no ID attributes.
	IDRules []IDAttributeRule
	// AllowXPointerSchemes enables XPointer Framework fallback, element(),
	// xmlns(), and the supported xpointer() child paths. It does not enable
	// arbitrary XPath evaluation or dereferencing external documents.
	AllowXPointerSchemes bool
}

// IDAttributeRule treats an exact attribute name as an ID on selected element
// names. Empty Elements applies the rule to every element. Repeating a rule for
// the same attribute is allowed; two distinct ID attributes on one element are
// rejected even if their values agree. ID typing does not use local-name guesses,
// automatic xml:id recognition, schemas or DTD declarations.
type IDAttributeRule struct {
	// Attribute is the exact expanded name of the attribute to treat as an ID.
	Attribute document.Name
	// Elements restricts the rule to exact expanded names. Empty applies it to all elements.
	Elements []document.Name
}

// SameDocumentSelection retains the result of resolving a URI in one snapshot.
// It can materialize the selected nodes repeatedly without evaluating the URI.
type SameDocumentSelection struct {
	doc      *document.Document
	target   document.Element
	uri      string
	whole    bool
	comments bool
	visits   int
}

// Target returns an element for an element reference.
func (s SameDocumentSelection) Target() document.Element { return s.target }

// WholeDocument reports whether the URI selects the document node.
func (s SameDocumentSelection) WholeDocument() bool { return s.whole }

// NodeVisits returns the number of children examined while resolving the pointer.
func (s SameDocumentSelection) NodeVisits() int { return s.visits }

// Resolved retains an immutable same-document target and its comment-selection rules.
type Resolved struct {
	data      Data
	selection SameDocumentSelection
}

// NewSameDocumentResolver indexes the explicit application ID attribute and rejects
// duplicate identifiers.
func NewSameDocumentResolver(ctx context.Context, doc *document.Document, idAttribute document.Name) (*SameDocumentResolver, error) {
	if idAttribute == (document.Name{}) {
		idAttribute.Local = defaultIDAttribute
	}

	return NewSameDocumentResolverWithRules(ctx, doc, []IDAttributeRule{{Attribute: idAttribute}})
}

// NewSameDocumentResolverWithRules indexes the union of explicit rules. Rules
// are consumed during construction and are not retained. Empty rules are valid
// (only whole-document URIs can then resolve). At most 32 rules with 64 element
// QNames each are accepted. ID collisions are rejected across all namespaces.
func NewSameDocumentResolverWithRules(ctx context.Context, doc *document.Document, rules []IDAttributeRule) (*SameDocumentResolver, error) {
	return NewSameDocumentResolverWithOptions(ctx, doc, SameDocumentOptions{IDRules: rules})
}

// NewSameDocumentResolverWithOptions indexes IDs and optionally enables
// scheme-based pointers on this immutable document. Resolution permits up to
// 4096 decoded fragment bytes, 32 scheme parts, 64 child steps per part and
// 200,000 visited children per expanded pointer. Supported xpointer() child
// paths start at the document node or a single id(). Steps are QNames with an
// optional positive decimal position such as /item[2]. A position may include
// leading zeros and surrounding XML whitespace inside the brackets. Unprefixed
// names match no namespace. The path must identify exactly one element.
func NewSameDocumentResolverWithOptions(ctx context.Context, doc *document.Document, options SameDocumentOptions) (*SameDocumentResolver, error) {
	rules := options.IDRules

	if ctx == nil || doc == nil || !doc.Root().Valid() {
		return nil, ErrInput
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	if len(rules) > maximumIDRules {
		return nil, fmt.Errorf("%w: too many ID rules", ErrPolicy)
	}

	if err := validateSameDocumentRules(rules); err != nil {
		return nil, err
	}

	r := &SameDocumentResolver{doc: doc, ids: make(map[string]document.Element), allowXPointerSchemes: options.AllowXPointerSchemes}

	if err := r.indexIDNodes(ctx, tree.Root(doc), rules); err != nil {
		return nil, err
	}

	return r, nil
}

// Target resolves a same-document URI without materializing any NodeSet. The
// boolean denotes the document node (not the root element). No trust is implied.
func (r *SameDocumentResolver) Target(ctx context.Context, uri string) (document.Element, bool, error) {
	m, err := r.Select(ctx, uri, maximumPointerVisits)
	if err != nil {
		return document.Element{}, false, err
	}

	return m.target, m.whole, nil
}

// Resolve selects a same-document target and applies URI-specific comment rules.
// The default accepts URI="", #ID, #xpointer(/) and #xpointer(id('ID')), also
// with double-quoted IDs. Use [SameDocumentOptions] for expanded XPointer
// schemes. Fragment percent escapes are decoded once.
func (r *SameDocumentResolver) Resolve(ctx context.Context, uri string) (Resolved, error) {
	selection, err := r.Select(ctx, uri, maximumPointerVisits)
	if err != nil {
		return Resolved{}, err
	}

	return selection.Resolve(ctx)
}

// Resolve materializes the pinned selection and applies its URI-specific comment
// rule. It does not evaluate the original URI again.
func (s SameDocumentSelection) Resolve(ctx context.Context) (Resolved, error) {
	if ctx == nil || s.doc == nil {
		return Resolved{}, ErrInput
	}

	var (
		set document.NodeSet
		err error
	)

	if s.whole {
		set, err = s.doc.AllNodes(ctx)
	} else {
		set, err = s.target.Subtree(ctx)
	}

	if err != nil {
		return Resolved{}, err
	}

	if !s.comments {
		set, err = tree.FilterNodeSet(ctx, set, func(n document.Node) bool { return n.Kind() != document.CommentNode })
		if err != nil {
			return Resolved{}, err
		}
	}

	data, _ := Nodes(set)

	return Resolved{data: data, selection: s}, nil
}

// Select pins a same-document target without constructing a node set. The visit
// limit bounds the children examined by pointer steps, with a ceiling of 200,000
// per pointer. Zero permits choices that examine no child nodes. On an error,
// NodeVisits still reports consumed visits and the selection cannot be resolved.
func (r *SameDocumentResolver) Select(ctx context.Context, uri string, maxNodeVisits int) (SameDocumentSelection, error) {
	const minimumQuotedIDBytes = 3 // opening quote, nonempty NCName, closing quote

	if ctx == nil || r == nil || r.doc == nil {
		return SameDocumentSelection{}, ErrInput
	}

	if err := ctx.Err(); err != nil {
		return SameDocumentSelection{}, err
	}

	if maxNodeVisits < 0 {
		return SameDocumentSelection{}, ErrPolicy
	}

	result := SameDocumentSelection{doc: r.doc, uri: uri}
	id := ""

	switch {
	case uri == "":
		result.whole = true
	case strings.HasPrefix(uri, "#"):
		if r.allowXPointerSchemes && len(uri)-1 > maximumEscapedPointerBytes {
			return SameDocumentSelection{}, fmt.Errorf("%w: XPointer fragment size", ErrLimit)
		}

		fragment, err := url.PathUnescape(uri[1:])
		if err != nil || !utf8.ValidString(fragment) {
			return SameDocumentSelection{}, fmt.Errorf("%w: malformed fragment", ErrInput)
		}

		if r.allowXPointerSchemes && len(fragment) > maximumPointerBytes {
			return SameDocumentSelection{}, fmt.Errorf("%w: XPointer fragment size", ErrLimit)
		}

		switch {
		case tree.NCName(fragment):
			id = fragment
		case r.allowXPointerSchemes:
			return r.resolvePointerSchemes(ctx, uri, fragment, min(maxNodeVisits, maximumPointerVisits))
		case fragment == xpointerWholeDocument:
			result.whole = true
			result.comments = true
		case strings.HasPrefix(fragment, xpointerIDPrefix) && strings.HasSuffix(fragment, "))"):
			value := fragment[len(xpointerIDPrefix) : len(fragment)-2]
			if len(value) < minimumQuotedIDBytes || value[0] != '\'' && value[0] != '"' || value[len(value)-1] != value[0] || !tree.NCName(value[1:len(value)-1]) {
				return SameDocumentSelection{}, fmt.Errorf("%w: XPointer id form", ErrUnsupported)
			}

			id = value[1 : len(value)-1]
			result.comments = true
		default:
			return SameDocumentSelection{}, fmt.Errorf("%w: fragment expression", ErrUnsupported)
		}
	default:
		return SameDocumentSelection{}, fmt.Errorf("%w: not a same-document reference", ErrUnsupported)
	}

	if !result.whole {
		target, ok := r.ids[id]
		if !ok {
			return SameDocumentSelection{}, fmt.Errorf("%w %q", ErrUnresolvedID, id)
		}

		result.target = target
	}

	return result, nil
}

func (r *SameDocumentResolver) indexIDNodes(ctx context.Context, n *tree.Node, rules []IDAttributeRule) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	found := false

	if n.Kind == tree.ElementNode {
		for _, a := range n.Attrs {
			if !matchesIDRule(rules, a.Name, n.Name) {
				continue
			}

			if found {
				return fmt.Errorf("%w: multiple ID attributes on one element", ErrInput)
			}

			found = true

			if !tree.NCName(a.Value) {
				return fmt.Errorf("%w: ID is not an NCName", ErrInput)
			}

			if _, ok := r.ids[a.Value]; ok {
				return fmt.Errorf("%w: duplicate ID %q", ErrInput, a.Value)
			}

			r.ids[a.Value] = tree.Wrap(r.doc, n)
		}
	}

	for _, child := range n.Children {
		if err := r.indexIDNodes(ctx, child, rules); err != nil {
			return err
		}
	}

	return nil
}

// Data returns the immutable resolved transform input.
func (r Resolved) Data() Data { return r.data }

// Target is invalid for a whole-document reference (document node != root element).
func (r Resolved) Target() document.Element { return r.selection.target }

// URI returns the reference URI.
func (r Resolved) URI() string { return r.selection.uri }

// WholeDocument returns whether the URI selects the entire document.
func (r Resolved) WholeDocument() bool { return r.selection.whole }

// RetainsComments returns whether URI resolution retains comment nodes.
func (r Resolved) RetainsComments() bool { return r.selection.comments }

func validateSameDocumentRules(rules []IDAttributeRule) error {
	for _, rule := range rules {
		if !tree.NCName(rule.Attribute.Local) || rule.Attribute.Space == tree.XMLNSNamespace || len(rule.Elements) > maximumIDRuleElements {
			return fmt.Errorf("%w: ID rule", ErrPolicy)
		}

		for _, name := range rule.Elements {
			if !tree.NCName(name.Local) || name.Space == tree.XMLNSNamespace {
				return fmt.Errorf("%w: ID element QName", ErrPolicy)
			}
		}
	}

	return nil
}

func matchesIDRule(rules []IDAttributeRule, a, e document.Name) bool {
	for _, rule := range rules {
		if rule.Attribute != a {
			continue
		}

		if len(rule.Elements) == 0 {
			return true
		}

		if slices.Contains(rule.Elements, e) {
			return true
		}
	}

	return false
}
