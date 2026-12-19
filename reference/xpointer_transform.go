package reference

import (
	"context"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/tree"
)

const (
	// XPointerTransform is the RFC 9231 §2.5.1 algorithm identifier.
	XPointerTransform = "http://www.w3.org/2001/04/xmldsig-more#xptr"
	// XPointerNamespace identifies the XPointer parameter element.
	XPointerNamespace = "http://www.w3.org/2001/04/xmldsig-more/xptr"
)

// SelectXPointer applies the RFC 9231 §2.5.1 transform to an already parsed
// XML input. The parameter is character data, not a URI fragment. No percent
// decoding takes place. The bounded SameDocumentOptions schemes support
// multiple subtrees here, plus //QName[@QName='literal'] as in the RFC.
// Only explicit ID rules supply ID typing. Shorthand pointers omit comments.
func SelectXPointer(ctx context.Context, doc *document.Document, pointer string, rules []IDAttributeRule) (document.NodeSet, error) {
	if ctx == nil || doc == nil || !doc.Root().Valid() {
		return document.NodeSet{}, ErrInput
	}

	input, err := doc.AllNodes(ctx)
	if err != nil {
		return document.NodeSet{}, err
	}

	set, _, err := selectXPointer(ctx, input, pointer, rules, maximumPointerVisits)

	return set, err
}

// input is the complete snapshot parsed from the transform octet stream.
func selectXPointer(ctx context.Context, input document.NodeSet, pointer string, rules []IDAttributeRule, budget int) (document.NodeSet, int, error) {
	if err := ctx.Err(); err != nil {
		return document.NodeSet{}, 0, err
	}

	if len(pointer) > maximumPointerBytes || budget <= 0 {
		return document.NodeSet{}, 0, ErrLimit
	}

	pointer = strings.Trim(pointer, pointerWhitespace)
	if pointer == "" || strings.HasPrefix(pointer, "#") || !utf8.ValidString(pointer) {
		return document.NodeSet{}, 0, ErrInput
	}

	// Charge the complete input (including attributes and namespace nodes)
	// once for indexing. Subsequent scheme attempts share one traversal budget.
	limit := min(budget, maximumPointerVisits)
	if input.Len() > limit {
		return document.NodeSet{}, 0, ErrLimit
	}

	resolver, err := NewSameDocumentResolverWithRules(ctx, input.Document(), rules)
	if err != nil {
		return document.NodeSet{}, input.Len(), err
	}

	scope := newPointerScope(resolver, limit-input.Len(), false)
	result, err := scope.transformSelection(ctx, input, pointer)

	return result, limit - scope.remaining, err
}

func (p *pointerScope) transformSelection(ctx context.Context, input document.NodeSet, pointer string) (document.NodeSet, error) {
	if tree.NCName(pointer) {
		target, ok := p.resolver.ids[pointer]
		if !ok {
			return document.NodeSet{}, fmt.Errorf("%w: unresolved shorthand", ErrInput)
		}

		set, err := target.Subtree(ctx)
		if err != nil {
			return document.NodeSet{}, err
		}

		return tree.FilterNodeSet(ctx, set, func(n document.Node) bool { return n.Kind() != document.CommentNode })
	}

	parts, err := pointerParts(ctx, pointer)
	if err != nil {
		return document.NodeSet{}, err
	}

	for i, part := range parts {
		var (
			elements []*tree.Node
			whole    bool
		)

		if path, desc := strings.CutPrefix(part.data, "//"); part.scheme == pointerSchemeXPointer && desc {
			elements, err = p.descendantMatches(ctx, path)
		} else {
			elements, whole, err = p.resolve(ctx, parts[i:i+1])
		}

		if err != nil {
			return document.NodeSet{}, err
		}

		if whole {
			return input, nil
		}

		if len(elements) > 0 {
			return selectedSubtrees(ctx, input, elements)
		}
	}

	return document.NodeSet{}, fmt.Errorf("%w: no supported XPointer selection", ErrUnsupported)
}

// Only the fixed descendant equality form is recognized. Unknown forms
// fall through to the next framework part without invoking XPath or I/O.
func (p *pointerScope) descendantMatches(ctx context.Context, path string) ([]*tree.Node, error) {
	name, predicate, ok := strings.Cut(path, "[@")
	if !ok {
		return nil, nil
	}

	tag, ok := p.stepName(name)
	if !ok {
		return nil, nil
	}

	attr, condition, ok := strings.Cut(predicate, "=")
	if !ok {
		return nil, nil
	}

	key, ok := p.stepName(strings.TrimRight(attr, pointerWhitespace))
	if !ok {
		return nil, nil
	}

	literal, ok := strings.CutSuffix(condition, "]")

	literal = strings.Trim(literal, pointerWhitespace)
	if !ok || len(literal) < 2 || literal[0] != '\'' && literal[0] != '"' || literal[0] != literal[len(literal)-1] || strings.IndexByte(literal[1:len(literal)-1], literal[0]) >= 0 {
		return nil, nil
	}

	value := literal[1 : len(literal)-1]

	var (
		selected []*tree.Node
		visit    func(*tree.Node) error
	)

	visit = func(n *tree.Node) error {
		if err := ctx.Err(); err != nil {
			return err
		}

		cost := 1 + len(n.Attrs)
		if p.remaining < cost {
			return ErrLimit
		}

		p.remaining -= cost

		if n.Kind == tree.ElementNode && n.Name == tag {
			for _, a := range n.Attrs {
				if a.Name == key && a.Value == value {
					selected = append(selected, n)
					// A matching subtree already includes all nested matches.
					return nil
				}
			}
		}

		for _, child := range n.Children {
			if err := visit(child); err != nil {
				return err
			}
		}

		return nil
	}
	if err := visit(tree.Root(p.resolver.doc)); err != nil {
		return nil, err
	}

	return selected, nil
}

// Build a membership index once, avoiding repeated node-set unions. Axis
// nodes unwrap to their owning element. Document-level siblings stay out.
func selectedSubtrees(ctx context.Context, input document.NodeSet, elements []*tree.Node) (document.NodeSet, error) {
	members := make(map[*tree.Node]bool, len(elements))

	pending := elements
	for len(pending) > 0 {
		if err := ctx.Err(); err != nil {
			return document.NodeSet{}, err
		}

		n := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		members[n] = true
		pending = append(pending, n.Children...)
	}

	return tree.FilterNodeSet(ctx, input, func(n document.Node) bool {
		_, node := tree.UnwrapNode(n)
		return members[node]
	})
}
