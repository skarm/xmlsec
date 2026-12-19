package xmlenc

import (
	"bytes"
	"context"
	"io"
	"math"
	"sort"
	"strings"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/tree"
)

const (
	fragmentContextName = "xmlsec-context"
	maximumXMLDepth     = 512
)

// The wrapper carries only the actual parent's namespace context. EncryptedData
// declarations and synthetic namespace prefixes must not leak into plaintext:
// even an unused added prefix can invalidate an inclusive XML signature.
func namespaceContext(ctx context.Context, node *tree.Node) ([]tree.Namespace, error) {
	bindings := map[string]string{"": ""}
	seen := make(map[string]struct{})

	for ; node != nil; node = node.Parent {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		for _, ns := range node.NS {
			if _, exists := seen[ns.Prefix]; ns.Prefix != lexicon.PrefixXML && !exists {
				bindings[ns.Prefix] = ns.URI
				seen[ns.Prefix] = struct{}{}
			}
		}
	}

	prefixes := make([]string, 0, len(bindings))
	for prefix := range bindings {
		prefixes = append(prefixes, prefix)
	}

	sort.Strings(prefixes)

	namespaces := make([]tree.Namespace, 0, len(prefixes))
	for _, prefix := range prefixes {
		namespaces = append(namespaces, tree.Namespace{Prefix: prefix, URI: bindings[prefix]})
	}

	return namespaces, ctx.Err()
}

func parseSelectedPlaintext(ctx context.Context, raw []byte, parent *tree.Node, opt DecryptOptions, contextBytes int) (*tree.Node, error) {
	limits := opt.XMLLimits

	if err := elementEncoding(ctx, raw); err != nil {
		return nil, err
	}

	if parent == nil {
		parsed, err := document.Parse(ctx, raw, limits)
		if err != nil || !singleElement(parsed) {
			return nil, ErrDecrypt
		}

		return tree.Root(parsed), nil
	}

	nodes, err := parseContentPlaintext(ctx, raw, parent, opt, contextBytes)
	if err != nil || len(nodes) != 1 || nodes[0].Kind != tree.ElementNode {
		return nil, ErrDecrypt
	}

	return nodes[0], nil
}

func parseContentPlaintext(ctx context.Context, raw []byte, parent *tree.Node, opt DecryptOptions, contextBytes int) ([]*tree.Node, error) {
	limits := opt.XMLLimits

	if err := contentEncoding(ctx, raw); err != nil {
		return nil, err
	}

	if parent == nil || len(raw) > limits.MaxBytes {
		return nil, ErrDecrypt
	}
	// XMLENC 1.1 section 4.5.4: wrap in parent context, parse, remove wrapper.
	// External entities remain disabled. The wrapper has no additional namespace.
	var wrapped bytes.Buffer
	defer func() { clear(wrapped.Bytes()) }()

	namespaces, err := namespaceContext(ctx, parent)
	if err != nil {
		return nil, err
	}

	frame := &tree.Node{Kind: tree.ElementNode, Name: document.Name{Local: fragmentContextName}, NS: namespaces}
	frameDoc := tree.FromNodes([]*tree.Node{frame}, limits)
	// Stream escaping of inherited namespace values under the complete source
	// byte budget; a small plaintext budget must not hide unbounded wrapper I/O.
	if _, err := frameDoc.WriteXML(ctx, &wrapped, contextBytes); err != nil {
		return nil, err
	}

	const closing = "</xmlsec-context>"
	wrapped.Truncate(wrapped.Len() - len(closing))

	parseLimits := limits

	overhead := wrapped.Len() + len(closing)
	if overhead < 0 || parseLimits.MaxBytes > math.MaxInt-overhead {
		return nil, ErrDecrypt
	}

	parseLimits.MaxBytes += overhead
	if parseLimits.MaxDepth < maximumXMLDepth {
		parseLimits.MaxDepth++
	}

	if parseLimits.MaxNodes < math.MaxInt {
		parseLimits.MaxNodes++
	}
	// Inherited namespace declarations are wrapper overhead; the original
	// attribute/depth budgets are checked on the plaintext subtree below.
	parseLimits.MaxAttributesPerElement = max(parseLimits.MaxAttributesPerElement, len(namespaces))

	namespaceLimit := limits.MaxInScopeNamespaces
	if namespaceLimit == 0 {
		namespaceLimit = document.DefaultLimits().MaxInScopeNamespaces
	}
	// The sorted declarations include the default prefix and exclude the implicit xml binding.
	wrapperNamespaces := len(namespaces)
	if namespaces[0].URI != "" {
		wrapperNamespaces++
	}

	if wrapperNamespaces > namespaceLimit {
		parseLimits.MaxInScopeNamespaces = wrapperNamespaces
	}

	parser := document.ParseOptions{Limits: parseLimits}

	var subset string
	if opt.Entities != nil {
		subset = opt.Entities.declarations
		if len(subset) == 0 || len(subset) > limits.MaxBytes-len(raw) {
			return nil, ErrDecrypt
		}

		parser.Profile = document.DTDProfile
	}

	parsed, err := parser.ParseReader(ctx, io.MultiReader(strings.NewReader(subset), bytes.NewReader(wrapped.Bytes()), bytes.NewReader(raw), strings.NewReader(closing)))
	if err != nil {
		return nil, ErrDecrypt
	}

	if wrapperNamespaces > namespaceLimit {
		// A true plaintext element may clear the default binding. Check each
		// subtree with its actual ancestors and the original namespace budget.
		parseLimits.MaxInScopeNamespaces = namespaceLimit
		if err := checkPlaintextNamespaces(ctx, parsed, parseLimits); err != nil {
			return nil, ErrDecrypt
		}
	}

	plain := tree.Root(parsed).Children
	if err := validatePlaintextNodes(ctx, plain, limits); err != nil {
		return nil, err
	}

	return plain, nil
}

func checkPlaintextNamespaces(ctx context.Context, wrapper *document.Document, limits document.Limits) error {
	for _, element := range wrapper.Root().Children() {
		scope, err := tree.ScopeDocument(wrapper, element)
		if err != nil {
			return err
		}

		if err := tree.CheckSnapshotLimits(ctx, scope, limits); err != nil {
			return err
		}
	}

	return nil
}

func validatePlaintextNodes(ctx context.Context, nodes []*tree.Node, limits document.Limits) error {
	count := 0

	var walk func(*tree.Node, int) error

	walk = func(n *tree.Node, depth int) error {
		if err := ctx.Err(); err != nil {
			return err
		}

		count++
		if count > limits.MaxNodes || n.Kind == tree.ElementNode && (depth > limits.MaxDepth || len(n.NS)+len(n.Attrs) > limits.MaxAttributesPerElement) {
			return ErrDecrypt
		}

		for _, child := range n.Children {
			if err := walk(child, depth+1); err != nil {
				return err
			}
		}

		return nil
	}

	for _, node := range nodes {
		if err := walk(node, 1); err != nil {
			return err
		}
	}

	return ctx.Err()
}

// FragmentEntities is an immutable application-supplied internal subset.
type FragmentEntities struct{ declarations string }

// NewFragmentEntities constructs a bounded declaration set from trusted XML
// replacement text. Values can include markup and references. Parameter
// entities and external identifiers cannot be supplied. The caller must
// establish the integrity of this context independently of the ciphertext.
func NewFragmentEntities(values map[string]string) (*FragmentEntities, error) {
	const (
		maxBytes = 64 << 10
		maxCount = 256
	)
	if len(values) == 0 || len(values) > maxCount {
		return nil, ErrPolicy
	}

	names := make([]string, 0, len(values))
	for name, value := range values {
		if len(name) > maxBytes || len(value) > maxBytes || !tree.NCName(name) || strings.Contains(value, "%") {
			return nil, ErrPolicy
		}

		switch name {
		case "lt", "gt", "amp", "apos", "quot":
			return nil, ErrPolicy
		}

		names = append(names, name)
	}

	sort.Strings(names)

	var out strings.Builder
	out.WriteString("<!DOCTYPE " + fragmentContextName + " [")

	for _, name := range names {
		out.WriteString("<!ENTITY " + name + " \"")
		out.WriteString(strings.ReplaceAll(values[name], "\"", "&#34;"))
		out.WriteString("\">")

		if out.Len() > maxBytes-2 {
			return nil, ErrPolicy
		}
	}

	out.WriteString("]>")

	return &FragmentEntities{declarations: out.String()}, nil
}
