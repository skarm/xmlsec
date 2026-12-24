// Package transformxml shares transform XML between XMLDSig and KeyInfo.
package transformxml

import (
	"bytes"
	"context"
	"fmt"
	"maps"
	"slices"
	"sort"
	"strings"

	"github.com/skarm/xmlsec/c14n"
	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/reference"
)

const attrFilter = "Filter"

const (
	nameXPath         = "XPath"
	prefixXPathFilter = "xf"
)

const Namespace = lexicon.NamespaceDSig

func ParseProgram(ctx context.Context, n *tree.Node, doc *document.Document) (reference.Transform, error) {
	var t reference.Transform
	if ctx == nil {
		return t, reference.ErrInput
	}

	if err := ctx.Err(); err != nil {
		return t, err
	}

	children, err := structure(n, lexicon.DSigElementTransform, lexicon.SecurityAttrAlgorithm)
	if err != nil {
		return t, err
	}

	t.Algorithm, err = requiredAttribute(n, lexicon.SecurityAttrAlgorithm)
	if err != nil {
		return t, err
	}

	if err := parseTransformContent(ctx, &t, children, doc); err != nil {
		return t, err
	}

	if err := reference.ValidateTransformParameters(t); err != nil {
		return t, err
	}

	return t, nil
}

func AppendProgram(ctx context.Context, n *tree.Node, t reference.Transform) error {
	if ctx == nil || n == nil {
		return reference.ErrInput
	}

	if err := ctx.Err(); err != nil {
		return err
	}

	if err := reference.ValidateTransformParameters(t); err != nil {
		return err
	}

	if t.Algorithm == reference.XSLT {
		d, err := document.Parse(ctx, t.Stylesheet, document.DefaultLimits())
		if err != nil {
			return err
		}

		add(n, tree.ImportSubtree(tree.Root(d)))

		return nil
	}

	children := make([]*tree.Node, 0, len(t.XPath))
	for _, x := range t.XPath {
		ns, prefix := Namespace, lexicon.PrefixDSig
		if t.Algorithm == reference.XPathFilter2 {
			ns, prefix = reference.XPathFilter2, prefixXPathFilter
		}

		if u, ok := x.Namespaces[prefix]; ok && u != ns {
			return fmt.Errorf("%w: reserved transform prefix %s", reference.ErrPolicy, prefix)
		}

		child := &tree.Node{Kind: tree.ElementNode, Name: document.Name{Space: ns, Local: nameXPath}, Prefix: prefix}
		bindings := make(map[string]string, len(x.Namespaces)+1)
		maps.Copy(bindings, x.Namespaces)
		bindings[prefix] = ns

		keys := make([]string, 0, len(bindings))
		for p := range bindings {
			keys = append(keys, p)
		}

		sort.Strings(keys)

		for _, p := range keys {
			if p != lexicon.PrefixXML {
				child.NS = append(child.NS, tree.Namespace{Prefix: p, URI: bindings[p]})
			}
		}

		if x.Filter != "" {
			setAttr(child, attrFilter, x.Filter)
		}

		text(child, x.Expression)
		child.Parent = n
		children = append(children, child)
	}

	if err := ctx.Err(); err != nil {
		return err
	}

	n.Children = append(n.Children, children...)

	return nil
}

func ParseCanonical(n *tree.Node, local string) (reference.Transform, error) {
	children, err := structure(n, local, lexicon.SecurityAttrAlgorithm)
	if err != nil {
		return reference.Transform{}, err
	}

	uri, err := requiredAttribute(n, lexicon.SecurityAttrAlgorithm)
	if err != nil {
		return reference.Transform{}, err
	}

	if !canonicalAlgorithm(uri) {
		return reference.Transform{}, fmt.Errorf("%w: canonicalization method", reference.ErrUnsupported)
	}

	if len(children) == 0 {
		return reference.Transform{Algorithm: uri}, nil
	}

	if uri != c14n.Exclusive && uri != c14n.ExclusiveWithComments {
		return reference.Transform{}, fmt.Errorf("%w: canonicalization parameters", reference.ErrInput)
	}

	if len(children) != 1 || children[0].Name != (document.Name{Space: c14n.Exclusive, Local: lexicon.C14NElementInclusiveNamespaces}) {
		return reference.Transform{}, fmt.Errorf("%w: canonicalization parameters", reference.ErrInput)
	}

	child := children[0]
	if err := attributes(child, lexicon.C14NAttrPrefixList); err != nil {
		return reference.Transform{}, err
	}

	nested, err := elementChildren(child)
	if err != nil {
		return reference.Transform{}, err
	}

	if len(nested) != 0 {
		return reference.Transform{}, fmt.Errorf("%w: InclusiveNamespaces must be empty", reference.ErrInput)
	}

	list, err := requiredAttribute(child, lexicon.C14NAttrPrefixList)
	if err != nil {
		return reference.Transform{}, err
	}

	prefixes := strings.FieldsFunc(list, func(r rune) bool { return r == ' ' || r == '\t' || r == '\r' || r == '\n' })
	transform := reference.Transform{Algorithm: uri, InclusivePrefixes: prefixes}

	if err := reference.ValidateTransformParameters(transform); err != nil {
		return reference.Transform{}, err
	}

	return transform, nil
}

// Parse reads a complete ds:Transform without executing an application program.
func Parse(ctx context.Context, doc *document.Document, n *tree.Node) (reference.Transform, error) {
	if ctx == nil || n == nil {
		return reference.Transform{}, reference.ErrInput
	}

	if err := ctx.Err(); err != nil {
		return reference.Transform{}, err
	}

	algorithm, err := requiredAttribute(n, lexicon.SecurityAttrAlgorithm)
	if err != nil {
		return reference.Transform{}, err
	}

	if reference.IsExtension(algorithm) {
		return ParseProgram(ctx, n, doc)
	}

	if canonicalAlgorithm(algorithm) {
		return ParseCanonical(n, lexicon.DSigElementTransform)
	}

	children, err := structure(n, lexicon.DSigElementTransform, lexicon.SecurityAttrAlgorithm)
	if err != nil {
		return reference.Transform{}, err
	}

	if algorithm == reference.RelationshipTransform {
		return parseRelationships(children)
	}

	if algorithm == reference.XPointerTransform {
		return parsePointer(children)
	}

	if len(children) != 0 {
		return reference.Transform{}, reference.ErrInput
	}

	return reference.Transform{Algorithm: algorithm}, nil
}

// AppendParameters emits supported canonicalization or program parameters.
func AppendParameters(ctx context.Context, n *tree.Node, t reference.Transform) error {
	if ctx == nil || n == nil {
		return reference.ErrInput
	}

	if err := ctx.Err(); err != nil {
		return err
	}

	if err := reference.ValidateTransformParameters(t); err != nil {
		return err
	}

	if len(t.InclusivePrefixes) != 0 {
		if !isDS(n, lexicon.DSigElementTransform) && !isDS(n, lexicon.DSigElementCanonicalizationMethod) {
			return reference.ErrInput
		}

		child := &tree.Node{
			Kind:   tree.ElementNode,
			Name:   document.Name{Space: c14n.Exclusive, Local: lexicon.C14NElementInclusiveNamespaces},
			Prefix: lexicon.PrefixExclusiveC14N,
			NS:     []tree.Namespace{{Prefix: lexicon.PrefixExclusiveC14N, URI: c14n.Exclusive}},
		}

		setAttr(child, lexicon.C14NAttrPrefixList, strings.Join(t.InclusivePrefixes, " "))
		add(n, child)
	}

	if reference.IsExtension(t.Algorithm) {
		return AppendProgram(ctx, n, t)
	}

	if t.Algorithm == reference.RelationshipTransform {
		appendRelationships(n, t.Relationships)
		return nil
	}

	if t.Algorithm == reference.XPointerTransform {
		child := &tree.Node{Kind: tree.ElementNode, Name: document.Name{Space: reference.XPointerNamespace, Local: "XPointer"}, Prefix: "xp", NS: []tree.Namespace{{Prefix: "xp", URI: reference.XPointerNamespace}}}
		text(child, t.XPointer)
		add(n, child)

		return nil
	}

	if !canonicalAlgorithm(t.Algorithm) && t.Algorithm != c14n.Minimal && t.Algorithm != reference.Base64 && t.Algorithm != reference.EnvelopedSignature {
		return reference.ErrUnsupported
	}

	return nil
}

func standaloneTransformXML(ctx context.Context, doc *document.Document, n *tree.Node) ([]byte, error) {
	const maximumStylesheetXMLBytes = 1 << 20

	d := tree.FromNodes([]*tree.Node{tree.ImportSubtree(n)}, tree.Policy(doc))

	var output bytes.Buffer
	if _, err := d.WriteXML(ctx, &output, maximumStylesheetXMLBytes); err != nil {
		return nil, err
	}

	return output.Bytes(), nil
}

func parseTransformContent(ctx context.Context, t *reference.Transform, children []*tree.Node, doc *document.Document) error {
	if t.Algorithm == reference.XSLT {
		if len(children) != 1 {
			return reference.ErrInput
		}

		var err error

		t.Stylesheet, err = standaloneTransformXML(ctx, doc, children[0])

		return err
	}

	for _, node := range children {
		parameter, err := parseXPathParameter(ctx, node, doc, t.Algorithm)
		if err != nil {
			return err
		}

		t.XPath = append(t.XPath, parameter)
	}

	return nil
}

func parseXPathParameter(ctx context.Context, n *tree.Node, doc *document.Document, algorithm string) (reference.XPathExpression, error) {
	const maximumXPathTextBytes = 16 << 10

	ns := Namespace
	if algorithm == reference.XPathFilter2 {
		ns = reference.XPathFilter2
	}

	if n.Name != (document.Name{Space: ns, Local: nameXPath}) {
		return reference.XPathExpression{}, fmt.Errorf("%w: XPath element namespace", reference.ErrInput)
	}

	x := reference.XPathExpression{Namespaces: make(map[string]string), Here: tree.Wrap(doc, n)}

	var err error
	if algorithm == reference.XPathFilter2 {
		err = attributes(n, attrFilter)
		x.Filter, _ = getAttr(n, document.Name{Local: attrFilter})
	} else {
		err = attributes(n)
	}

	if err != nil {
		return x, err
	}

	length := 0

	for _, child := range n.Children {
		if err := ctx.Err(); err != nil {
			return x, err
		}

		switch child.Kind {
		case tree.TextNode:
			if len(child.Data) > maximumXPathTextBytes-length {
				return x, reference.ErrLimit
			}

			length += len(child.Data)
		case tree.CommentNode, tree.PINode:
		default:
			return x, reference.ErrInput
		}
	}

	var expression strings.Builder
	expression.Grow(length)

	for _, child := range n.Children {
		if err := ctx.Err(); err != nil {
			return x, err
		}

		if child.Kind == tree.TextNode {
			expression.WriteString(child.Data)
		}
	}

	x.Expression = expression.String()

	for _, binding := range tree.Wrap(doc, n).NamespaceNodes() {
		x.Namespaces[binding.Name().Local] = binding.Value()
	}

	return x, nil
}

func canonicalAlgorithm(uri string) bool {
	switch uri {
	case c14n.Exclusive, c14n.ExclusiveWithComments, c14n.Canonical10, c14n.Canonical10WithComments, c14n.Canonical11, c14n.Canonical11WithComments:
		return true
	default:
		return false
	}
}

func attributes(n *tree.Node, allowed ...string) error {
	for _, a := range n.Attrs {
		ok := false

		if a.Name.Space == "" {
			if slices.Contains(allowed, a.Name.Local) {
				ok = true
			}
		}

		if !ok {
			return fmt.Errorf("%w: unexpected attribute on %s", reference.ErrInput, n.Name.Local)
		}
	}

	return nil
}

func structure(n *tree.Node, local string, allowed ...string) ([]*tree.Node, error) {
	if !isDS(n, local) {
		return nil, fmt.Errorf("%w: expected ds:%s", reference.ErrInput, local)
	}

	if err := attributes(n, allowed...); err != nil {
		return nil, err
	}

	return elementChildren(n)
}

func elementChildren(n *tree.Node) ([]*tree.Node, error) {
	var children []*tree.Node

	for _, c := range n.Children {
		switch c.Kind {
		case tree.ElementNode:
			children = append(children, c)
		case tree.CommentNode:
		case tree.TextNode:
			if !tree.IsXMLSpace(c.Data) {
				return nil, fmt.Errorf("%w: unexpected text in %s", reference.ErrInput, n.Name.Local)
			}
		default:
			return nil, fmt.Errorf("%w: processing instruction in signature structure", reference.ErrInput)
		}
	}

	return children, nil
}

func requiredAttribute(n *tree.Node, local string) (string, error) {
	value, ok := getAttr(n, document.Name{Local: local})
	if !ok {
		return "", fmt.Errorf("%w: missing %s", reference.ErrInput, local)
	}

	return value, nil
}

func getAttr(n *tree.Node, name document.Name) (string, bool) {
	for _, a := range n.Attrs {
		if a.Name == name {
			return a.Value, true
		}
	}

	return "", false
}

func isDS(n *tree.Node, local string) bool {
	return n != nil && n.Kind == tree.ElementNode && n.Name == (document.Name{Space: Namespace, Local: local})
}

func add(parent, child *tree.Node) {
	parent.Children = append(parent.Children, child)
	child.Parent = parent
}

func setAttr(n *tree.Node, local, value string) {
	n.Attrs = append(n.Attrs, tree.Attribute{Name: document.Name{Local: local}, Value: value})
}

func text(n *tree.Node, value string) { add(n, &tree.Node{Kind: tree.TextNode, Data: value}) }

func parsePointer(children []*tree.Node) (reference.Transform, error) {
	if len(children) != 1 || children[0].Name != (document.Name{Space: reference.XPointerNamespace, Local: "XPointer"}) || len(children[0].Attrs) != 0 {
		return reference.Transform{}, reference.ErrInput
	}

	var b strings.Builder

	for _, n := range children[0].Children {
		switch n.Kind {
		case tree.TextNode:
			b.WriteString(n.Data)
		case tree.CommentNode, tree.PINode:
		default:
			return reference.Transform{}, reference.ErrInput
		}
	}

	tr := reference.Transform{Algorithm: reference.XPointerTransform, XPointer: b.String()}
	if err := reference.ValidateTransformParameters(tr); err != nil {
		return reference.Transform{}, err
	}

	return tr, nil
}
