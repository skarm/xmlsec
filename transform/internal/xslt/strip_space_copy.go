// Derived from lestrrat-go/helium at 7362c0a70122a757780f4d0b545a9b370dead6ab.
// Copyright (c) 2015 lestrrat. MIT License; see licenses/MIT-helium.txt at the repository root.

package xslt

import (
	"context"

	"github.com/skarm/xmlsec/internal/transform/xdm"
	"github.com/skarm/xmlsec/internal/transform/xpath"
	"github.com/skarm/xmlsec/xsd"
)

type inputTreeKey struct {
	root xdm.Node
	pkg  *Stylesheet
}

type inputTreeCopy struct {
	root  xdm.Node
	nodes map[xdm.Node]xdm.Node
}

// A document is preprocessed once per package, regardless of how many of its
// nodes occur in the initial selection or in collections. Original trees remain
// available to packages with different rules; keys use tree identity, not URIs.
func (ec *execContext) prepareInputNode(ctx context.Context, node xdm.Node) (xdm.Node, error) {
	if node == nil {
		return nil, nil //nolint:nilnil // a stripped input node is absent
	}

	if original := ec.inputOriginalNodes[node]; original != nil {
		node = original
	} else if namespace, ok := node.(*xdm.NamespaceNodeWrapper); ok {
		if original := remapNamespaceWrapper(ec.inputOriginalNodes, namespace); original != nil {
			node = original
		}
	}

	root := xdm.DocumentRoot(node)
	sheet := ec.effectiveStylesheet()
	doc := root.OwnerDocument()

	validation := doc.Validation()
	if validation != nil && validation.Identity != sheet.schema {
		_, explicit := validation.Identity.(*xsd.Schema)

		owner := ctx.Value(outputValidationIdentityKey{})
		if validation.Identity != owner && (!sheet.schemaImportsEnabled || !explicit) {
			validation = nil
		}
	}

	strip := validation != nil && sheet.inputTypeAnnotations == validationStrip

	schemaWhitespace := sheet.schemaImportsEnabled && hasElementOnlyWhitespace(validation)
	if !strip && len(ec.effectiveStripSpace()) == 0 && !schemaWhitespace || root.Type() != xdm.DocumentNode && root.Type() != xdm.ElementNode {
		ec.importInputValidation(root, validation, nil, strip)
		return node, nil
	}

	key := inputTreeKey{root: root, pkg: sheet}

	prepared, found := ec.inputTrees[key]
	if !found {
		var err error

		prepared, err = ec.copyAndStripTree(ctx, root, validation, strip)
		if err != nil {
			return nil, err
		}

		if ec.inputTrees == nil {
			ec.inputTrees = make(map[inputTreeKey]inputTreeCopy)
			ec.inputOriginalNodes = make(map[xdm.Node]xdm.Node)
		}

		ec.inputTrees[key] = prepared
		ec.importInputValidation(root, validation, prepared.nodes, strip)

		for original, copied := range prepared.nodes {
			ec.inputOriginalNodes[copied] = original
		}
	}

	if namespace, ok := node.(*xdm.NamespaceNodeWrapper); ok {
		return remapNamespaceWrapper(prepared.nodes, namespace), nil
	}
	// Missing entries are whitespace text nodes deliberately omitted from the copy.
	return prepared.nodes[node], nil
}

func hasElementOnlyWhitespace(validation *xdm.DocumentValidation) bool {
	if validation != nil {
		for node, value := range validation.Values {
			if value.Available || node.Type() != xdm.ElementNode {
				continue
			}

			for child := range xdm.Children(node) {
				if isSchemaWhitespace(child) {
					return true
				}
			}
		}
	}

	return false
}

func isSchemaWhitespace(node xdm.Node) bool {
	return (node.Type() == xdm.TextNode || node.Type() == xdm.CDATASectionNode) && isWhitespaceOnlyText(node)
}

func (ec *execContext) copyAndStripTree(ctx context.Context, src xdm.Node, validation *xdm.DocumentValidation, strip bool) (inputTreeCopy, error) {
	if err := xpath.ChargeTree(ctx, src); err != nil {
		return inputTreeCopy{}, err
	}

	dst, err := xdm.CopyTree(src)
	if err != nil {
		return inputTreeCopy{}, err
	}

	nodes := make(map[xdm.Node]xdm.Node)

	var walk func(xdm.Node, xdm.Node)

	walk = func(a, b xdm.Node) {
		nodes[a] = b
		if ea, ok := a.(*xdm.Element); ok {
			eb := b.(*xdm.Element) //nolint:forcetypeassert // cloning retains node kinds
			mapElementAttributes(nodes, ea, eb)
		}

		if a.FirstChild() == nil {
			return
		}

		var value *xdm.ValidatedValue
		if validation != nil {
			value = validation.Values[a]
		}

		stripElementOnlyWhitespace := value != nil && !value.Available && ec.effectiveStylesheet().schemaImportsEnabled
		preserveSimpleContent := !strip && value != nil && value.Normalized != nil
		keep := func(n xdm.Node) bool {
			if stripElementOnlyWhitespace && isSchemaWhitespace(n) {
				return false
			}

			return preserveSimpleContent || !ec.shouldStripWhitespace(n)
		}

		x, y := a.FirstChild(), b.FirstChild()
		for x != nil && y != nil {
			nx, ny := x.NextSibling(), y.NextSibling()
			if keep(y) {
				walk(x, y)
			}

			x, y = nx, ny
		}

		if !preserveSimpleContent {
			xdm.FilterChildren(b, keep)
		}
	}
	walk(src, dst)

	if validation == nil {
		ec.remapAnnotationsToCopy(nodes)
	} else if source, ok := src.(*xdm.Document); ok {
		prepared := dst.(*xdm.Document) //nolint:forcetypeassert // copying a document retains its kind
		preserveInputDocumentValidation(source, prepared, validation, nodes, strip)
	}

	return inputTreeCopy{root: dst, nodes: nodes}, nil
}

// Keep validation on the prepared XDM document so an XPath expression can
// immediately use metadata from a document that it loaded during evaluation.
func preserveInputDocumentValidation(source, prepared *xdm.Document, validation *xdm.DocumentValidation, nodes map[xdm.Node]xdm.Node, strip bool) {
	mapped := xdm.NewDocumentValidation(validation.Identity)
	if !strip {
		validation.CopyValidationElements(mapped, source.DocumentElement(), prepared.DocumentElement())
	} else {
		for node := range validation.IDNodes {
			if target := nodes[node]; target != nil {
				mapped.IDNodes[target] = struct{}{}
			}
		}

		for node := range validation.IDRefNodes {
			if target := nodes[node]; target != nil {
				mapped.IDRefNodes[target] = struct{}{}
			}
		}
	}

	prepared.SetValidation(mapped)
}
