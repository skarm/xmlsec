package xsd

import (
	"context"
	"errors"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/transform/xdm"
	"github.com/skarm/xmlsec/internal/tree"
)

type draftCopy struct {
	doc   *xdm.Document
	input *document.Document
}

func checkInput(ctx context.Context, input *document.Document, limits document.Limits) error {
	if ctx == nil || !input.Root().Valid() {
		return document.ErrMalformed
	}

	if err := tree.CheckSnapshotLimits(ctx, input, limits); err != nil {
		if errors.Is(err, document.ErrLimit) {
			return errors.Join(ErrLimit, err)
		}

		return err
	}

	return nil
}

func mustCopySnapshot(input *document.Document) bool {
	_, root := tree.Unwrap(input.Root())
	return root.Parent != nil || tree.HasDTD(input)
}

func schemaDocument(ctx context.Context, input *document.Document) (*xdm.Document, error) {
	if mustCopySnapshot(input) {
		return copyDocument(ctx, input, false)
	}

	// The compiler takes its own copy when conditional inclusion needs pruning.
	return readDocument(ctx, input)
}

func (s *Schema) validationDocument(ctx context.Context, input *document.Document) (*xdm.Document, error) {
	if s.attributeDefaults || mustCopySnapshot(input) {
		return copyDocument(ctx, input, true)
	}

	// A validation view has no retrieval URI. Match the private drafts by
	// leaving parser-side base metadata off the borrowed nodes.
	view := tree.FromNodes(tree.Children(input), tree.DefaultLimits())
	tree.SetDraftXMLVersion(view, input.Version())

	return readDocument(ctx, view)
}

func readDocument(ctx context.Context, input *document.Document) (*xdm.Document, error) {
	_, root := tree.Unwrap(input.Root())

	for _, top := range tree.Children(input) {
		if top.Kind == tree.ElementNode && top != root {
			return nil, document.ErrMalformed
		}
	}

	doc, err := xdm.WrapDocumentWithLexicalXMLID(ctx, input)
	if err != nil {
		return nil, err
	}

	doc.Freeze()

	return doc, nil
}

func copyDocument(ctx context.Context, input *document.Document, includeDTD bool) (*xdm.Document, error) {
	b := draftCopy{input: input, doc: xdm.NewDocumentWithLexicalXMLID(input.Version(), lexicon.EncodingUTF8U, xdm.StandaloneImplicitNo)}
	if includeDTD {
		if err := transferDTD(ctx, b.doc, input); err != nil {
			return nil, err
		}
	}

	var root *xdm.Element

	for _, source := range tree.Children(input) {
		if source.Kind == tree.ElementNode {
			if root != nil {
				return nil, document.ErrMalformed
			}

			elem, err := b.copyElement(ctx, source, true)
			if err != nil {
				return nil, err
			}

			root = elem

			if err := b.doc.SetDocumentElement(elem); err != nil {
				return nil, err
			}
		} else if err := b.copyLeaf(b.doc, source); err != nil {
			return nil, err
		}
	}

	if root == nil {
		return nil, document.ErrMalformed
	}

	return b.doc, nil
}

func transferDTD(ctx context.Context, dst *xdm.Document, src *document.Document) error {
	info, exists := src.DTD()
	if !exists {
		return nil
	}

	if err := ctx.Err(); err != nil {
		return err
	}

	// Carry the declarations already read by the XML parser into the draft.
	info.PublicID, info.SystemID = "", ""
	tree.SetDraftDTD(dst.Snapshot(), info)

	return nil
}

func (b *draftCopy) copyElement(ctx context.Context, source *tree.Node, root bool) (*xdm.Element, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	var binding *xdm.Namespace

	if source.Name.Space != "" {
		binding = xdm.NewNamespace(source.Prefix, source.Name.Space)
	}

	e, err := b.doc.CreateElementNS(source.Name.Local, binding)
	if err != nil {
		return nil, err
	}

	if err := copyNamespaces(e, source, tree.Wrap(b.input, source), root && source.Parent != nil); err != nil {
		return nil, err
	}

	if err := copyAttributes(e, source.Attrs); err != nil {
		return nil, err
	}

	e.SetLine(int(source.SourceLine))

	for _, child := range source.Children {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		if child.Kind == tree.ElementNode {
			imported, err := b.copyElement(ctx, child, false)
			if err != nil {
				return nil, err
			}

			if err := e.AddChild(imported); err != nil {
				return nil, err
			}
		} else if err := b.copyLeaf(e, child); err != nil {
			return nil, err
		}
	}

	return e, nil
}

func copyNamespaces(dst *xdm.Element, source *tree.Node, original document.Element, inherit bool) error {
	if inherit {
		for _, ns := range original.NamespaceNodes() {
			if ns.Name().Local == lexicon.PrefixXML {
				continue
			}

			if err := dst.DeclareNamespace(ns.Name().Local, ns.Value()); err != nil {
				return err
			}
		}
	}

	for _, ns := range source.NS {
		if err := dst.DeclareNamespace(ns.Prefix, ns.URI); err != nil {
			return err
		}
	}

	return nil
}

func copyAttributes(dst *xdm.Element, attrs []tree.Attribute) error {
	for _, a := range attrs {
		var ns *xdm.Namespace
		if a.Name.Space != "" {
			ns = xdm.NewNamespace(a.Prefix, a.Name.Space)
		}

		if err := dst.SetAttributeNS(a.Name.Local, a.Value, ns); err != nil {
			return err
		}
	}

	return nil
}

type childOwner interface {
	AddChild(xdm.Node) error
}

func (b *draftCopy) copyLeaf(dst childOwner, source *tree.Node) error {
	switch source.Kind {
	case tree.TextNode:
		return dst.AddChild(b.doc.CreateText(source.Data))
	case tree.CommentNode:
		return dst.AddChild(b.doc.CreateComment(source.Data))
	case tree.PINode:
		return dst.AddChild(b.doc.CreatePI(source.Name.Local, source.Data))
	default:
		return document.ErrUnsupported
	}
}
