package xsd

import (
	"context"
	"errors"

	helium "github.com/lestrrat-go/helium"
	"github.com/lestrrat-go/helium/enum"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/tree"
)

type bridge struct {
	doc   *helium.Document
	input *document.Document
	root  *helium.Element
	nodes map[*helium.Element]document.Element
}

func makeBridge(ctx context.Context, input *document.Document, limits document.Limits, instance bool) (*bridge, error) {
	if ctx == nil || !input.Root().Valid() {
		return nil, document.ErrMalformed
	}

	if err := tree.CheckSnapshotLimits(ctx, input, limits); err != nil {
		if errors.Is(err, document.ErrLimit) {
			return nil, errors.Join(ErrLimit, err)
		}

		return nil, err
	}

	b := &bridge{input: input, doc: helium.NewDocument(input.Version(), "UTF-8", helium.StandaloneImplicitNo)}
	if instance {
		b.nodes = make(map[*helium.Element]document.Element)

		if err := transferDTD(ctx, b.doc, input); err != nil {
			return nil, err
		}
	}

	for _, source := range tree.Children(input) {
		if source.Kind == tree.ElementNode {
			if b.root != nil {
				return nil, document.ErrMalformed
			}

			elem, err := b.copyElement(ctx, source, true)
			if err != nil {
				return nil, err
			}

			b.root = elem

			if err := b.doc.SetDocumentElement(elem); err != nil {
				return nil, err
			}
		} else if err := b.copyLeaf(b.doc, source); err != nil {
			return nil, err
		}
	}

	if b.root == nil {
		return nil, document.ErrMalformed
	}

	return b, nil
}

func transferDTD(ctx context.Context, dst *helium.Document, src *document.Document) error {
	info, exists := src.DTD()
	if !exists {
		return nil
	}

	// Only the already-read declarations travel to the isolated validation
	// document. No schema operation uses the DTD's external subset identifier.
	dtd, err := dst.CreateInternalSubset(info.Name, "", "")
	if err != nil {
		return err
	}

	for name, notation := range info.Notations {
		if err := ctx.Err(); err != nil {
			return err
		}

		if _, err := dtd.AddNotation(name, notation.PublicID, notation.SystemID); err != nil {
			return err
		}
	}

	for name, entity := range info.UnparsedEntities {
		if err := ctx.Err(); err != nil {
			return err
		}

		if _, err := dtd.AddEntity(name, enum.ExternalGeneralUnparsedEntity, entity.PublicID, entity.SystemID, entity.Notation); err != nil {
			return err
		}
	}

	return nil
}

func (b *bridge) copyElement(ctx context.Context, source *tree.Node, root bool) (*helium.Element, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	var binding *helium.Namespace

	if source.Name.Space != "" {
		binding = helium.NewNamespace(source.Prefix, source.Name.Space)
	}

	e, err := b.doc.CreateElementNS(source.Name.Local, binding)
	if err != nil {
		return nil, err
	}

	original := tree.Wrap(b.input, source)
	if b.nodes != nil {
		b.nodes[e] = original
	}

	if err := copyNamespaces(e, source, original, root && source.Parent != nil); err != nil {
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

func copyNamespaces(dst *helium.Element, source *tree.Node, original document.Element, inherit bool) error {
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

func copyAttributes(dst *helium.Element, attrs []tree.Attribute) error {
	for _, a := range attrs {
		var ns *helium.Namespace
		if a.Name.Space != "" {
			ns = helium.NewNamespace(a.Prefix, a.Name.Space)
		}

		if err := dst.SetAttributeNS(a.Name.Local, a.Value, ns); err != nil {
			return err
		}
	}

	return nil
}

type childOwner interface {
	AddChild(helium.Node) error
}

func (b *bridge) copyLeaf(dst childOwner, source *tree.Node) error {
	switch source.Kind {
	case tree.TextNode:
		return dst.AddChild(b.doc.CreateText([]byte(source.Data)))
	case tree.CommentNode:
		return dst.AddChild(b.doc.CreateComment([]byte(source.Data)))
	case tree.PINode:
		return dst.AddChild(b.doc.CreatePI(source.Name.Local, source.Data))
	default:
		return document.ErrUnsupported
	}
}
