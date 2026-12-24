package transformxml

import (
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/reference"
)

const (
	opcSignature = "http://schemas.openxmlformats.org/package/2006/digital-signature"
	opcByID      = "RelationshipReference"
	opcByType    = "RelationshipsGroupReference"
	opcID        = "SourceId"
	opcType      = "SourceType"
)

func parseRelationships(children []*tree.Node) (reference.Transform, error) {
	t := reference.Transform{Algorithm: reference.RelationshipTransform}
	if len(children) > reference.MaxRelationshipSelectors {
		return t, reference.ErrLimit
	}

	for _, child := range children {
		if child.Name.Space != opcSignature || len(child.Attrs) != 1 || len(child.Children) != 0 {
			return t, reference.ErrInput
		}

		a := child.Attrs[0]

		var item reference.RelationshipSelector

		switch {
		case child.Name.Local == opcByID && a.Name == (tree.Name{Local: opcID}):
			item.SourceID = a.Value
		case child.Name.Local == opcByType && a.Name == (tree.Name{Local: opcType}):
			item.SourceType = a.Value
		default:
			return t, reference.ErrInput
		}

		t.Relationships = append(t.Relationships, item)
	}

	return t, reference.ValidateTransformParameters(t)
}

func appendRelationships(parent *tree.Node, items []reference.RelationshipSelector) {
	for _, s := range items {
		local, attr, value := opcByID, opcID, s.SourceID
		if s.SourceType != "" {
			local, attr, value = opcByType, opcType, s.SourceType
		}

		child := &tree.Node{Kind: tree.ElementNode, Name: tree.Name{Space: opcSignature, Local: local}, Prefix: "mdssi", NS: []tree.Namespace{{Prefix: "mdssi", URI: opcSignature}}}
		setAttr(child, attr, value)
		add(parent, child)
	}
}
