package reference

import (
	"context"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/internal/xmlchar"
)

const (
	// RelationshipTransform is the OPC Relationships transform URI.
	// Enable it explicitly in Options.AllowedTransforms.
	RelationshipTransform = "http://schemas.openxmlformats.org/package/2006/RelationshipTransform"
	// MaxRelationshipSelectors bounds the combined ID and group selector count.
	MaxRelationshipSelectors = 4096
	opcNamespace             = "http://schemas.openxmlformats.org/package/2006/relationships"
)

// RelationshipSelector identifies either one relationship by Id or a group
// by Type. Exactly one field must be nonempty.
type RelationshipSelector struct {
	SourceID   string `json:"sourceId,omitempty"`
	SourceType string `json:"sourceType,omitempty"`
}

func validateRelationships(t Transform) error {
	if len(t.Relationships) == 0 || t.XPointer != "" || len(t.InclusivePrefixes)+len(t.XPath)+len(t.Stylesheet)+len(t.ExceptURIs) != 0 {
		return ErrInput
	}

	if len(t.Relationships) > MaxRelationshipSelectors {
		return ErrLimit
	}

	budget := 1 << 20
	for _, s := range t.Relationships {
		budget -= len(s.SourceID) + len(s.SourceType)
		if budget < 0 {
			return ErrLimit
		}

		if s.SourceID != "" {
			if !tree.NCName(s.SourceID) || s.SourceType != "" {
				return ErrInput
			}
		} else if strings.TrimSpace(s.SourceType) == "" || !utf8.ValidString(s.SourceType) || strings.IndexFunc(s.SourceType, func(r rune) bool { return !xmlchar.IsChar(r) }) >= 0 {
			return ErrInput
		}
	}

	return nil
}

func asciiFoldOPC(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'A' && r <= 'Z' {
			return r + 'a' - 'A'
		}

		return r
	}, s)
}

type opcRow struct {
	id   string
	node *tree.Node
}

// selectRelationships operates on a complete Relationships part. Reject
// unknown markup rather than guessing which version-dependent content to sign.
func selectRelationships(ctx context.Context, input document.NodeSet, selectors []RelationshipSelector, budget int) (document.NodeSet, int, error) {
	if input.Len() > budget {
		return document.NodeSet{}, 0, ErrLimit
	}

	ids, types := map[string]bool{}, map[string]bool{}

	for _, s := range selectors {
		if s.SourceID != "" {
			ids[asciiFoldOPC(s.SourceID)] = true
		} else {
			types[asciiFoldOPC(s.SourceType)] = true
		}
	}

	root := tree.Root(input.Document())
	if root == nil || root.Name != (tree.Name{Space: opcNamespace, Local: "Relationships"}) || len(root.Attrs) != 0 {
		return document.NodeSet{}, 0, ErrInput
	}

	for _, child := range tree.Children(input.Document()) {
		if child != root && child.Kind != tree.CommentNode && child.Kind != tree.TextNode {
			return document.NodeSet{}, 0, ErrInput
		}
	}

	seen := map[string]bool{}

	var rows []opcRow

	for _, child := range root.Children {
		if err := ctx.Err(); err != nil {
			return document.NodeSet{}, 0, err
		}

		if child.Kind == tree.CommentNode || child.Kind == tree.TextNode && tree.IsXMLSpace(child.Data) {
			continue
		}

		row, typ, err := parseOPCRow(child)
		if err != nil || seen[row.id] {
			return document.NodeSet{}, 0, ErrInput
		}

		seen[row.id] = true
		if ids[asciiFoldOPC(row.id)] || types[asciiFoldOPC(typ)] {
			rows = append(rows, row)
		}
	}

	slices.SortFunc(rows, func(a, b opcRow) int { return strings.Compare(a.id, b.id) })

	out := &tree.Node{Kind: tree.ElementNode, Name: root.Name, NS: []tree.Namespace{{URI: opcNamespace}}}
	for _, row := range rows {
		row.node.Parent = out
		out.Children = append(out.Children, row.node)
	}

	result := tree.FromNodes([]*tree.Node{out}, tree.Policy(input.Document()))
	if err := tree.CheckSnapshotLimits(ctx, result, tree.Policy(result)); err != nil {
		return document.NodeSet{}, 0, err
	}

	nodes, err := result.AllNodes(ctx)
	if nodes.Len() > budget-input.Len() {
		return document.NodeSet{}, 0, ErrLimit
	}

	return nodes, nodes.Len() + input.Len(), err
}

func parseOPCRow(child *tree.Node) (opcRow, string, error) {
	if child.Kind != tree.ElementNode || child.Name != (tree.Name{Space: opcNamespace, Local: "Relationship"}) {
		return opcRow{}, "", ErrInput
	}

	for _, node := range child.Children {
		if node.Kind != tree.CommentNode && !(node.Kind == tree.TextNode && tree.IsXMLSpace(node.Data)) {
			return opcRow{}, "", ErrInput
		}
	}

	var id, typ, target, mode string

	for _, attr := range child.Attrs {
		if attr.Name.Space != "" || attr.Value == "" {
			return opcRow{}, "", ErrInput
		}

		switch attr.Name.Local {
		case "Id":
			id = attr.Value
		case "Type":
			typ = attr.Value
		case "Target":
			target = attr.Value
		case "TargetMode":
			mode = attr.Value
		default:
			return opcRow{}, "", ErrInput
		}
	}

	if !tree.NCName(id) || typ == "" || target == "" || mode != "" && mode != "Internal" && mode != "External" {
		return opcRow{}, "", ErrInput
	}

	node := &tree.Node{Kind: tree.ElementNode, Name: child.Name, Attrs: slices.Clone(child.Attrs)}
	if mode == "" {
		node.Attrs = append(node.Attrs, tree.Attribute{Name: tree.Name{Local: "TargetMode"}, Value: "Internal"})
	}

	return opcRow{id, node}, typ, nil
}
