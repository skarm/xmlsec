package tree

import (
	"bytes"
	"context"
	"io"
	"maps"
	"strings"
)

// ReadEntityProlog recognizes an internal subset containing only metadata.
// Never resolve external subsets, expand entities or substitute defaults.
// The bounded prefix is replayed without the declaration. All other bytes
// still pass through the normal record parser.
func (o ParseOptions) ReadEntityProlog(ctx context.Context, r io.Reader, doc *Document, content map[string]bool) (io.Reader, bool, error) {
	const maxHeader = 64 << 10

	if !o.AllowDTD || doc == nil {
		return nil, false, nil
	}

	var prefix []byte

	limit := min(maxHeader, o.Limits.MaxBytes)
	for size := 1024; len(prefix) < limit; size *= 2 {
		if err := ctx.Err(); err != nil {
			return nil, false, err
		}

		chunk := make([]byte, min(size, limit-len(prefix)))

		n, err := io.ReadFull(r, chunk)
		if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
			return nil, false, err
		}

		prefix = append(prefix, chunk[:n]...)

		start := bytes.Index(prefix, []byte(dtdDoctypeOpen))
		if start >= 0 {
			end, parseErr := dtdMarkupEnd(string(prefix[start:]), true)
			if parseErr == nil {
				return o.entityProlog(ctx, prefix, start, start+end, r, doc, content)
			}
		}

		if n < len(chunk) {
			break
		}
	}

	return nil, false, nil
}

func (o ParseOptions) entityProlog(ctx context.Context, prefix []byte, start, end int, r io.Reader, doc *Document, content map[string]bool) (io.Reader, bool, error) {
	before := strings.TrimSpace(strings.TrimPrefix(string(prefix[:start]), "\uFEFF"))
	if strings.HasPrefix(before, "<?xml ") && strings.HasSuffix(before, "?>") && strings.Count(before, "<") == 1 && !strings.Contains(before, "encoding") && !strings.Contains(before, "standalone") && !strings.Contains(before, "1.1") {
		before = ""
	}

	if err := validateXMLLiteralCharacters(prefix[start:end], false); err != nil {
		return nil, false, err
	}

	if before != "" {
		return nil, false, nil
	}

	text := normalizeDTDLineEndings(string(prefix[start:end]), false)
	if strings.ContainsAny(text, "%&") {
		return nil, false, nil
	}

	o.DTDResolver = nil

	state := newDTDState(ctx, o)
	if err := state.doctype(text, o.BaseURI); err != nil {
		return nil, false, err
	}

	if len(state.defaults) != 0 || len(state.entities) == 0 {
		return nil, false, nil
	}

	for _, attrs := range state.attributes {
		for _, attr := range attrs {
			if attr.kind != "CDATA" {
				return nil, false, nil
			}
		}
	}

	entities := make(map[string]UnparsedEntity, len(state.entities))
	for name, e := range state.entities {
		if e.notation == "" {
			return nil, false, nil
		}

		entities[name] = UnparsedEntity{SystemID: e.systemID, PublicID: e.publicID, BaseURI: e.base, Notation: e.notation}
	}

	maps.Copy(content, state.elementOnly)

	doc.unparsedEntities = entities
	// Preserve byte accounting and the boundary after an XML declaration.
	for i := start; i < end; i++ {
		prefix[i] = ' '
	}

	return io.MultiReader(bytes.NewReader(prefix), r), true, nil
}

// ApplyRecordEntities adds the document property to an unpublished record
// and discards element-content indentation before constructing the XDM view.
func ApplyRecordEntities(record, source *Document, content map[string]bool) {
	CopyUnparsedEntities(record, source)

	var visit func(*Node)

	visit = func(node *Node) {
		if node.Kind != ElementNode {
			return
		}

		if content[dtdElementName(node)] {
			stripElementOnlyWhitespace(node)
		}

		for _, child := range node.Children {
			visit(child)
		}
	}
	for _, node := range record.children {
		visit(node)
	}
}
