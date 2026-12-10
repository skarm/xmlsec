package xsd

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/internal/xmlchar"
)

func (r *Result) rewriteExistingQNames(target *tree.Node, element document.Element, oldDefault string) error {
	for i := range target.Attrs {
		attr := &target.Attrs[i]
		key := attributeKey{element, attr.Name}
		annotation, annotated := r.attributes[key]

		updated, prefixes := qualifyExistingQNames(target, annotation, oldDefault)
		if len(prefixes) == 0 && attr.Name == (document.Name{Space: InstanceNamespace, Local: "type"}) &&
			xmlchar.IsValidNCName(xmlchar.CollapseSpace(attr.Value)) {
			// xsi:type is intrinsically a QName even when the schema backend
			// does not expose a typed attribute annotation for it.
			prefixes = map[int]string{0: bindPrefix(target, oldDefault, "")}
		}

		if len(prefixes) == 0 {
			continue
		}

		parts := []string{attr.Value}
		if err := insertQNamePrefixes(parts, prefixes); err != nil {
			return err
		}

		attr.Value = parts[0]

		if annotated {
			r.attributes[key] = updated
		}
	}

	updated, prefixes := qualifyExistingQNames(target, r.elements[element], oldDefault)
	if len(prefixes) == 0 {
		return nil
	}

	var textNodes []*tree.Node

	var parts []string

	for _, child := range target.Children {
		if child.Kind == tree.TextNode {
			textNodes = append(textNodes, child)
			parts = append(parts, child.Data)
		}
	}

	if err := insertQNamePrefixes(parts, prefixes); err != nil {
		return err
	}

	for i, child := range textNodes {
		child.Data = parts[i]
	}

	r.elements[element] = updated

	return nil
}

func qualifyExistingQNames(target *tree.Node, a Annotation, oldDefault string) (Annotation, map[int]string) {
	var prefixes map[int]string

	for i, item := range a.Values {
		if item.QName.Local == "" || item.QName.Space != oldDefault || strings.ContainsRune(item.Lexical, ':') {
			continue
		}

		if prefixes == nil {
			a.Values = slices.Clone(a.Values)
			prefixes = make(map[int]string)
		}

		prefix := bindPrefix(target, oldDefault, "")
		prefixes[i] = prefix
		a.Values[i].Lexical = tree.QName(prefix, item.QName.Local)
	}

	if len(prefixes) != 0 {
		terms := make([]string, len(a.Values))
		for i, item := range a.Values {
			terms[i] = item.Lexical
		}

		a.Normalized = strings.Join(terms, " ")
	}

	return a, prefixes
}

// insertQNamePrefixes retains source whitespace and the position of comments
// and processing instructions when a lexical token spans text nodes.
func insertQNamePrefixes(parts []string, prefixes map[int]string) error {
	index := -1
	insideToken := false
	rewritten := 0

	for i := 0; i < len(parts); i++ {
		part := parts[i]
		if part == "" {
			continue
		}

		var output strings.Builder

		last := 0

		for offset, ch := range part {
			if xmlchar.IsSpace(ch) {
				insideToken = false
			} else if !insideToken {
				insideToken = true
				index++

				if prefix, ok := prefixes[index]; ok {
					output.WriteString(part[last:offset])
					output.WriteString(prefix)
					output.WriteByte(':')

					last = offset
					rewritten++
				}
			}
		}

		if output.Len() != 0 {
			output.WriteString(part[last:])
			parts[i] = output.String()
		}
	}

	if rewritten != len(prefixes) {
		return fmt.Errorf("%w: cannot preserve lexical QName during namespace fixup", ErrUnsupported)
	}

	return nil
}

func (r *Result) checkMaterializedQNames(ctx context.Context, checked *Result) error {
	for element, expected := range r.elements {
		if err := ctx.Err(); err != nil {
			return err
		}

		if element.Node().Document() == r.augmented && !unchangedQNameValues(expected, checked.elements[element]) {
			return fmt.Errorf("%w: default materialization changes QName values at %v", ErrUnsupported, element.Name())
		}
	}

	for key, expected := range r.attributes {
		if err := ctx.Err(); err != nil {
			return err
		}

		if key.element.Node().Document() == r.augmented && !unchangedQNameValues(expected, checked.attributes[key]) {
			return fmt.Errorf("%w: default materialization changes QName values on %v", ErrUnsupported, key.name)
		}
	}

	return nil
}

func unchangedQNameValues(expected, actual Annotation) bool {
	if !hasQName(expected) && !hasQName(actual) {
		return true
	}

	return expected.Type == actual.Type && slices.EqualFunc(expected.Values, actual.Values, func(a, b AtomicValue) bool {
		if a.Type != b.Type || a.Primitive != b.Primitive || a.QName != b.QName {
			return false
		}

		return a.QName.Local != "" || a.Lexical == b.Lexical
	})
}
