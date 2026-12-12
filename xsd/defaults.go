package xsd

import (
	"cmp"
	"context"
	"errors"
	"io"
	"slices"
	"strconv"
	"strings"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/tree"
)

type xmlDefault struct {
	name  document.Name
	value Annotation
}

func (r *Result) materialize(ctx context.Context, limits document.Limits) (bool, error) {
	r.augmented = r.doc
	defaults := make(map[document.Element][]xmlDefault)
	checkQNames := false

	for element, value := range r.elements {
		if value.Defaulted && value.Normalized != "" {
			defaults[element] = append(defaults[element], xmlDefault{value: value})
			checkQNames = checkQNames || hasQName(value)
		}
	}

	for key, value := range r.attributes {
		if value.Defaulted {
			defaults[key.element] = append(defaults[key.element], xmlDefault{name: key.name, value: value})
			checkQNames = checkQNames || hasQName(value)
		}
	}

	if len(defaults) == 0 {
		return false, ctx.Err()
	}

	for _, group := range defaults {
		slices.SortFunc(group, func(a, b xmlDefault) int {
			if order := cmp.Compare(a.name.Space, b.name.Space); order != 0 {
				return order
			}

			return cmp.Compare(a.name.Local, b.name.Local)
		})
	}

	draft, err := tree.Clone(ctx, r.doc)
	if err != nil {
		return false, err
	}

	_, original := tree.Unwrap(r.doc.Root())
	_, target := tree.Unwrap(draft.Root())
	r.augmented = draft

	if err := r.materializeElement(ctx, original, target, defaults); err != nil {
		return false, err
	}

	if err := tree.CheckSnapshotLimits(ctx, draft, limits); err != nil {
		return false, defaultMaterializationError(err)
	}

	if _, err := draft.WriteXML(ctx, io.Discard, limits.MaxBytes); err != nil {
		return false, defaultMaterializationError(err)
	}

	return checkQNames, nil
}

func defaultMaterializationError(err error) error {
	if errors.Is(err, document.ErrLimit) {
		return errors.Join(ErrLimit, err)
	}

	return err
}

func (r *Result) materializeElement(ctx context.Context, original, target *tree.Node, defaults map[document.Element][]xmlDefault) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	if original.Kind != tree.ElementNode {
		return nil
	}

	source := tree.Wrap(r.doc, original)
	destination := tree.Wrap(r.augmented, target)

	if value, ok := r.elements[source]; ok {
		r.elements[destination] = value
	}

	if r.skipped[source] {
		r.skipped[destination] = true
	}

	for _, attr := range original.Attrs {
		if value, ok := r.attributes[attributeKey{source, attr.Name}]; ok {
			r.attributes[attributeKey{destination, attr.Name}] = value
		}
	}

	if err := r.insertDefaults(target, destination, defaults[source]); err != nil {
		return err
	}

	for index, child := range original.Children {
		if err := r.materializeElement(ctx, child, target.Children[index], defaults); err != nil {
			return err
		}
	}

	return nil
}

func (r *Result) insertDefaults(target *tree.Node, destination document.Element, defaults []xmlDefault) error {
	if oldDefault, _ := tree.ResolvePrefix(target, ""); oldDefault != "" && needsEmptyDefault(defaults) {
		requireEmptyDefault(target, oldDefault)

		if err := r.rewriteExistingQNames(target, destination, oldDefault); err != nil {
			return err
		}
	}

	for _, item := range defaults {
		value := renderDefault(target, item.value)
		if item.name.Local == "" {
			target.Children = append(target.Children, &tree.Node{Kind: tree.TextNode, Data: value.Normalized, Parent: target})
			r.elements[destination] = value

			continue
		}

		attr := tree.Attribute{Name: item.name, Value: value.Normalized}
		if item.name.Space != "" {
			attr.Prefix = bindPrefix(target, item.name.Space, "")
		}

		target.Attrs = append(target.Attrs, attr)
		r.attributes[attributeKey{destination, item.name}] = value
	}

	return nil
}

func hasQName(a Annotation) bool {
	return slices.ContainsFunc(a.Values, func(value AtomicValue) bool { return value.QName.Local != "" })
}

func needsEmptyDefault(defaults []xmlDefault) bool {
	for _, item := range defaults {
		if slices.ContainsFunc(item.value.Values, func(value AtomicValue) bool {
			return value.QName.Local != "" && value.QName.Space == ""
		}) {
			return true
		}
	}

	return false
}

func renderDefault(element *tree.Node, a Annotation) Annotation {
	if !hasQName(a) {
		return a
	}

	a.Values = slices.Clone(a.Values)
	terms := make([]string, len(a.Values))

	for i, value := range a.Values {
		if value.QName.Local != "" {
			if value.QName.Space == "" {
				a.Values[i].Lexical = value.QName.Local
			} else {
				preferred, _, qualified := strings.Cut(value.Lexical, ":")
				if !qualified {
					preferred = ""
				}

				a.Values[i].Lexical = tree.QName(bindPrefix(element, value.QName.Space, preferred), value.QName.Local)
			}
		}

		terms[i] = a.Values[i].Lexical
	}

	a.Normalized = strings.Join(terms, " ")

	return a
}

func bindPrefix(element *tree.Node, namespace, preferred string) string {
	if namespace == document.XMLNamespace {
		return lexicon.PrefixXML
	}

	if preferred != "" && preferred != lexicon.PrefixXML && preferred != lexicon.PrefixXMLNS {
		if uri, found := tree.ResolvePrefix(element, preferred); found && uri == namespace {
			return preferred
		}
	}

	// Reuse a prefix already in scope for the namespace, excluding bindings
	// shadowed nearer the element. A default namespace cannot name attributes.
	for scope := element; scope != nil; scope = scope.Parent {
		for _, binding := range scope.NS {
			if binding.Prefix == "" || binding.URI != namespace {
				continue
			}

			if uri, found := tree.ResolvePrefix(element, binding.Prefix); found && uri == namespace {
				return binding.Prefix
			}
		}
	}

	for i := 1; ; i++ {
		prefix := "xsd" + strconv.Itoa(i)
		uri, exists := tree.ResolvePrefix(element, prefix)

		if !exists {
			if slices.ContainsFunc(element.NS, func(ns tree.Namespace) bool { return ns.Prefix == prefix }) {
				continue
			}

			element.NS = append(element.NS, tree.Namespace{Prefix: prefix, URI: namespace})

			return prefix
		}

		if uri == namespace {
			return prefix
		}
	}
}

// A no-namespace QName is lexical only under an empty default namespace.
// Preserve the containing element's expanded name and the original default
// namespace interpretation of every descendant.
func requireEmptyDefault(element *tree.Node, current string) {
	if element.Prefix == "" && element.Name.Space != "" {
		element.Prefix = bindPrefix(element, element.Name.Space, "")
	}

	for _, child := range element.Children {
		if child.Kind == tree.ElementNode && !slices.ContainsFunc(child.NS, isDefaultNamespace) {
			child.NS = append(child.NS, tree.Namespace{URI: current})
		}
	}

	element.NS = slices.DeleteFunc(element.NS, isDefaultNamespace)
	element.NS = append(element.NS, tree.Namespace{})
}

func isDefaultNamespace(ns tree.Namespace) bool { return ns.Prefix == "" }
