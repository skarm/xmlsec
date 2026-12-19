// Package uriref shares the bounded XML security URI-context contract.
package uriref

import (
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"

	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/tree"
)

// Err reports a malformed or unsupported URI context.
var Err = errors.New("invalid URI context")

// Validate checks URI-reference encoding without authorizing or rewriting it.
func Validate(value string) error {
	// Same-document KeyInfo references also admit XML's double-quoted
	// XPointer id form. Keep this extension out of external resolution.
	const (
		prefix = `#xpointer(id("`
		suffix = `"))`
	)
	if strings.HasPrefix(value, prefix) && strings.HasSuffix(value, suffix) && len(value) > len(prefix)+len(suffix) {
		value = value[len(prefix) : len(value)-len(suffix)]
		if validPart(value, ":", true) {
			return nil
		}

		return Err
	}

	_, err := split(value)

	return err
}

// Base parses an optional absolute hierarchical, fragment-free document base.
func Base(value string) (*url.URL, error) {
	if value == "" {
		return nil, nil
	}

	if err := Validate(value); err != nil {
		return nil, err
	}

	base, err := url.Parse(value)
	if err != nil {
		return nil, fmt.Errorf("%w: malformed base: %w", Err, err)
	}

	if !base.IsAbs() || base.Opaque != "" || strings.Contains(value, "#") {
		return nil, fmt.Errorf("%w: absolute hierarchical fragment-free base required", Err)
	}

	return base, nil
}

// Resolve derives the external URI without fetching or authorizing anything.
// Empty and fragment-only references must be handled in their document scope by
// the caller. A nil base preserves literal URI spelling. Absolute references are
// preserved exactly; relative references inherit the retrieval URI and xml:base.
func Resolve(value string, base *url.URL, resource string, source *tree.Node) (string, error) {
	uri, err := split(value)
	if err != nil {
		return "", err
	}

	if base == nil || uri.scheme != "" {
		return value, nil
	}

	if resource == "" {
		resource = base.String()
	}

	context, err := split(resource)
	if err != nil {
		return "", fmt.Errorf("%w: retrieval URI", Err)
	}

	context, err = xmlBase(context, source, nil, split)
	if err != nil {
		return "", err
	}

	if context.scheme == "" || (context.path != "" && !strings.HasPrefix(context.path, "/")) {
		return "", fmt.Errorf("%w: hierarchical resource base required", Err)
	}

	resolved := uri.resolve(context)
	// A merged path beginning with two slashes would be reparsed as
	// an authority, changing the resource identity.
	if resolved.authority == "" && strings.HasPrefix(resolved.path, "//") {
		return "", Err
	}

	return resolved.String(), nil
}

// xmlBase applies embedded bases from outermost to innermost. Text and
// processing instructions inherit the base of their containing element.
func xmlBase(context components, source *tree.Node, doc *tree.Document, parse func(string) (components, error)) (components, error) {
	baseName := tree.Name{Space: tree.XMLNamespace, Local: lexicon.AttrBase}
	// Attribute xml:base itself uses the owner's inherited base. Do not
	// cross an external entity boundary on the owner while finding it.
	var skip *tree.Node
	if source != nil && source.Kind == tree.AttributeNode && source.Name == baseName {
		skip = source.Parent
	}

	var ancestors []*tree.Node

	for n := source; n != nil; n = n.Parent {
		if n.Kind == tree.ElementNode && n != skip {
			ancestors = append(ancestors, n)
		}

		if doc != nil {
			if origin := tree.NodeBase(doc, n); origin != "" {
				entity, err := parse(origin)
				if err != nil || entity.scheme == "" {
					return components{}, fmt.Errorf("%w: invalid entity URI", Err)
				}

				entity.fragment = ""
				context = entity

				break
			}
		}
	}

	for _, n := range slices.Backward(ancestors) {
		for _, attr := range n.Attrs {
			if attr.Name != baseName {
				continue
			}

			part, err := parse(attr.Value)
			if err != nil {
				return components{}, fmt.Errorf("%w: xml:base: %w", Err, err)
			}

			context = part.resolve(context)
		}
	}

	return context, nil
}
