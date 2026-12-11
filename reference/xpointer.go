package reference

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/internal/xmlchar"
)

const (
	maximumPointerBytes        = 4096
	maximumEscapedPointerBytes = 3 * maximumPointerBytes
	maximumPointerParts        = 32
	maximumPointerSteps        = 64
	maximumPointerVisits       = 200_000
	maximumSchemeNesting       = 64
	pointerWhitespace          = lexicon.XMLWhitespace
)

// Scheme names in XPointer framework fragments.
const (
	pointerSchemeElement  = "element"
	pointerSchemeXPointer = "xpointer"
	pointerSchemeXMLNS    = "xmlns"
)

type pointerPart struct {
	scheme string
	data   string
}

// Parse the whole framework string before attempting to select a node. Even
// unrecognized schemes must have a well-formed name and balanced scheme data.
func pointerParts(ctx context.Context, fragment string) ([]pointerPart, error) {
	var parts []pointerPart

	for fragment != "" {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		if len(parts) == maximumPointerParts {
			return nil, fmt.Errorf("%w: XPointer part count", ErrLimit)
		}

		scheme, tail, found := strings.Cut(fragment, "(")
		if !found || !xmlchar.IsValidQName(scheme) {
			return nil, fmt.Errorf("%w: XPointer scheme name", ErrInput)
		}

		data, rest, err := pointerSchemeData(tail)
		if err != nil {
			return nil, err
		}

		parts = append(parts, pointerPart{scheme: scheme, data: data})
		fragment = strings.TrimLeft(rest, pointerWhitespace)

		if rest != "" && fragment == "" {
			return nil, fmt.Errorf("%w: trailing XPointer whitespace", ErrInput)
		}
	}

	if len(parts) == 0 {
		return nil, fmt.Errorf("%w: empty XPointer", ErrInput)
	}

	return parts, nil
}

func pointerSchemeData(tail string) (string, string, error) {
	var data strings.Builder

	depth := 1

	for i := 0; i < len(tail); i++ {
		b := tail[i]
		switch b {
		case '^':
			i++
			if i == len(tail) || !strings.ContainsRune("^()", rune(tail[i])) {
				return "", "", fmt.Errorf("%w: invalid XPointer escape", ErrInput)
			}

			b = tail[i]
		case '(':
			depth++
			if depth > maximumSchemeNesting {
				return "", "", fmt.Errorf("%w: XPointer scheme nesting", ErrLimit)
			}
		case ')':
			depth--
			if depth == 0 {
				return data.String(), tail[i+1:], nil
			}
		}

		data.WriteByte(b)
	}

	return "", "", fmt.Errorf("%w: unterminated XPointer scheme", ErrInput)
}

type pointerScope struct {
	resolver   *SameDocumentResolver
	namespaces map[string]string
	remaining  int
	wildcards  bool
}

// resolvePointerSchemes evaluates selectable pointer parts from left to right.
// QName scheme names with a nonempty prefix are extensions to this profile.
func (r *SameDocumentResolver) resolvePointerSchemes(ctx context.Context, uri, fragment string, maxVisits int) (SameDocumentSelection, error) {
	parts, err := pointerParts(ctx, fragment)
	if err != nil {
		return SameDocumentSelection{}, err
	}

	p := newPointerScope(r, maxVisits, false)
	elements, whole, err := p.resolve(ctx, parts)

	visits := maxVisits - p.remaining
	if err != nil {
		return SameDocumentSelection{visits: visits}, err
	}

	selection := SameDocumentSelection{doc: r.doc, uri: uri, whole: whole, comments: true, visits: visits}
	if whole {
		return selection, nil
	}

	switch len(elements) {
	case 0:
		return SameDocumentSelection{visits: visits}, fmt.Errorf("%w: no supported XPointer part selects an element", ErrUnsupported)
	case 1:
		selection.target = tree.Wrap(r.doc, elements[0])

		return selection, nil
	default:
		return SameDocumentSelection{visits: visits}, fmt.Errorf("%w: XPointer selected multiple elements", ErrUnsupported)
	}
}

func newPointerScope(r *SameDocumentResolver, remaining int, wildcards bool) pointerScope {
	return pointerScope{resolver: r, namespaces: map[string]string{"xml": tree.XMLNamespace}, remaining: remaining, wildcards: wildcards}
}

// resolve uses the first nonempty selection, including a multi-element selection.
func (p *pointerScope) resolve(ctx context.Context, parts []pointerPart) ([]*tree.Node, bool, error) {
	for _, part := range parts {
		if err := ctx.Err(); err != nil {
			return nil, false, err
		}

		switch part.scheme {
		case pointerSchemeXMLNS:
			p.bindNamespace(part.data)
		case pointerSchemeElement:
			element, err := p.element(ctx, part.data)
			if err != nil {
				return nil, false, err
			}

			if element != nil {
				return []*tree.Node{element}, false, nil
			}
		case pointerSchemeXPointer:
			if part.data == "/" {
				return nil, true, nil
			}

			elements, err := p.childPath(ctx, part.data)
			if len(elements) != 0 || err != nil {
				return elements, false, err
			}
		}
	}

	return nil, false, nil
}

func (p *pointerScope) bindNamespace(data string) {
	prefix, namespace, ok := strings.Cut(data, "=")
	prefix = strings.TrimRight(prefix, pointerWhitespace)
	namespace = strings.TrimLeft(namespace, pointerWhitespace)

	if !ok || !tree.NCName(prefix) || namespace == "" || strings.ContainsAny(namespace, pointerWhitespace) {
		return
	}

	if prefix == lexicon.PrefixXML || prefix == lexicon.PrefixXMLNS || namespace == tree.XMLNamespace || namespace == tree.XMLNSNamespace {
		return
	}

	p.namespaces[prefix] = namespace
}

func (p *pointerScope) elementByID(id string) *tree.Node {
	_, node := tree.Unwrap(p.resolver.ids[id])
	return node
}

func (p *pointerScope) element(ctx context.Context, data string) (*tree.Node, error) {
	id, positions, err := elementPointer(data)
	if err != nil {
		return nil, err
	}

	var node *tree.Node
	if id != "" {
		node = p.elementByID(id)
	}

	for depth, position := range positions {
		if depth == 0 && id == "" {
			// A document has exactly one top-level element.
			if position != 1 {
				return nil, nil
			}

			node = tree.Root(p.resolver.doc)
		} else if node != nil {
			selected, err := p.children(ctx, node, elementStep{position: position}, nil)
			if err != nil {
				return nil, err
			}

			node = nil
			if len(selected) != 0 {
				node = selected[0]
			}
		}
	}

	return node, nil
}

func elementPointer(data string) (string, []int, error) {
	id, path, more := strings.Cut(data, "/")
	if id != "" && !tree.NCName(id) {
		return "", nil, nil
	}

	var positions []int
	for more {
		if len(positions) == maximumPointerSteps {
			return "", nil, fmt.Errorf("%w: XPointer child steps", ErrLimit)
		}

		var step string

		step, path, more = strings.Cut(path, "/")

		position := pointerPosition(step)
		if position == 0 || step[0] == '0' {
			return "", nil, nil
		}

		positions = append(positions, position)
	}

	return id, positions, nil
}

// A position can never exceed the number of nodes in a bounded document.
func pointerPosition(value string) int {
	for i := range len(value) {
		if b := value[i]; b < '0' || b > '9' {
			return 0
		}
	}

	position, err := strconv.Atoi(value)
	if err != nil {
		return 0
	}

	return position
}

type elementStep struct {
	// An empty name matches any element for element() positional steps.
	name document.Name
	// Zero selects all matching element children in an xpointer() path.
	position int
}

func (p *pointerScope) children(ctx context.Context, parent *tree.Node, step elementStep, selected []*tree.Node) ([]*tree.Node, error) {
	position := 0

	for _, child := range parent.Children {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		if p.remaining == 0 {
			return nil, fmt.Errorf("%w: XPointer child visits", ErrLimit)
		}

		p.remaining--

		if child.Kind != tree.ElementNode || step.name.Local != "" && child.Name != step.name {
			continue
		}

		position++
		if step.position == 0 {
			selected = append(selected, child)
		} else if position == step.position {
			return append(selected, child), nil
		}
	}

	return selected, nil
}

// childPath evaluates absolute or id()-rooted child paths over QNames and,
// for decryption exceptions, wildcard element steps.
func (p *pointerScope) childPath(ctx context.Context, data string) ([]*tree.Node, error) {
	path, id, valid := pointerPath(data)
	if !valid {
		return nil, nil
	}

	root := tree.Root(p.resolver.doc)
	if id != "" {
		root = p.elementByID(id)
		if path == "" && root != nil {
			return []*tree.Node{root}, nil
		}
	}

	steps, err := p.pathSteps(path)
	if err != nil || len(steps) == 0 || root == nil {
		return nil, err
	}

	if id == "" {
		// The initial document-node step selects its sole element child.
		step := steps[0]
		if step.name.Local != "" && step.name != root.Name || step.position > 1 {
			return nil, nil
		}

		steps = steps[1:]
	}

	var next []*tree.Node

	level := []*tree.Node{root}

	for _, step := range steps {
		for _, node := range level {
			next, err = p.children(ctx, node, step, next)
			if err != nil {
				return nil, err
			}
		}

		level, next = next, level[:0]
	}

	return level, nil
}

func pointerPath(data string) (path, id string, valid bool) {
	if path, absolute := strings.CutPrefix(data, "/"); absolute {
		return path, "", path != ""
	}

	id, rest, ok := pointerIDCall(data)
	if rest == "" {
		return "", id, ok
	}

	path, relative := strings.CutPrefix(rest, "/")

	return path, id, ok && relative && path != ""
}

func pointerIDCall(data string) (string, string, bool) {
	const (
		minimumQuotedIDBytes = 3
		idPrefix             = "id("
	)

	tail, ok := strings.CutPrefix(data, idPrefix)
	if !ok {
		return "", "", false
	}

	value, rest, found := strings.Cut(tail, ")")
	if !found || len(value) < minimumQuotedIDBytes || value[0] != '\'' && value[0] != '"' || value[len(value)-1] != value[0] {
		return "", "", false
	}

	id := value[1 : len(value)-1]

	return id, rest, tree.NCName(id)
}

func (p *pointerScope) pathSteps(path string) ([]elementStep, error) {
	var steps []elementStep

	for depth := 0; ; depth++ {
		if depth == maximumPointerSteps {
			return nil, fmt.Errorf("%w: XPointer child steps", ErrLimit)
		}

		part, rest, more := strings.Cut(path, "/")
		qname, predicate, hasPredicate := strings.Cut(part, "[")
		step := elementStep{}

		if !p.wildcards || qname != "*" {
			name, ok := p.stepName(qname)
			if !ok {
				return nil, nil
			}

			step.name = name
		}

		if hasPredicate {
			value, ok := strings.CutSuffix(predicate, "]")

			step.position = pointerPosition(strings.Trim(value, pointerWhitespace))
			if !ok || step.position == 0 {
				return nil, nil
			}
		}

		steps = append(steps, step)

		if !more {
			return steps, nil
		}

		path = rest
	}
}

func (p *pointerScope) stepName(qname string) (document.Name, bool) {
	if !xmlchar.IsValidQName(qname) {
		return document.Name{}, false
	}

	if prefix, local, qualified := strings.Cut(qname, ":"); qualified {
		namespace, ok := p.namespaces[prefix]
		return document.Name{Space: namespace, Local: local}, ok
	}

	return document.Name{Local: qname}, true
}
