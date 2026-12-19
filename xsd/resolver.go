package xsd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/nilcheck"
	"github.com/skarm/xmlsec/internal/streamio"
	"github.com/skarm/xmlsec/internal/transform/xdm"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/internal/uriref"
	"github.com/skarm/xmlsec/resource"
)

// Only a standalone resolver signal can produce this internal error.
var errAbsentDocument = errors.New("xsd: no document at schema location")

// schemaLoader enforces the resource budgets for one compilation.
type schemaLoader struct {
	resolver          resource.Resolver
	limits            document.Limits
	namespaces        *schemaNamespaces
	remaining         int
	documents         int
	version           Version
	attributeDefaults bool
}

func (l *schemaLoader) load(ctx context.Context, uri string) (*xdm.Document, error) {
	doc, err := l.parse(ctx, uri)
	if err != nil {
		return nil, fmt.Errorf("schemaLocation %q: %w", uri, err)
	}

	return doc, nil
}

func (l *schemaLoader) parse(ctx context.Context, uri string) (*xdm.Document, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	base, err := uriref.Base(uri)
	if err != nil || base == nil || strings.Contains(uri, "#") {
		return nil, resource.ErrPolicy
	}

	if l.documents <= 0 || l.remaining <= 0 {
		return nil, ErrLimit
	}

	r, err := l.resolver.Resolve(ctx, uri)
	if !nilcheck.IsNil(r) {
		defer func() { _ = r.Close() }()
	}

	if nilcheck.IsNil(r) && err == ErrLocationAbsent && ctx.Err() == nil { //nolint:errorlint // A wrapped or joined error must still fail.
		l.documents--
		return nil, errAbsentDocument
	}

	if err != nil || nilcheck.IsNil(r) {
		return nil, errors.Join(resource.ErrResource, err)
	}

	bounded := &streamio.Reader{
		Context: ctx, Source: r, Limit: int64(min(l.remaining, l.limits.MaxBytes)), LimitError: ErrLimit,
	}

	// A namespace name is a literal identifier, not a retrieval target.
	// Match the root schema's language profile without enabling DTD processing.
	parser := tree.ParseOptions{Limits: l.limits, AllowRelativeNamespaces: true, AllowXML11: l.version == Version11}

	parsed, err := parser.ParseReader(ctx, bounded)
	if err != nil {
		return nil, errors.Join(ErrSchema, err)
	}

	if l.version == Version10 {
		if err := checkFacetValues(ctx, parsed); err != nil {
			return nil, err
		}
	}

	if !l.attributeDefaults {
		_, root := tree.Unwrap(parsed.Root())

		l.attributeDefaults, err = hasAttributeDefaults(ctx, root)
		if err != nil {
			return nil, err
		}
	}

	// Preserve the normalized size cap without constructing a second XML input.
	const maxNestedSchemaBytes = 10 << 20
	if _, err := parsed.WriteXML(ctx, io.Discard, min(l.limits.MaxBytes, maxNestedSchemaBytes)); err != nil {
		return nil, err
	}

	doc, err := xdm.WrapDocument(ctx, parsed)
	if err != nil {
		return nil, err
	}

	l.remaining -= int(bounded.ReadBytes)
	l.documents--
	l.namespaces.record(parsed, base, false)

	return doc, nil
}

type schemaNamespaces struct {
	names          map[string]struct{}
	emptyImports   map[string]struct{}
	emptyResources map[string]struct{}
}

func newSchemaNamespaces() *schemaNamespaces {
	return &schemaNamespaces{
		names: make(map[string]struct{}), emptyImports: make(map[string]struct{}), emptyResources: make(map[string]struct{}),
	}
}

func (n *schemaNamespaces) record(doc *document.Document, base *url.URL, principal bool) {
	root := doc.Root()
	if root.Name() != (document.Name{Space: Namespace, Local: "schema"}) {
		return
	}

	target, _ := root.Attribute(document.Name{Local: "targetNamespace"})
	target = strings.Trim(target, lexicon.XMLWhitespace)

	if target != "" || principal {
		n.names[target] = struct{}{}
	} else if base != nil {
		n.emptyResources[base.String()] = struct{}{}
	}

	for _, el := range root.Children() {
		if el.Name() != (document.Name{Space: Namespace, Local: "import"}) {
			continue
		}

		if namespace, _ := el.Attribute(document.Name{Local: "namespace"}); strings.Trim(namespace, lexicon.XMLWhitespace) != "" {
			continue
		}

		location, _ := el.Attribute(document.Name{Local: "schemaLocation"})
		if location = strings.Trim(location, lexicon.XMLWhitespace); location == "" {
			continue
		}

		_, node := tree.Unwrap(el)

		if uri, err := uriref.Resolve(location, base, "", node); err == nil {
			n.emptyImports[uri] = struct{}{}
		}
	}
}

func (n *schemaNamespaces) result() map[string]struct{} {
	for uri := range n.emptyResources {
		if _, imported := n.emptyImports[uri]; imported {
			n.names[""] = struct{}{}
			break
		}
	}

	return n.names
}
