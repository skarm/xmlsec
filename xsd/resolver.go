package xsd

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"strings"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/nilcheck"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/internal/uriref"
	"github.com/skarm/xmlsec/resource"
)

// Helium retains this FS in its compiled schema for instance hints. Seal it
// after compilation so the compiled object never retains fetch authority.
type schemaLoader struct {
	ctx        context.Context
	resolver   resource.Resolver
	limits     document.Limits
	namespaces *schemaNamespaces
	remaining  int
	documents  int
	version    Version
}

func (l *schemaLoader) seal() {
	l.ctx = nil
	l.resolver = nil
}

type schemaLoadError struct{ error }

func (e schemaLoadError) Unwrap() error       { return e.error }
func (schemaLoadError) FatalSchemaLoad() bool { return true }

func (l *schemaLoader) Open(uri string) (fs.File, error) {
	f, err := l.open(uri)
	if err != nil {
		return nil, schemaLoadError{fmt.Errorf("schemaLocation %q: %w", uri, err)}
	}

	return f, nil
}

func (l *schemaLoader) open(uri string) (fs.File, error) {
	if l.ctx == nil || l.resolver == nil {
		return nil, resource.ErrPolicy
	}

	if err := l.ctx.Err(); err != nil {
		return nil, err
	}

	base, err := uriref.Base(uri)
	if err != nil || base == nil || strings.Contains(uri, "#") {
		return nil, resource.ErrPolicy
	}

	if l.documents <= 0 || l.remaining <= 0 {
		return nil, ErrLimit
	}

	r, err := l.resolver.Resolve(l.ctx, uri)
	if !nilcheck.IsNil(r) {
		defer func() { _ = r.Close() }()
	}

	if err != nil || nilcheck.IsNil(r) {
		return nil, errors.Join(resource.ErrResource, err)
	}

	limit := min(l.remaining, l.limits.MaxBytes)

	raw, err := io.ReadAll(io.LimitReader(r, int64(limit)+1))
	if err != nil {
		return nil, err
	}

	if len(raw) > limit {
		return nil, ErrLimit
	}

	// Run repository parser policy before handing a fetched document to the
	// schema backend. Re-encode validated XML so both parsers see the same tree.
	parsed, err := document.Parse(l.ctx, raw, l.limits)
	if err != nil {
		return nil, errors.Join(ErrSchema, err)
	}

	if l.version == Version10 {
		if err := checkFacetValues(l.ctx, parsed); err != nil {
			return nil, err
		}
	}

	var clean bytes.Buffer

	if _, err := parsed.WriteXML(l.ctx, &clean, l.limits.MaxBytes); err != nil {
		return nil, err
	}

	l.remaining -= len(raw)
	l.documents--
	l.namespaces.record(parsed, base, false)

	return schemaFile{Reader: bytes.NewReader(clean.Bytes())}, nil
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

// The backend only reads and closes the file; resource metadata is unknown.
type schemaFile struct{ *bytes.Reader }

func (schemaFile) Close() error               { return nil }
func (schemaFile) Stat() (fs.FileInfo, error) { return nil, fs.ErrInvalid }
