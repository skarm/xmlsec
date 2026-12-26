package main

import (
	"context"
	"encoding/xml"
	"errors"
	"path"
	"strings"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/transform/xdm/lexical"
	"github.com/skarm/xmlsec/xsd"
)

// Compose independent entry points without modifying publisher documents.
// Absolute locations preserve the base URI of each component. An unqualified
// driver schema includes no-namespace documents and imports the others.
func (s suite) compose(ctx context.Context, dir string, entries []link) (*document.Document, error) {
	targets := map[string]string{}
	dependencies := map[string][]string{}

	var files []string

	for _, entry := range entries {
		file := path.Join(dir, entry.Href)

		if _, exists := targets[file]; exists {
			continue
		}

		files = append(files, file)

		doc, err := s.parse(ctx, file, document.XML11DTDProfile, false)
		if err != nil {
			return nil, err
		}

		targets[file], _ = doc.Root().Attribute(document.Name{Local: "targetNamespace"})
		// A redefined or included document must not be added again as
		// an independent entry point with its original component definitions.
		for _, child := range doc.Root().Children() {
			if child.Name().Space != xsd.Namespace {
				continue
			}

			switch child.Name().Local {
			case "include", "override", "redefine":
				if loc, ok := child.Attribute(document.Name{Local: schemaHint}); ok {
					dependencies[file] = append(dependencies[file], path.Join(path.Dir(file), loc))
				}
			}
		}
	}

	roots, err := principalSchemas(files, dependencies)
	if err != nil {
		return nil, err
	}

	var b strings.Builder
	b.WriteString(`<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">`)

	for _, file := range roots {
		ns := targets[file]
		if ns == "" {
			b.WriteString(`<xs:include`)
		} else {
			b.WriteString(`<xs:import namespace="`)

			if err := xml.EscapeText(&b, []byte(ns)); err != nil {
				return nil, err
			}

			b.WriteByte('"')
		}

		b.WriteString(` schemaLocation="`)

		if err := xml.EscapeText(&b, []byte(origin+file)); err != nil {
			return nil, err
		}

		b.WriteString(`"/>`)
	}

	b.WriteString(`</xs:schema>`)

	return (document.ParseOptions{}).ParseText(ctx, b.String())
}

// Every listed schema must be reachable from an entry point. An
// independent root must not hide a disconnected cycle of dependencies.
func principalSchemas(files []string, dependencies map[string][]string) ([]string, error) {
	children := map[string]bool{}

	for _, deps := range dependencies {
		for _, file := range deps {
			children[file] = true
		}
	}

	var roots []string

	for _, file := range files {
		if !children[file] || len(files) == 1 {
			roots = append(roots, file)
		}
	}

	seen := map[string]bool{}

	for pending := roots[:len(roots):len(roots)]; len(pending) > 0; {
		file := pending[0]
		pending = pending[1:]

		if !seen[file] {
			seen[file] = true
			pending = append(pending, dependencies[file]...)
		}
	}

	for _, file := range files {
		if !seen[file] {
			return nil, errors.New("schema dependency cycle without a principal document: " + file)
		}
	}

	if len(roots) == 0 {
		return nil, errors.New("no principal schema document")
	}

	return roots, nil
}

func (s suite) load(ctx context.Context, dir string, entries []link, file string) (*document.Document, error) {
	if len(entries) > 1 {
		return s.compose(ctx, dir, entries)
	}

	return s.parse(ctx, file, document.XML11DTDProfile, false)
}

// Only the offline harness can authorize sibling fixtures. No URI from
// an instance is passed to the production resolver or to a network client.
func (s suite) instanceSchema(ctx context.Context, schema *xsd.Schema, roots []link, doc *document.Document, ref, file, v string) (*xsd.Schema, string, error) {
	var entries []link
	for _, r := range roots {
		entries = append(entries, link{Href: path.Join("xsdtests", path.Dir(ref), r.Href)})
	}

	var hintErr error

	type hint struct{ ns, loc string }

	checked := map[hint]bool{}

	add := func(ns, loc string) {
		if schema != nil && schema.HasNamespace(ns) {
			return
		}

		if path.Base(loc) != loc || strings.ContainsAny(loc, ":?#%\\") || loc == "." || loc == ".." {
			return
		}

		p := path.Join(path.Dir(file), loc)
		if !strings.HasPrefix(p, "xsdtests/") {
			return
		}

		key := hint{ns, loc}
		if checked[key] {
			return
		}

		checked[key] = true

		info, err := s.root.Stat(p)
		if err != nil || !info.Mode().IsRegular() {
			return
		}

		target, err := s.parse(ctx, p, document.XML11DTDProfile, false)
		if err != nil {
			hintErr = err
			return
		}

		actual, _ := target.Root().Attribute(document.Name{Local: "targetNamespace"})
		if actual == ns {
			entries = append(entries, link{Href: p})
		}
	}
	pairs, _ := doc.Root().Attribute(document.Name{Space: xsd.InstanceNamespace, Local: schemaHint})

	fields := lexical.XSDFields(pairs)
	for i := 1; i < len(fields); i += 2 {
		add(fields[i-1], fields[i])
	}

	if loc, ok := doc.Root().Attribute(document.Name{Space: xsd.InstanceNamespace, Local: "noNamespaceSchemaLocation"}); ok {
		add("", lexical.NormalizeWhiteSpace(loc, lexical.WhiteSpaceCollapse))
	}

	if schema == nil && hintErr != nil {
		return nil, "malformed hint target", hintErr
	}

	if len(entries) == len(roots) {
		return schema, "", nil
	}

	d, err := s.compose(ctx, "", entries)
	if err != nil {
		return nil, "local hints", err
	}

	compiled, err := xsd.Compile(ctx, d, s.options("", v, true))

	return compiled, "local hints", err
}
