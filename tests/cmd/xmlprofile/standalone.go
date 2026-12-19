package main

import (
	"context"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/xsd"
)

const (
	schemaHint    = "schemaLocation"
	builtinSource = "builtins"
)

// Instance-only groups may carry an inline schema, use just the built-in
// types, or lack a governing declaration. Never substitute an empty schema
// for a missing or malformed explicit location.
func (s suite) standalone(ctx context.Context, doc *document.Document, file, v string) (string, string, error) {
	for _, local := range []string{schemaHint, "noNamespaceSchemaLocation"} {
		if _, ok := doc.Root().Attribute(document.Name{Space: xsd.InstanceNamespace, Local: local}); ok {
			return skipped, "unresolved hint", nil
		}
	}

	if embedded := findEmbedded(doc.Root(), document.Name{Space: xsd.Namespace, Local: "schema"}); embedded.Valid() {
		return s.inline(ctx, doc, embedded, file, v)
	}

	builtins, err := (document.ParseOptions{}).ParseText(ctx, `<schema xmlns="http://www.w3.org/2001/XMLSchema"/>`)
	if err != nil {
		return inputError, builtinSource, err
	}

	schema, err := xsd.Compile(ctx, builtins, s.options(file, v, false))
	if err != nil {
		return inputError, builtinSource, err
	}

	_, err = schema.Validate(ctx, doc)
	if _, explicit := doc.Root().Attribute(document.Name{Space: xsd.InstanceNamespace, Local: "type"}); !explicit {
		return "unassessed", "no governing declaration", err
	}

	return "ok", builtinSource, err
}

func findEmbedded(root document.Element, name document.Name) document.Element {
	for _, e := range root.Children() {
		if e.Name() == name {
			return e
		}

		if e.Name().Space == xsd.Namespace {
			continue
		}

		if n := findEmbedded(e, name); n.Valid() {
			return n
		}
	}

	return document.Element{}
}

func (s suite) inline(ctx context.Context, doc *document.Document, embedded document.Element, file, v string) (string, string, error) {
	const source = "inline schema"

	d, err := tree.ScopeDocument(doc, embedded)
	if err != nil {
		return inputError, source, err
	}

	schema, err := xsd.Compile(ctx, d, s.options(file, v, false))
	if err != nil {
		return inputError, source, err
	}

	for _, decl := range embedded.Children() {
		if decl.Name() != (document.Name{Space: xsd.Namespace, Local: "element"}) {
			continue
		}

		name, ok := decl.Attribute(document.Name{Local: "name"})
		if !ok {
			continue
		}

		e := findEmbedded(doc.Root(), document.Name{Space: schema.TargetNamespace(), Local: name})
		if !e.Valid() {
			continue
		}

		instance, err := tree.ScopeDocument(doc, e)
		if err != nil {
			return inputError, source, err
		}

		_, err = schema.Validate(ctx, instance)

		return "ok", source, err
	}

	return skipped, "no inline instance", nil
}
