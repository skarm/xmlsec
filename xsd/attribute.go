package xsd

import (
	"context"
	"errors"
	"maps"

	helium "github.com/lestrrat-go/helium"
	backend "github.com/lestrrat-go/helium/xsd"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/xmlchar"
)

// ValidateAttribute checks a standalone attribute against its global schema
// declaration, including fixed-value constraints, and returns its typed value.
func (s *Schema) ValidateAttribute(ctx context.Context, name document.Name, value string, namespaces map[string]string) (Annotation, error) {
	if ctx == nil || s == nil || s.schema == nil {
		return Annotation{}, ErrSchema
	}

	decl, ok := s.schema.LookupAttribute(name.Local, name.Space)
	if !ok {
		return Annotation{}, ErrSchema
	}

	namespaces, err := s.valueNamespaces(ctx, value, namespaces)
	if err != nil {
		return Annotation{}, err
	}

	elem, err := s.makeValueElement(ctx, "", namespaces)
	if err != nil {
		return Annotation{}, err
	}

	var binding *helium.Namespace
	if name.Space != "" {
		binding = helium.NewNamespace("", name.Space)
	}

	if err := elem.SetAttributeNS(name.Local, value, binding); err != nil {
		return Annotation{}, failedValidation(err)
	}

	container := &backend.TypeDef{IsComplex: true, ContentType: backend.ContentTypeEmpty, Attributes: []*backend.AttrUse{decl}}
	err = container.ValidateElement(ctx, elem, s.schema)

	if ctx.Err() != nil {
		return Annotation{}, ctx.Err()
	}

	if err != nil {
		return Annotation{}, failedValidation(err)
	}

	td := decl.Type
	if td == nil {
		td, _ = s.typeDef(document.Name{Space: decl.TypeName.NS, Local: decl.TypeName.Local})
	}

	if td == nil {
		td, _ = s.typeDef(xsdName("anySimpleType"))
	}

	return s.annotateAtomic(ctx, td, value, namespaces)
}

// ValidateAttributeType checks a standalone attribute against an explicitly
// selected named simple type and returns its typed value.
func (s *Schema) ValidateAttributeType(ctx context.Context, name document.Name, value string, namespaces map[string]string) (Annotation, error) {
	td, ok := s.typeDef(name)
	if ctx == nil || !ok || td.IsComplex {
		return Annotation{}, ErrSchema
	}

	namespaces, err := s.valueNamespaces(ctx, value, namespaces)
	if err != nil {
		return Annotation{}, err
	}

	if err := s.validateCast(ctx, name, value, namespaces); err != nil {
		return Annotation{}, err
	}

	return s.annotateAtomic(ctx, td, value, namespaces)
}

func (s *Schema) valueNamespaces(ctx context.Context, value string, namespaces map[string]string) (map[string]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	if len(value) > s.limits.MaxBytes || len(namespaces) > s.limits.MaxAttributesPerElement {
		return nil, ErrLimit
	}

	ns := make(map[string]string, len(namespaces)+1)
	maps.Copy(ns, namespaces)

	remaining := s.limits.MaxBytes - len(value)

	for prefix, uri := range ns {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		if len(prefix)+len(uri) > remaining {
			return nil, ErrLimit
		}

		remaining -= len(prefix) + len(uri)

		if prefix == lexicon.PrefixXMLNS || prefix != "" && !xmlchar.IsValidNCName(prefix) ||
			prefix == lexicon.PrefixXML && uri != document.XMLNamespace || prefix != lexicon.PrefixXML && uri == document.XMLNamespace {
			return nil, errors.Join(ErrValidation, document.ErrMalformed)
		}

		if prefix != "" && uri == "" {
			delete(ns, prefix)
		}
	}

	ns[lexicon.PrefixXML] = document.XMLNamespace

	return ns, nil
}

func (s *Schema) makeValueElement(ctx context.Context, value string, namespaces map[string]string) (*helium.Element, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	probe := helium.NewDocument("1.0", "UTF-8", helium.StandaloneImplicitNo)

	elem, err := probe.CreateElement("value")
	if err != nil {
		return nil, failedValidation(err)
	}

	if err := probe.SetDocumentElement(elem); err != nil {
		return nil, failedValidation(err)
	}

	for prefix, uri := range namespaces {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		if err := elem.DeclareNamespace(prefix, uri); err != nil {
			return nil, failedValidation(err)
		}
	}

	if value != "" {
		if err := elem.AddChild(probe.CreateText([]byte(value))); err != nil {
			return nil, failedValidation(err)
		}
	}

	return elem, nil
}

func (s *Schema) annotateAtomic(ctx context.Context, td *backend.TypeDef, value string, namespaces map[string]string) (Annotation, error) {
	items, lexical, err := newValueTyper(ctx, s).values(td, value, namespaces)

	return Annotation{Type: typeName(td), Values: items, Normalized: lexical, HasTypedValue: items != nil, HasNormalizedValue: items != nil}, err
}
