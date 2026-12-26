package xsd

import (
	"context"
	"errors"
	"maps"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/transform/xdm"
	"github.com/skarm/xmlsec/internal/xmlchar"
)

// ValidateAttribute checks a standalone attribute against its global schema
// declaration, including fixed-value constraints, and returns its typed value.
func (s *Schema) ValidateAttribute(ctx context.Context, name document.Name, value string, namespaces map[string]string) (Annotation, error) {
	if ctx == nil || s == nil || s.elements == nil {
		return Annotation{}, ErrSchema
	}

	decl, ok := s.attributeDeclaration(name.Local, name.Space)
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

	var binding *xdm.Namespace
	if name.Space != "" {
		binding = xdm.NewNamespace("", name.Space)
	}

	if err := elem.SetAttributeNS(name.Local, value, binding); err != nil {
		return Annotation{}, failedValidation(err)
	}

	container := &typeDefinition{IsComplex: true, ContentType: contentTypeEmpty, Attributes: []*attributeUse{decl}}
	err = container.validateElement(ctx, elem, s)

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
		td, _ = s.typeDef(xsdName(lexicon.TypeAnySimpleType))
	}

	return s.annotateAtomic(ctx, td, value, namespaces, true)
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

	return s.annotateAtomic(ctx, td, value, namespaces, false)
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

func (s *Schema) makeValueElement(ctx context.Context, value string, namespaces map[string]string) (*xdm.Element, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	probe := xdm.NewDocumentWithLexicalXMLID(lexicon.XMLVersion10, lexicon.EncodingUTF8U, xdm.StandaloneImplicitNo)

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
		if err := elem.AddChild(probe.CreateText(value)); err != nil {
			return nil, failedValidation(err)
		}
	}

	return elem, nil
}

func (s *Schema) annotateAtomic(ctx context.Context, td *typeDefinition, value string, namespaces map[string]string, allowLegacyGMonth bool) (Annotation, error) {
	items, lexical, err := newValueTyper(ctx, s).values(td, value, namespaces, allowLegacyGMonth)

	return Annotation{Type: typeName(td), Values: items, Normalized: lexical, HasTypedValue: items != nil, HasNormalizedValue: items != nil}, err
}
