package xsd

import (
	"context"
	"fmt"
	"strings"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/lexicon"
)

// ContentKind classifies the content of a schema type.
type ContentKind uint8

const (
	ContentEmpty ContentKind = iota
	ContentSimple
	ContentElementOnly
	ContentMixed
)

// TypeInfo describes a named schema type. The returned Members slice is owned
// by the caller. Base is the declared direct base type when available.
type TypeInfo struct {
	Base       document.Name
	Item       document.Name
	Members    []document.Name
	Content    ContentKind
	Complex    bool
	PlainUnion bool
}

// LookupElement returns an annotation name for a global element declaration.
// An anonymous type uses its closest named base.
func (s *Schema) LookupElement(name document.Name) (document.Name, bool) {
	if s == nil || s.elements == nil {
		return document.Name{}, false
	}

	decl, ok := s.elementDeclaration(name.Local, name.Space)
	if !ok {
		return document.Name{}, false
	}

	return typeName(s.effectiveElementType(decl)), true
}

// Substitution group members without an explicit type inherit the type from
// their first affiliation, including anonymous types needed for their PSVI.
func (s *Schema) effectiveElementType(decl *elementDeclaration) *typeDefinition {
	var seen map[*elementDeclaration]struct{}

	for decl != nil {
		if decl.Type != nil {
			return decl.Type
		}

		head := decl.SubstitutionGroup
		if len(decl.SubstitutionGroups) != 0 {
			head = decl.SubstitutionGroups[0]
		}

		if head.Local == "" {
			break
		}

		if _, cycle := seen[decl]; cycle {
			break
		}

		if seen == nil {
			seen = make(map[*elementDeclaration]struct{})
		}

		seen[decl] = struct{}{}
		decl, _ = s.elementDeclaration(head.Local, head.NS)
	}

	return nil
}

// ElementProperties returns the abstract and nillable properties of a global
// element declaration.
func (s *Schema) ElementProperties(name document.Name) (abstract, nillable, declared bool) {
	if s == nil || s.elements == nil {
		return false, false, false
	}

	element, ok := s.elementDeclaration(name.Local, name.Space)
	if !ok {
		return false, false, false
	}

	return element.Abstract, element.Nillable, true
}

// LookupAttribute returns an annotation name for a global attribute declaration.
func (s *Schema) LookupAttribute(name document.Name) (document.Name, bool) {
	if s == nil || s.elements == nil {
		return document.Name{}, false
	}

	typ, ok := s.declarations().LookupSchemaAttribute(name.Local, name.Space)

	return decodeName(typ), ok
}

// LookupType returns information about a named compiled schema type.
func (s *Schema) LookupType(name document.Name) (TypeInfo, bool) {
	td, ok := s.typeDef(name)
	if !ok {
		return TypeInfo{}, false
	}

	d := s.declarations()
	encoded := encodeName(name)
	item, _ := d.ListItemType(encoded)

	out := TypeInfo{
		Item: decodeName(item), Complex: td.IsComplex, Content: contentKind(td.ContentType),
		PlainUnion: td.Variety == typeVarietyUnion && td.Facets == nil,
	}
	if out.Item.Local == "" {
		for base := td; base != nil; base = base.BaseType {
			if base.Name.NS == Namespace {
				if listItem := builtinListItem(base.Name.Local); listItem != "" {
					out.Item = xsdName(listItem)
				}

				break
			}
		}
	}

	if td.BaseType != nil {
		out.Base = typeName(td.BaseType)
	}

	for _, member := range d.UnionMemberTypes(encoded) {
		out.Members = append(out.Members, decodeName(member))
	}

	return out, true
}

// IsSubtypeOf reports whether the named type is derived from or identical to base.
func (s *Schema) IsSubtypeOf(derived, base document.Name) bool {
	d, ok := s.typeDef(derived)
	if !ok {
		return false
	}

	if _, ok := s.typeDef(base); !ok {
		return false
	}

	declarations := s.declarations()

	target := encodeName(base)
	if declarations.IsSubtypeOf(encodeName(derived), target) {
		return true
	}

	// The base of a complex simple-content extension can itself be
	// a simple type. XPath's derives-from relation follows that base.
	for current := d; current.IsSimpleContent && current.BaseType != nil; current = current.BaseType {
		if !current.BaseType.IsComplex {
			return declarations.IsSubtypeOf(encodeName(typeName(current.BaseType)), target)
		}
	}

	return false
}

// IsSubstitutionGroupMember reports effective membership of a global element
// in the substitution group headed by head.
func (s *Schema) IsSubstitutionGroupMember(member, head document.Name) bool {
	if s == nil || s.elements == nil {
		return false
	}

	decl, ok := s.elementDeclaration(head.Local, head.Space)

	return ok && substMemberFor(decl, s, schemaQName{Local: member.Local, NS: member.Space}) != nil
}

// ValidateCast validates value against the selected named simple type with
// the supplied lexical namespace bindings. No schema resources are fetched.
func (s *Schema) ValidateCast(ctx context.Context, name document.Name, value string, namespaces map[string]string) error {
	td, ok := s.typeDef(name)
	if ctx == nil || !ok || td.IsComplex {
		return ErrSchema
	}

	namespaces, err := s.valueNamespaces(ctx, value, namespaces)
	if err != nil {
		return err
	}

	return s.validateCast(ctx, name, value, namespaces)
}

func (s *Schema) validateCast(ctx context.Context, name document.Name, value string, namespaces map[string]string) error {
	err := s.declarations().ValidateCastWithNS(ctx, value, encodeName(name), namespaces)
	if ctx.Err() != nil {
		return ctx.Err()
	}

	if err != nil {
		return failedValidation(err)
	}

	return nil
}

func (s *Schema) typeDef(name document.Name) (*typeDefinition, bool) {
	if s == nil || s.elements == nil || name.Local == "" {
		return nil, false
	}

	return s.typeDeclaration(name.Local, name.Space)
}

func typeName(td *typeDefinition) document.Name {
	for ; td != nil; td = td.BaseType {
		if td.Name.Local != "" {
			return document.Name{Space: td.Name.NS, Local: td.Name.Local}
		}
	}

	return document.Name{Space: Namespace, Local: lexicon.TypeAnyType}
}

func encodeName(n document.Name) string {
	if n.Space == Namespace {
		return "xs:" + n.Local
	}

	return fmt.Sprintf("Q{%s}%s", n.Space, n.Local)
}

func decodeName(s string) document.Name {
	if local, ok := strings.CutPrefix(s, "xs:"); ok {
		return document.Name{Space: Namespace, Local: local}
	}

	if expanded, ok := strings.CutPrefix(s, "Q{"); ok {
		if uri, local, ok := strings.Cut(expanded, "}"); ok {
			return document.Name{Space: uri, Local: local}
		}
	}

	return document.Name{Local: s}
}

func contentKind(kind contentTypeKind) ContentKind {
	switch kind {
	case contentTypeSimple:
		return ContentSimple
	case contentTypeElementOnly:
		return ContentElementOnly
	case contentTypeMixed:
		return ContentMixed
	default:
		return ContentEmpty
	}
}

// AnonymousElementType reports whether the declaration requires a type
// more specific than the nearest named base returned by LookupElement.
func (s *Schema) AnonymousElementType(name document.Name) bool {
	if s == nil {
		return false
	}

	d, ok := s.elementDeclaration(name.Local, name.Space)
	if !ok {
		return false
	}

	typ := s.effectiveElementType(d)

	return typ != nil && typ.Name.Local == ""
}
