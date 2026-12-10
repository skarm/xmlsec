package xsd

import (
	"context"
	"fmt"
	"strings"

	backend "github.com/lestrrat-go/helium/xsd"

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
	Base    document.Name
	Item    document.Name
	Members []document.Name
	Content ContentKind
	Complex bool
}

// LookupElement returns an annotation name for a global element declaration.
// An anonymous type uses its closest named base.
func (s *Schema) LookupElement(name document.Name) (document.Name, bool) {
	if s == nil || s.schema == nil {
		return document.Name{}, false
	}

	typ, ok := s.schema.Declarations().LookupSchemaElement(name.Local, name.Space)

	return decodeName(typ), ok
}

// LookupAttribute returns an annotation name for a global attribute declaration.
func (s *Schema) LookupAttribute(name document.Name) (document.Name, bool) {
	if s == nil || s.schema == nil {
		return document.Name{}, false
	}

	typ, ok := s.schema.Declarations().LookupSchemaAttribute(name.Local, name.Space)

	return decodeName(typ), ok
}

// LookupType returns information about a named compiled schema type.
func (s *Schema) LookupType(name document.Name) (TypeInfo, bool) {
	td, ok := s.typeDef(name)
	if !ok {
		return TypeInfo{}, false
	}

	d := s.schema.Declarations()
	encoded := encodeName(name)
	item, _ := d.ListItemType(encoded)
	out := TypeInfo{Item: decodeName(item), Complex: td.IsComplex, Content: contentKind(td.ContentType)}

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
	if _, ok := s.typeDef(derived); !ok {
		return false
	}

	if _, ok := s.typeDef(base); !ok {
		return false
	}

	return s.schema.Declarations().IsSubtypeOf(encodeName(derived), encodeName(base))
}

// IsSubstitutionGroupMember reports effective membership of a global element
// in the substitution group headed by head.
func (s *Schema) IsSubstitutionGroupMember(member, head document.Name) bool {
	return s != nil && s.schema != nil &&
		s.schema.Declarations().IsSubstitutionGroupMember(member.Local, member.Space, head.Local, head.Space)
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
	err := s.schema.Declarations().ValidateCastWithNS(ctx, value, encodeName(name), namespaces)
	if ctx.Err() != nil {
		return ctx.Err()
	}

	if err != nil {
		return failedValidation(err)
	}

	return nil
}

func (s *Schema) typeDef(name document.Name) (*backend.TypeDef, bool) {
	if s == nil || s.schema == nil || name.Local == "" {
		return nil, false
	}

	return s.schema.LookupType(name.Local, name.Space)
}

func typeName(td *backend.TypeDef) document.Name {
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

func contentKind(kind backend.ContentTypeKind) ContentKind {
	switch kind {
	case backend.ContentTypeSimple:
		return ContentSimple
	case backend.ContentTypeElementOnly:
		return ContentElementOnly
	case backend.ContentTypeMixed:
		return ContentMixed
	default:
		return ContentEmpty
	}
}
