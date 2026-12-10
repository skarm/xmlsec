// Package schematypes adapts compiled XML Schemas to the XPath type system.
package schematypes

import (
	"context"
	"strings"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/transform/internal/xdm"
	"github.com/skarm/xmlsec/transform/internal/xpath"
	"github.com/skarm/xmlsec/xsd"
)

// Declarations translates public expanded names to XPath schema annotations.
type Declarations struct {
	Schema *xsd.Schema
}

func (d Declarations) LookupSchemaElement(local, ns string) (string, bool) {
	name, ok := d.Schema.LookupElement(document.Name{Space: ns, Local: local})
	return AnnotationName(name), ok
}

func (d Declarations) LookupSchemaAttribute(local, ns string) (string, bool) {
	name, ok := d.Schema.LookupAttribute(document.Name{Space: ns, Local: local})
	return AnnotationName(name), ok
}

func (d Declarations) LookupSchemaType(local, ns string) (string, bool) {
	info, ok := d.Schema.LookupType(document.Name{Space: ns, Local: local})
	return AnnotationName(info.Base), ok
}

func (d Declarations) IsSubtypeOf(derived, base string) bool {
	return d.Schema.IsSubtypeOf(ExpandedName(derived), ExpandedName(base))
}

func (d Declarations) IsSubstitutionGroupMember(memberLocal, memberNS, headLocal, headNS string) bool {
	return d.Schema.IsSubstitutionGroupMember(document.Name{Space: memberNS, Local: memberLocal}, document.Name{Space: headNS, Local: headLocal})
}

func (d Declarations) ValidateCast(ctx context.Context, value, typeName string) error {
	return d.ValidateCastWithNS(ctx, value, typeName, nil)
}

func (d Declarations) ValidateCastWithNS(ctx context.Context, value, typeName string, ns map[string]string) error {
	return d.Schema.ValidateCast(ctx, ExpandedName(typeName), value, ns)
}

func (d Declarations) ListItemType(typeName string) (string, bool) {
	info, ok := d.Schema.LookupType(ExpandedName(typeName))
	return AnnotationName(info.Item), ok && info.Item.Local != ""
}

func (d Declarations) UnionMemberTypes(typeName string) []string {
	info, ok := d.Schema.LookupType(ExpandedName(typeName))
	if !ok || len(info.Members) == 0 {
		return nil
	}

	members := make([]string, len(info.Members))
	for i, member := range info.Members {
		members[i] = AnnotationName(member)
	}

	return members
}

func (d Declarations) SchemaTypeContentKind(typeName string) (xpath.ContentTypeKind, bool) {
	info, ok := d.Schema.LookupType(ExpandedName(typeName))
	if !ok {
		return 0, false
	}

	switch info.Content {
	case xsd.ContentEmpty:
		return xpath.ContentTypeEmpty, true
	case xsd.ContentSimple:
		return xpath.ContentTypeSimple, true
	case xsd.ContentElementOnly:
		return xpath.ContentTypeElementOnly, true
	case xsd.ContentMixed:
		return xpath.ContentTypeMixed, true
	default:
		return 0, false
	}
}

// AnnotationName converts an expanded schema name to XPath's annotation format.
func AnnotationName(name document.Name) string {
	switch {
	case name.Local == "":
		return ""
	case name.Space == lexicon.NamespaceXSD:
		return lexicon.PrefixXS + ":" + name.Local
	default:
		return xdm.QAnnotation(name.Space, name.Local)
	}
}

// ExpandedName converts an internal schema annotation to an expanded name.
func ExpandedName(name string) document.Name {
	if local, ok := strings.CutPrefix(name, "xs:"); ok {
		return document.Name{Space: lexicon.NamespaceXSD, Local: local}
	}

	if eqname, ok := strings.CutPrefix(name, "Q{"); ok {
		if ns, local, valid := strings.Cut(eqname, "}"); valid {
			return document.Name{Space: ns, Local: local}
		}
	}

	return document.Name{Local: name}
}

// Atomic converts an exact schema-validated lexical value to an XDM atom.
func Atomic(ctx context.Context, value xsd.AtomicValue) (xdm.AtomicValue, error) {
	base := AnnotationName(value.Primitive)
	name := AnnotationName(value.Type)

	if value.QName.Local != "" {
		prefix, _, prefixed := strings.Cut(value.Lexical, ":")
		if !prefixed {
			prefix = ""
		}

		return xdm.AtomicValue{TypeName: name, BaseType: base, Value: xdm.QNameValue{Prefix: prefix, Local: value.QName.Local, URI: value.QName.Space}}, nil
	}

	item, err := xpath.CastFromStringContext(ctx, value.Lexical, base)
	if err != nil {
		return xdm.AtomicValue{}, err
	}

	item.TypeName, item.BaseType = name, base

	return item, nil
}
