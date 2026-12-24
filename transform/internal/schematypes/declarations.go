// Package schematypes adapts compiled XML Schemas to the XPath type system.
package schematypes

import (
	"context"
	"errors"
	"strings"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/transform/xdm"
	"github.com/skarm/xmlsec/internal/transform/xpath"
	"github.com/skarm/xmlsec/internal/tree"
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

func (d Declarations) SchemaElementProperties(local, ns string) (abstract, nillable, declared bool) {
	return d.Schema.ElementProperties(document.Name{Space: ns, Local: local})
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

func (d Declarations) HasSchemaConstructor(local, ns string) bool {
	info, ok := d.Schema.LookupType(document.Name{Space: ns, Local: local})

	return ok && !info.Complex
}

func (d Declarations) PlainUnionMemberTypes(typeName string) []string {
	info, ok := d.Schema.LookupType(ExpandedName(typeName))
	if !ok || !info.PlainUnion {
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

// ValidateJSONDocument validates the output of fn:json-to-xml against the
// intrinsic Functions and Operators schema.
func ValidateJSONDocument(ctx context.Context, doc *xdm.Document) (*xdm.Document, error) {
	schema, err := FunctionsSchema()
	if err != nil {
		return nil, err
	}

	nodes, bytes, err := xpath.RemainingMaterialization(ctx)
	if err != nil {
		return nil, err
	}

	result, err := schema.ValidateWithLimits(ctx, doc.Snapshot(), xsd.ValidationLimits{
		MaxTypedValues: nodes,
		MaxTypedBytes:  bytes,
	})
	if err != nil {
		if errors.Is(err, xsd.ErrLimit) {
			err = errors.Join(xpath.ErrBudget, err)
		}

		return nil, err
	}

	validated, err := WrapValidation(ctx, result, xpath.IntrinsicSchemaIdentity, doc.URL())
	if err != nil {
		return nil, err
	}

	if err := xpath.ChargeTree(ctx, validated); err != nil {
		return nil, err
	}

	return validated, nil
}

// WrapValidation creates a private XDM view with the exact annotations,
// defaults and typed values produced by validation.
func WrapValidation(ctx context.Context, result *xsd.Result, identity any, url string) (*xdm.Document, error) {
	native, err := xdm.WrapDocument(ctx, result.AugmentedDocument())
	if err != nil {
		return nil, err
	}

	validation := xdm.NewDocumentValidation(identity)
	if err := readSchemaAnnotation(ctx, result, native.DocumentElement(), validation); err != nil {
		return nil, err
	}

	if hasElementWhitespace(validation) {
		// The augmented snapshot can still alias the caller's document.
		// Only filter private storage, and rebind all PSVI node identities.
		clone, err := tree.Clone(ctx, native.Snapshot())
		if err != nil {
			return nil, err
		}

		copied, err := xdm.WrapDocument(ctx, clone)
		if err != nil {
			return nil, err
		}

		mapped := xdm.NewDocumentValidation(identity)
		validation.CopyValidationElements(mapped, native.DocumentElement(), copied.DocumentElement())

		for node, value := range mapped.Values {
			if !value.Available && node.Type() == xdm.ElementNode {
				xdm.FilterChildren(node, keepSchemaChild)
			}
		}

		native, validation = copied, mapped
	}

	native.SetURL(url)
	native.SetValidation(validation)
	native.Freeze()

	return native, nil
}

// XDM 3.1 §6.7.4 discards whitespace-only text children of elements
// with element-only content before child positions or text() are evaluated.
// Mixed and simple types have typed values, including the empty sequence.
func hasElementWhitespace(v *xdm.DocumentValidation) bool {
	for node, value := range v.Values {
		if value.Available || node.Type() != xdm.ElementNode {
			continue
		}

		for child := range xdm.Children(node) {
			if !keepSchemaChild(child) {
				return true
			}
		}
	}

	return false
}

func keepSchemaChild(child xdm.Node) bool {
	return child.Type() != xdm.TextNode && child.Type() != xdm.CDATASectionNode ||
		strings.Trim(xdm.CharacterData(child), lexicon.XMLWhitespace) != ""
}

func readSchemaAnnotation(ctx context.Context, result *xsd.Result, element *xdm.Element, validation *xdm.DocumentValidation) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	if err := storeSchemaNode(ctx, result, element, validation); err != nil {
		return err
	}

	for _, attribute := range element.Attributes() {
		if err := storeSchemaNode(ctx, result, attribute, validation); err != nil {
			return err
		}
	}

	for child := element.FirstChild(); child != nil; child = child.NextSibling() {
		if elem, ok := child.(*xdm.Element); ok {
			if err := readSchemaAnnotation(ctx, result, elem, validation); err != nil {
				return err
			}
		}
	}

	return nil
}

func storeSchemaNode(ctx context.Context, result *xsd.Result, node xdm.Node, validation *xdm.DocumentValidation) error {
	annotation, ok := result.Annotation(node.Reference())
	if !ok {
		return nil
	}

	if err := xpath.Charge(ctx, len(annotation.Values)); err != nil {
		return err
	}

	if err := xpath.ChargeTreeNodes(ctx, len(annotation.Values)); err != nil {
		return err
	}

	validation.Annotations[node] = AnnotationName(annotation.Type)
	if annotation.Nilled {
		validation.Nilled[node] = struct{}{}
	}

	typed := &xdm.ValidatedValue{Available: annotation.HasTypedValue || annotation.Nilled}
	if annotation.HasNormalizedValue {
		if len(annotation.Values) != 1 || annotation.Values[0].Lexical != annotation.Normalized {
			if err := xpath.ChargeString(ctx, len(annotation.Normalized)); err != nil {
				return err
			}
		}

		typed.Normalized = new(annotation.Normalized)
	}

	for _, value := range annotation.Values {
		if err := xpath.ChargeString(ctx, len(value.Lexical)); err != nil {
			return err
		}

		item, err := Atomic(ctx, value)
		if err != nil {
			return err
		}

		typed.Items = append(typed.Items, item)
		switch item.BaseType {
		case xdm.TypeID:
			if len(annotation.Values) == 1 {
				validation.IDNodes[node] = struct{}{}
			}
		case xdm.TypeIDREF, xdm.TypeIDREFS:
			validation.IDRefNodes[node] = struct{}{}
		}
	}

	validation.Values[node] = typed

	return nil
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
