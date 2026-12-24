package metadata

import (
	"context"
	"io"
	"slices"
	"strconv"
	"strings"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/saml/internal/profile"
	"github.com/skarm/xmlsec/saml/internal/xmlutil"
)

const (
	xmlNameAttribute          = "Attribute"
	xmlNameAttributeProfile   = "AttributeProfile"
	requestedName             = "Name"
	attributeServiceElement   = "AttributeConsumingService"
	requestedAttributeElement = "RequestedAttribute"
	serviceName               = "ServiceName"
	serviceDescription        = "ServiceDescription"
	nameFormatField           = "NameFormat"
	friendlyNameField         = "FriendlyName"
	requiredField             = "isRequired"
	valueElement              = "AttributeValue"
	unspecifiedFormat         = "urn:oasis:names:tc:SAML:2.0:attrname-format:unspecified"
)

// AttributeConsumingService describes the attributes requested by a named SP service.
// Metadata requests never authorize release of the listed attributes.
type AttributeConsumingService struct {
	Index        uint16
	Default      bool
	DefaultSet   bool
	Names        []LocalizedText
	Descriptions []LocalizedText
	Attributes   []RequestedAttribute
}

// RequestedAttribute describes values requested by an SP. Omitted
// NameFormat is returned as the SAML unspecified format (erratum E89).
type RequestedAttribute struct {
	// Extensions preserves foreign namespace attributes as opaque hints.
	Extensions   []document.Attribute
	Name         string
	NameFormat   string
	FriendlyName string
	Required     bool
	Values       []string
	// XMLValues preserves the entire value sequence when any AttributeValue has
	// structured content or qualified attributes. It is exclusive with Values.
	XMLValues []document.Element
}

// AttributeService selects by exact index or the E87 default order. The
// returned attribute and localized text slices belong to the caller.
func (r *Role) AttributeService(index *uint16) (AttributeConsumingService, error) {
	if r == nil || len(r.services) == 0 {
		return AttributeConsumingService{}, ErrMetadata
	}

	fallback := -1

	for i, s := range r.services {
		if index != nil {
			if s.Index == *index {
				return s.clone(), nil
			}

			continue
		}

		if s.Default {
			return s.clone(), nil
		}

		if !s.DefaultSet && fallback < 0 {
			fallback = i
		}
	}

	if index != nil {
		return AttributeConsumingService{}, ErrMetadata
	}

	return r.services[max(0, fallback)].clone(), nil
}

func (s AttributeConsumingService) clone() AttributeConsumingService {
	s.Names = slices.Clone(s.Names)
	s.Descriptions = slices.Clone(s.Descriptions)

	s.Attributes = slices.Clone(s.Attributes)
	for i := range s.Attributes {
		s.Attributes[i].Extensions = slices.Clone(s.Attributes[i].Extensions)
		s.Attributes[i].Values = slices.Clone(s.Attributes[i].Values)
		s.Attributes[i].XMLValues = slices.Clone(s.Attributes[i].XMLValues)
	}

	return s
}

func (s AttributeConsumingService) appendTo(ctx context.Context, role *tree.Node, remaining *int) error {
	if len(s.Attributes) == 0 || len(s.Attributes) > maxDetails {
		return ErrMetadata
	}

	n := md(attributeServiceElement)
	xmlutil.Set(n, xmlNameIndex, strconv.Itoa(int(s.Index)))

	if s.DefaultSet || s.Default {
		xmlutil.Set(n, xmlNameIsDefault, strconv.FormatBool(s.Default))
	}

	if err := appendLocalized(n, serviceName, s.Names); err != nil {
		return err
	}

	if len(s.Descriptions) > 0 {
		if err := appendLocalized(n, serviceDescription, s.Descriptions); err != nil {
			return err
		}
	}

	for _, a := range s.Attributes {
		if err := a.appendTo(ctx, n, remaining); err != nil {
			return err
		}
	}

	xmlutil.Add(role, n)

	return nil
}

func (a RequestedAttribute) appendTo(ctx context.Context, service *tree.Node, remaining *int) error {
	if len(a.Name) > maxDetailBytes || len(a.NameFormat) > maxDetailBytes || len(a.FriendlyName) > maxDetailBytes || len(a.Values) > maxDetails {
		return ErrMetadata
	}

	if len(a.XMLValues) > maxDetails || len(a.Values) > 0 && len(a.XMLValues) > 0 {
		return ErrMetadata
	}

	n := md(requestedAttributeElement)
	xmlutil.Set(n, requestedName, a.Name)

	if err := a.appendExtensions(n); err != nil {
		return err
	}

	if a.NameFormat != "" {
		xmlutil.Set(n, nameFormatField, a.NameFormat)
	}

	if a.FriendlyName != "" {
		xmlutil.Set(n, friendlyNameField, a.FriendlyName)
	}

	if a.Required {
		xmlutil.Set(n, requiredField, lexicon.ValueTrue)
	}

	for _, value := range a.Values {
		if len(value) > maxDetailBytes {
			return ErrMetadata
		}

		v := xmlutil.Node("saml", xmlutil.Assertion, valueElement)
		v.NS = []tree.Namespace{{Prefix: "saml", URI: xmlutil.Assertion}}
		xmlutil.Text(v, value)
		xmlutil.Add(n, v)
	}

	for _, v := range a.XMLValues {
		if err := addMetadataXML(ctx, n, v, valueElement, remaining); err != nil {
			return err
		}
	}

	xmlutil.Add(service, n)

	return nil
}

func (r *Role) readService(e document.Element) error {
	if r.kind != ServiceProvider || len(r.services) >= maxDetails || xmlutil.Attrs(e, []string{xmlNameIndex}, []string{xmlNameIsDefault}) != nil {
		return ErrMetadata
	}

	var (
		s   AttributeConsumingService
		err error
	)

	s.Index, err = profile.Index(xmlutil.Attr(e, xmlNameIndex))
	if err != nil {
		return ErrMetadata
	}

	_, s.DefaultSet = e.Attribute(document.Name{Local: xmlNameIsDefault})

	s.Default, err = xmlutil.BoolAttr(e, xmlNameIsDefault)
	if err != nil {
		return ErrMetadata
	}

	for _, old := range r.services {
		if old.Index == s.Index || old.Default && s.Default {
			return ErrMetadata
		}
	}

	children, err := xmlutil.Children(e)
	if err != nil {
		return ErrMetadata
	}

	for _, child := range children {
		if err := s.addField(child); err != nil {
			return err
		}
	}

	if len(s.Names) == 0 || len(s.Attributes) == 0 {
		return ErrMetadata
	}

	r.services = append(r.services, s)

	return nil
}

func (s *AttributeConsumingService) addField(child document.Element) error {
	switch child.Name() {
	case xmlutil.Name(Namespace, serviceName), xmlutil.Name(Namespace, serviceDescription):
		if len(s.Attributes) != 0 {
			return ErrMetadata
		}

		dest := &s.Names
		if child.Name().Local == serviceDescription {
			dest = &s.Descriptions
		} else if len(s.Descriptions) != 0 {
			return ErrMetadata
		}

		v, err := readLocalized(child)
		if err != nil || len(*dest) >= maxDetails || strings.TrimSpace(v.Value) == "" {
			return ErrMetadata
		}

		*dest = append(*dest, v)
	case xmlutil.Name(Namespace, requestedAttributeElement):
		a, err := readRequestedAttribute(child)
		if err != nil || len(s.Attributes) >= maxDetails {
			return ErrMetadata
		}

		s.Attributes = append(s.Attributes, a)
	default:
		return ErrMetadata
	}

	return nil
}

func readRequestedAttribute(e document.Element) (RequestedAttribute, error) {
	var a RequestedAttribute

	for _, attr := range e.Attributes() {
		if attr.Name.Space != "" {
			if !validAttributeExtension(attr) || len(a.Extensions) >= maxDetails {
				return a, ErrMetadata
			}

			a.Extensions = append(a.Extensions, attr)

			continue
		}

		switch attr.Name.Local {
		case requestedName, nameFormatField, friendlyNameField, requiredField:
		default:
			return a, ErrMetadata
		}
	}

	a.Name = xmlutil.Attr(e, requestedName)
	a.FriendlyName = xmlutil.Attr(e, friendlyNameField)

	var present bool

	a.NameFormat, present = e.Attribute(document.Name{Local: nameFormatField})
	if !present {
		a.NameFormat = unspecifiedFormat
	}

	var err error

	a.Required, err = xmlutil.BoolAttr(e, requiredField)
	if err != nil || a.Name == "" || len(a.Name) > maxDetailBytes || len(a.FriendlyName) > maxDetailBytes || !profile.URI(a.NameFormat) {
		return a, ErrMetadata
	}

	values, err := xmlutil.Children(e)
	if err != nil || len(values) > maxDetails || !xmlutil.ConsistentAttributeTypes(values) {
		return a, ErrMetadata
	}

	for _, v := range values {
		if v.Name() != xmlutil.Name(xmlutil.Assertion, valueElement) {
			return a, ErrMetadata
		}

		if len(v.Attributes()) != 0 || len(v.Children()) != 0 {
			a.XMLValues = values
			a.Values = nil

			continue
		}

		if a.XMLValues != nil {
			continue
		}

		value, err := xmlutil.Simple(v, maxDetailBytes)
		if err != nil {
			return a, ErrMetadata
		}

		a.Values = append(a.Values, value)
	}

	return a, nil
}

// AttributeProfiles returns supported attribute profile identifiers in order.
func (r *Role) AttributeProfiles() []string {
	if r == nil {
		return nil
	}

	return slices.Clone(r.profiles)
}

// AdvertisedAttributes returns immutable SAML Attribute declarations.
// The declarations are hints, never statements about an authenticated user.
func (r *Role) AdvertisedAttributes() []document.Element {
	if r == nil {
		return nil
	}

	return slices.Clone(r.advertised)
}

func allowsAttributeMetadata(kind RoleType) bool {
	return kind == IdentityProvider || kind == AttributeAuthority
}

func validAdvertisedAttribute(e document.Element) bool {
	name := xmlutil.Attr(e, requestedName)
	if name == "" || len(name) > maxDetailBytes {
		return false
	}

	if format, ok := e.Attribute(document.Name{Local: nameFormatField}); ok && !profile.URI(format) {
		return false
	}

	for _, a := range e.Attributes() {
		if a.Name.Space == "" && a.Name.Local != requestedName && a.Name.Local != friendlyNameField && a.Name.Local != nameFormatField {
			return false
		}
	}

	values, err := xmlutil.Children(e)
	if err != nil || len(values) > maxDetails || !xmlutil.ConsistentAttributeTypes(values) {
		return false
	}

	for _, v := range values {
		if v.Name() != xmlutil.Name(xmlutil.Assertion, valueElement) {
			return false
		}
	}

	return true
}

func (r *RoleDescriptor) appendAttributes(ctx context.Context, parent *tree.Node, kind RoleType, remaining *int) error {
	if len(r.AdvertisedAttributes) > maxDetails || len(r.AttributeProfiles) > maxDetails || !allowsAttributeMetadata(kind) && len(r.AdvertisedAttributes)+len(r.AttributeProfiles) > 0 {
		return ErrMetadata
	}

	for _, uri := range r.AttributeProfiles {
		if !profile.URI(uri) {
			return ErrMetadata
		}

		n := md(xmlNameAttributeProfile)
		xmlutil.Text(n, uri)
		xmlutil.Add(parent, n)
	}

	for _, attr := range r.AdvertisedAttributes {
		if err := addMetadataXML(ctx, parent, attr, xmlNameAttribute, remaining); err != nil {
			return err
		}
	}

	return nil
}

func addMetadataXML(ctx context.Context, parent *tree.Node, e document.Element, kind string, remaining *int) error {
	if !e.Valid() || e.Name() != xmlutil.Name(xmlutil.Assertion, kind) || *remaining < 1 {
		return ErrMetadata
	}

	_, node := tree.Unwrap(e)

	size, err := tree.WriteXMLFragment(ctx, io.Discard, []*tree.Node{node}, *remaining)
	if err != nil {
		return ErrMetadata
	}

	*remaining -= int(size)

	xmlutil.Add(parent, tree.ImportSubtree(node))

	return nil
}

func validAttributeExtension(a document.Attribute) bool {
	return a.Name.Space != Namespace && a.Name.Space != xmlutil.Assertion && profile.URI(a.Name.Space) && tree.NCName(a.Name.Local) && len(a.Value) <= maxDetailBytes
}

func (a RequestedAttribute) appendExtensions(n *tree.Node) error {
	if len(a.Extensions) > maxDetails {
		return ErrMetadata
	}

	for i, attr := range a.Extensions {
		if !validAttributeExtension(attr) {
			return ErrMetadata
		}

		attr.Prefix = "ext" + strconv.Itoa(i)
		n.NS = append(n.NS, tree.Namespace{Prefix: attr.Prefix, URI: attr.Name.Space})
		n.Attrs = append(n.Attrs, attr)
	}

	return nil
}
