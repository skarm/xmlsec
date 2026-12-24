package metadata

import (
	"slices"
	"strings"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/transform/xdm/lexical"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/saml/internal/profile"
	"github.com/skarm/xmlsec/saml/internal/xmlutil"
)

const (
	maxDetails              = 64
	maxDetailBytes          = 2048
	organizationName        = "OrganizationName"
	organizationDisplayName = "OrganizationDisplayName"
	organizationURL         = "OrganizationURL"
	contactType             = "contactType"
	contactCompany          = "Company"
	contactGivenName        = "GivenName"
	contactSurname          = "SurName"
	contactEmail            = "EmailAddress"
	contactPhone            = "TelephoneNumber"
	additionalLocation      = "AdditionalMetadataLocation"
	locationNamespace       = "namespace"
)

// LocalizedText is a metadata value with its own xml:lang tag.
type LocalizedText struct {
	Language string
	Value    string
}

// Organization identifies the organization responsible for an entity or role.
type Organization struct {
	Names        []LocalizedText
	DisplayNames []LocalizedText
	URLs         []LocalizedText
}

// ContactPerson describes an entity or role contact. Emails are mailto URIs.
type ContactPerson struct {
	Type       string
	Company    string
	GivenName  string
	Surname    string
	Emails     []string
	Telephones []string
}

// Details stores descriptive metadata. It grants no trust to a URL or contact.
type Details struct {
	Organization *Organization
	Contacts     []ContactPerson
}

// AdditionalMetadataLocation advertises a location for a supplementary
// document. Metadata parsing never dereferences this URI.
type AdditionalMetadataLocation struct {
	Namespace string
	URI       string
}

// Matches reports whether a separately supplied document has the advertised
// root namespace. It does not authenticate or authorize that document.
func (m AdditionalMetadataLocation) Matches(d *document.Document) bool {
	return d != nil && profile.URI(m.Namespace) && profile.URI(m.URI) && d.Root().Name().Space == m.Namespace
}

// AdditionalLocations returns an owned copy of the supplementary metadata hints.
func (e *Entity) AdditionalLocations() []AdditionalMetadataLocation {
	if e == nil {
		return nil
	}

	return slices.Clone(e.locations)
}

// Details returns an owned snapshot of entity-level descriptive metadata.
func (e *Entity) Details() Details {
	if e == nil {
		return Details{}
	}

	return e.details.clone()
}

// Details returns an owned snapshot of role-specific descriptive metadata.
func (r *Role) Details() Details {
	if r == nil {
		return Details{}
	}

	return r.details.clone()
}

func (d Details) clone() Details {
	out := Details{Contacts: slices.Clone(d.Contacts)}
	if o := d.Organization; o != nil {
		out.Organization = &Organization{Names: slices.Clone(o.Names), DisplayNames: slices.Clone(o.DisplayNames), URLs: slices.Clone(o.URLs)}
	}

	for i := range out.Contacts {
		out.Contacts[i].Emails = slices.Clone(d.Contacts[i].Emails)
		out.Contacts[i].Telephones = slices.Clone(d.Contacts[i].Telephones)
	}

	return out
}

func (d Details) appendTo(parent *tree.Node) error {
	if len(d.Contacts) > maxDetails {
		return ErrMetadata
	}

	if o := d.Organization; o != nil {
		n := md(xmlNameOrganization)
		for _, group := range []struct {
			name   string
			values []LocalizedText
		}{{organizationName, o.Names}, {organizationDisplayName, o.DisplayNames}, {organizationURL, o.URLs}} {
			if err := appendLocalized(n, group.name, group.values); err != nil {
				return err
			}
		}

		xmlutil.Add(parent, n)
	}

	for _, c := range d.Contacts {
		if err := c.appendTo(parent); err != nil {
			return err
		}
	}

	return nil
}

func appendLocalized(parent *tree.Node, name string, values []LocalizedText) error {
	if len(values) == 0 || len(values) > maxDetails {
		return ErrMetadata
	}

	for _, v := range values {
		if len(v.Language) > maxDetailBytes || len(v.Value) > maxDetailBytes {
			return ErrMetadata
		}

		n := md(name)
		n.Attrs = []tree.Attribute{{Name: xmlutil.Name(tree.XMLNamespace, lexicon.AttrLang), Prefix: lexicon.PrefixXML, Value: v.Language}}
		xmlutil.Text(n, v.Value)
		xmlutil.Add(parent, n)
	}

	return nil
}

func (c ContactPerson) appendTo(parent *tree.Node) error {
	if len(c.Type) > maxDetailBytes || len(c.Emails) > maxDetails || len(c.Telephones) > maxDetails {
		return ErrMetadata
	}

	n := md(xmlNameContactPerson)
	xmlutil.Set(n, contactType, c.Type)

	for _, group := range []struct {
		name   string
		values []string
	}{{contactCompany, []string{c.Company}}, {contactGivenName, []string{c.GivenName}}, {contactSurname, []string{c.Surname}}, {contactEmail, c.Emails}, {contactPhone, c.Telephones}} {
		for _, s := range group.values {
			if len(s) > maxDetailBytes {
				return ErrMetadata
			}

			if s == "" && group.name != contactEmail && group.name != contactPhone {
				continue
			}

			child := md(group.name)
			xmlutil.Text(child, s)
			xmlutil.Add(n, child)
		}
	}

	if len(n.Children) == 0 {
		return ErrMetadata
	}

	xmlutil.Add(parent, n)

	return nil
}

func appendLocations(root *tree.Node, locations []AdditionalMetadataLocation) error {
	if len(locations) > maxDetails {
		return ErrMetadata
	}

	for _, hint := range locations {
		if !profile.URI(hint.Namespace) || !profile.URI(hint.URI) {
			return ErrMetadata
		}

		n := md(additionalLocation)
		xmlutil.Set(n, locationNamespace, hint.Namespace)
		xmlutil.Text(n, hint.URI)
		xmlutil.Add(root, n)
	}

	return nil
}

func (e *Entity) readLocation(child document.Element) error {
	if len(e.locations) >= maxDetails || xmlutil.Attrs(child, []string{locationNamespace}, nil) != nil {
		return ErrMetadata
	}

	namespace := xmlutil.Attr(child, locationNamespace)

	uri, err := xmlutil.SimpleText(child, maxDetailBytes)
	if err != nil || !profile.URI(namespace) || !profile.URI(uri) {
		return ErrMetadata
	}

	e.locations = append(e.locations, AdditionalMetadataLocation{Namespace: namespace, URI: uri})

	return nil
}

func (d *Details) read(e document.Element) error {
	children, err := xmlutil.Children(e)
	if err != nil {
		return ErrMetadata
	}

	isContact := e.Name().Local == xmlNameContactPerson
	for _, a := range e.Attributes() {
		if isContact && a.Name == xmlutil.Name("", contactType) {
			continue
		}

		if !extensionNamespace(a.Name.Space) {
			return ErrMetadata
		}
	}

	if len(children) > 0 && children[0].Name() == xmlutil.Name(Namespace, xmlNameExtensions) {
		ext, err := xmlutil.Children(children[0])
		if err != nil {
			return ErrMetadata
		}

		for _, x := range ext {
			if !extensionNamespace(x.Name().Space) {
				return ErrMetadata
			}
		}

		children = children[1:]
	}

	if isContact {
		if len(d.Contacts) >= maxDetails {
			return ErrMetadata
		}

		c, err := readContact(xmlutil.Attr(e, contactType), children)
		if err != nil {
			return err
		}

		d.Contacts = append(d.Contacts, c)

		return nil
	}

	if d.Organization != nil || len(d.Contacts) != 0 {
		return ErrMetadata
	}

	d.Organization, err = readOrganization(children)

	return err
}

func extensionNamespace(ns string) bool {
	return ns != "" && !strings.HasPrefix(ns, "urn:oasis:names:tc:SAML:")
}

func readLocalized(child document.Element) (LocalizedText, error) {
	lang, ok := child.Attribute(xmlutil.Name(tree.XMLNamespace, lexicon.AttrLang))

	text, err := xmlutil.SimpleText(child, maxDetailBytes)
	if !ok || len(child.Attributes()) != 1 || len(lang) > maxDetailBytes || !lexical.ValidLanguage(lang) || err != nil || text == "" {
		return LocalizedText{}, ErrMetadata
	}

	return LocalizedText{Language: lang, Value: text}, nil
}

func readOrganization(children []document.Element) (*Organization, error) {
	o := &Organization{}
	for _, group := range []struct {
		name   string
		values *[]LocalizedText
	}{{organizationName, &o.Names}, {organizationDisplayName, &o.DisplayNames}, {organizationURL, &o.URLs}} {
		for len(children) > 0 && children[0].Name() == xmlutil.Name(Namespace, group.name) {
			v, err := readLocalized(children[0])
			if err != nil || len(*group.values) >= maxDetails || group.name == organizationURL && !profile.URI(v.Value) {
				return nil, ErrMetadata
			}

			*group.values = append(*group.values, v)
			children = children[1:]
		}

		if len(*group.values) == 0 {
			return nil, ErrMetadata
		}
	}

	if len(children) != 0 {
		return nil, ErrMetadata
	}

	return o, nil
}

func readContact(kind string, children []document.Element) (ContactPerson, error) {
	var c ContactPerson

	switch kind {
	case "technical", "support", "administrative", "billing", "other":
		c.Type = kind
	default:
		return c, ErrMetadata
	}

	for _, item := range []struct {
		name string
		dest *string
	}{{contactCompany, &c.Company}, {contactGivenName, &c.GivenName}, {contactSurname, &c.Surname}} {
		if len(children) > 0 && children[0].Name() == xmlutil.Name(Namespace, item.name) {
			text, err := xmlutil.Simple(children[0], maxDetailBytes)
			if err != nil {
				return c, ErrMetadata
			}

			*item.dest = text
			children = children[1:]
		}
	}

	for _, group := range []struct {
		name string
		dest *[]string
	}{{contactEmail, &c.Emails}, {contactPhone, &c.Telephones}} {
		for len(children) > 0 && children[0].Name() == xmlutil.Name(Namespace, group.name) {
			text, err := xmlutil.Simple(children[0], maxDetailBytes)
			if err != nil || len(*group.dest) >= maxDetails {
				return c, ErrMetadata
			}

			if group.name == contactEmail && (!profile.URI(text) || !strings.HasPrefix(strings.ToLower(text), "mailto:") || len(text) == len("mailto:")) {
				return c, ErrMetadata
			}

			*group.dest = append(*group.dest, text)
			children = children[1:]
		}
	}

	if len(children) != 0 {
		return c, ErrMetadata
	}

	return c, nil
}
