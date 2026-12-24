package protocol

import (
	"context"
	"io"
	"strings"

	"github.com/skarm/xmlsec/c14n"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/saml/internal/xmlutil"
)

const (
	// AttributeURI identifies SAML attributes named by URI.
	AttributeURI = "urn:oasis:names:tc:SAML:2.0:attrname-format:uri"
	// UUIDAttributeProfile identifies Profiles 8.3.
	UUIDAttributeProfile = "urn:oasis:names:tc:SAML:2.0:profiles:attribute:UUID"
	// DCEAttributeProfile is the namespace for DCE PAC value attributes.
	DCEAttributeProfile = "urn:oasis:names:tc:SAML:2.0:profiles:attribute:DCE"
	// DCERealm identifies the subject's cell.
	DCERealm = DCEAttributeProfile + ":realm"
	// DCEPrincipal identifies the subject's DCE principal.
	DCEPrincipal = DCEAttributeProfile + ":principal"
	// DCEPrimaryGroup identifies the subject's primary DCE group.
	DCEPrimaryGroup = DCEAttributeProfile + ":primary-group"
	// DCEGroups identifies local group memberships.
	DCEGroups = DCEAttributeProfile + ":groups"
	// DCEForeignGroups identifies group memberships in other cells.
	DCEForeignGroups = DCEAttributeProfile + ":foreign-groups"
	dcePrefix        = "dce"
	dceValueType     = "DCEValueType"
	dceRealmField    = "Realm"
	uuidPrefix       = "urn:uuid:"
)

// DCEQualifier describes one UUID value. FriendlyName labels the value,
// independently of the human-readable name of the entire Attribute.
type DCEQualifier struct {
	Realm        string
	FriendlyName string
}

func uuidName(s string) bool {
	return len(s) >= len(uuidPrefix) && strings.EqualFold(s[:len(uuidPrefix)], uuidPrefix)
}

func validUUID(s string) bool {
	const form = "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
	if len(s) != len(uuidPrefix)+len(form) || !uuidName(s) {
		return false
	}

	for i, c := range form {
		b := s[len(uuidPrefix)+i]
		if c == '-' {
			if b != '-' {
				return false
			}
		} else if !(b >= '0' && b <= '9' || b >= 'a' && b <= 'f' || b >= 'A' && b <= 'F') {
			return false
		}
	}

	return true
}

func attributeKey(name, format string, binaryName bool) [2]string {
	if !binaryName && format == AttributeURI && (uuidName(name) || oidName(name)) && len(name) <= maximumAttributeNameBytes {
		name = strings.ToLower(name)
	}

	return [2]string{name, format}
}

func dceName(name string) bool {
	switch name {
	case DCERealm, DCEPrincipal, DCEPrimaryGroup, DCEGroups, DCEForeignGroups:
		return true
	default:
		return false
	}
}

func typedAttribute(a Attribute) bool {
	if len(a.XMLValues) != 0 || a.ValueType != "" || a.NameFormat == AttributeBasic || a.LDAPType != "" || a.XACMLDataType != "" {
		return true
	}

	if a.NameFormat != AttributeURI {
		return false
	}

	if dceName(a.Name) {
		return true
	}

	for _, v := range a.Values {
		if uuidName(v) {
			return true
		}
	}

	return false
}

func setAttributeType(value *tree.Node, prefix, uri, local string) {
	const xsi = "xsi"

	value.NS = append(value.NS, tree.Namespace{Prefix: xsi, URI: lexicon.NamespaceXSI}, tree.Namespace{Prefix: prefix, URI: uri})
	value.Attrs = append(value.Attrs, tree.Attribute{Name: xmlutil.Name(lexicon.NamespaceXSI, lexicon.AttrType), Prefix: xsi, Value: prefix + ":" + local})
}

func writeValueType(value *tree.Node, a Attribute, i int) error {
	if len(a.DCE) != 0 && (!dceName(a.Name) || len(a.DCE) != len(a.Values)) {
		return ErrProfile
	}

	switch {
	case a.ValueType != "":
		if a.LDAPType != "" || a.XACMLDataType != "" || !(a.NameFormat == AttributeBasic || a.NameFormat == AttributeURI && validUUID(a.Name)) || !validStandaloneValue(a.ValueType, a.Values[i]) {
			return ErrProfile
		}

		setAttributeType(value, lexicon.PrefixXS, lexicon.NamespaceXSD, a.ValueType)
	case dceName(a.Name):
		if a.NameFormat != AttributeURI {
			return ErrProfile
		}

		setAttributeType(value, dcePrefix, DCEAttributeProfile, dceValueType)

		if len(a.DCE) != 0 {
			q := a.DCE[i]
			if len(q.FriendlyName) > maximumFriendlyNameBytes || q.Realm != "" && !validUUID(q.Realm) {
				return ErrProfile
			}

			if q.Realm != "" {
				value.Attrs = append(value.Attrs, tree.Attribute{Name: xmlutil.Name(DCEAttributeProfile, dceRealmField), Prefix: dcePrefix, Value: q.Realm})
			}

			if q.FriendlyName != "" {
				value.Attrs = append(value.Attrs, tree.Attribute{Name: xmlutil.Name(DCEAttributeProfile, xmlNameFriendlyName), Prefix: dcePrefix, Value: q.FriendlyName})
			}
		}
	case a.LDAPType != "":
		setAttributeType(value, lexicon.PrefixXS, lexicon.NamespaceXSD, a.LDAPType)
	case a.XACMLDataType != "" && !strings.HasPrefix(a.XACMLDataType, schemaTypePrefix):
		if !validXACMLValue(a.XACMLDataType, a.Values[i]) {
			return ErrProfile
		}
	case a.XACMLDataType != "":
		setAttributeType(value, lexicon.PrefixXS, lexicon.NamespaceXSD, strings.TrimPrefix(a.XACMLDataType, schemaTypePrefix))
	case a.NameFormat == AttributeBasic:
		setAttributeType(value, lexicon.PrefixXS, lexicon.NamespaceXSD, lexicon.TypeString)
	case a.NameFormat == AttributeURI && uuidName(a.Values[i]):
		setAttributeType(value, lexicon.PrefixXS, lexicon.NamespaceXSD, lexicon.TypeAnyURI)
	}

	return nil
}

func parseDCEValue(value document.Element, l Limits) (string, DCEQualifier, error) {
	var q DCEQualifier
	if value.Name() != xmlutil.Name(AssertionNamespace, xmlNameAttributeValue) || len(value.Children()) != 0 {
		return "", q, ErrProfile
	}

	for _, a := range value.Attributes() {
		switch a.Name {
		case xmlutil.Name(DCEAttributeProfile, dceRealmField):
			q.Realm = strings.Trim(a.Value, lexicon.XMLWhitespace)
			if !validUUID(q.Realm) {
				return "", q, ErrProfile
			}
		case xmlutil.Name(DCEAttributeProfile, xmlNameFriendlyName):
			if len(a.Value) > maximumFriendlyNameBytes {
				return "", q, ErrProfile
			}

			q.FriendlyName = a.Value
		case xmlutil.Name(lexicon.NamespaceXSI, lexicon.AttrType):
			if !hasValueType(value, DCEAttributeProfile, dceValueType) {
				return "", q, ErrProfile
			}
		default:
			return "", q, ErrProfile
		}
	}

	raw, err := xmlutil.SimpleText(value, l.MaxValueBytes)

	id := strings.Trim(raw, lexicon.XMLWhitespace)
	if err != nil || !validUUID(id) {
		return "", q, ErrProfile
	}

	return id, q, nil
}

// Local realm hints have to agree even if the realm attribute appears last.
func checkDCE(attrs []Attribute) error {
	var home string

	for _, a := range attrs {
		if !dceName(a.Name) {
			continue
		}

		if a.NameFormat != AttributeURI || a.Name != DCEGroups && a.Name != DCEForeignGroups && len(a.Values) != 1 {
			return ErrProfile
		}

		if a.Name == DCEForeignGroups {
			continue
		}

		for i, q := range a.DCE {
			realm := q.Realm
			if a.Name == DCERealm {
				if realm != "" {
					return ErrProfile
				}

				realm = a.Values[i]
			}

			if realm == "" {
				continue
			}

			if home != "" && !strings.EqualFold(home, realm) {
				return ErrProfile
			}

			home = realm
		}
	}

	return checkForeignRealms(attrs, home)
}

func checkForeignRealms(attrs []Attribute, home string) error {
	for _, a := range attrs {
		if a.Name != DCEForeignGroups {
			continue
		}

		for _, q := range a.DCE {
			if q.Realm == "" || strings.EqualFold(home, q.Realm) {
				return ErrProfile
			}
		}
	}

	return nil
}

func structuredUUIDValue(value document.Element) bool {
	if value.Name() != xmlutil.Name(AssertionNamespace, xmlNameAttributeValue) || len(value.Children()) == 0 || attributeValueNil(value) != nil {
		return false
	}
	// A UUID itself and other simple XSD types must go through the lexical path.
	if typ, ok := value.Attribute(xmlutil.Name(lexicon.NamespaceXSI, lexicon.AttrType)); ok {
		local := strings.Trim(typ, lexicon.XMLWhitespace)
		if _, suffix, qualified := strings.Cut(local, ":"); qualified {
			local = suffix
		}

		if hasValueType(value, lexicon.NamespaceXSD, local) {
			return false
		}
	}

	return true
}

func appendUUIDXML(ctx context.Context, attr *tree.Node, v Attribute, l Limits) error {
	if v.NameFormat != AttributeURI || !validUUID(v.Name) || len(v.Values) != 0 || len(v.DCE) != 0 || v.ValueType != "" || v.LDAPType != "" || v.XACMLDataType != "" {
		return ErrProfile
	}

	for _, value := range v.XMLValues {
		if !structuredUUIDValue(value) {
			return ErrProfile
		}

		if err := c14n.WriteElement(ctx, io.Discard, value, c14n.Options{Algorithm: c14n.ExclusiveWithComments, InclusivePrefixes: valuePrefixes(value), MaxOutputBytes: l.MaxValueBytes}); err != nil {
			return err
		}

		_, n := tree.Unwrap(value)
		xmlutil.Add(attr, tree.ImportSubtree(n))
	}

	return nil
}
