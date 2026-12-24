package protocol

import (
	"strings"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/transform/xdm/lexical"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/internal/xmlchar"
	"github.com/skarm/xmlsec/saml/internal/profile"
	"github.com/skarm/xmlsec/saml/internal/xmlutil"
)

const (
	// X500AttributeProfile identifies the corrected LDAP profile (CS 01).
	X500AttributeProfile = "urn:oasis:names:tc:SAML:2.0:profiles:attribute:X500"
	// XACMLAttributeProfile identifies the SAML XACML attribute profile.
	XACMLAttributeProfile = "urn:oasis:names:tc:SAML:2.0:profiles:attribute:XACML"
	// LDAPString selects UTF-8 directory string content.
	LDAPString = lexicon.TypeString
	// LDAPBinary selects base64 of the LDAP value octets without the ASN.1 wrapper.
	LDAPBinary       = lexicon.TypeBase64Binary
	ldapEncoding     = "LDAP"
	encodingField    = "Encoding"
	dataTypeField    = "DataType"
	oidPrefix        = "urn:oid:"
	schemaTypePrefix = lexicon.NamespaceXSD + "#"
)

// EffectiveXACMLDataType returns the explicit DataType or the string default
// when the application maps this attribute under SAML Profiles 8.5.
func (a Attribute) EffectiveXACMLDataType() string {
	if a.XACMLDataType == "" {
		return schemaTypePrefix + lexicon.TypeString
	}

	return a.XACMLDataType
}

func oidName(name string) bool {
	return len(name) >= len(oidPrefix) && strings.EqualFold(name[:len(oidPrefix)], oidPrefix)
}

// RFC 3061 uses decimal arcs without leading zeroes. Comparing strings avoids
// truncating arbitrary-length arcs to the machine word size.
func validOIDName(name string) bool {
	if !oidName(name) {
		return false
	}

	for arc := range strings.SplitSeq(name[len(oidPrefix):], ".") {
		if len(arc) == 0 || len(arc) > 1 && arc[0] == '0' {
			return false
		}

		for i := range len(arc) {
			if arc[i] < '0' || arc[i] > '9' {
				return false
			}
		}
	}

	return true
}

func writeProfileAttributes(n *tree.Node, a Attribute) error {
	if a.LDAPType == "" && a.XACMLDataType == "" {
		return nil
	}

	if a.NameFormat != AttributeURI || dceName(a.Name) || len(a.DCE) > 0 || !profile.URI(a.Name) {
		return ErrProfile
	}

	if a.LDAPType != "" {
		if !validOIDName(a.Name) || a.LDAPType != LDAPString && a.LDAPType != LDAPBinary {
			return ErrProfile
		}

		addProfileAttribute(n, "x500", X500AttributeProfile, encodingField, ldapEncoding)
	}

	if a.XACMLDataType != "" {
		if !validXACMLType(a.XACMLDataType) || a.LDAPType != "" && schemaTypePrefix+a.LDAPType != a.XACMLDataType {
			return ErrProfile
		}

		addProfileAttribute(n, "xacml", XACMLAttributeProfile, dataTypeField, a.XACMLDataType)
	}

	return nil
}

func addProfileAttribute(n *tree.Node, prefix, namespace, name, value string) {
	n.NS = append(n.NS, tree.Namespace{Prefix: prefix, URI: namespace})
	n.Attrs = append(n.Attrs, tree.Attribute{Name: xmlutil.Name(namespace, name), Prefix: prefix, Value: value})
}

func validXACMLType(uri string) bool {
	switch uri {
	case XACMLDayTimeDuration, XACMLYearMonthDuration, XACMLX500Name, XACMLRFC822Name, XACMLIP, XACMLDNS:
		return true
	}

	name, ok := strings.CutPrefix(uri, schemaTypePrefix)
	if !ok {
		return false
	}

	switch name {
	case lexicon.TypeString, lexicon.TypeBoolean, lexicon.TypeInteger, lexicon.TypeDouble, lexicon.TypeTime, lexicon.TypeDate, lexicon.TypeDateTime, lexicon.TypeAnyURI, lexicon.TypeHexBinary, lexicon.TypeBase64Binary:
		return true
	default:
		return false
	}
}

// Only the corrected LDAP profile places Encoding on Attribute. The obsolete
// value-level form remains rejected by parseAttributeValue.
func readProfileAttributes(c document.Element, v *Attribute) (bool, error) {
	ldap := false

	for _, a := range c.Attributes() {
		switch a.Name {
		case xmlutil.Name("", nameAttributeName), xmlutil.Name("", xmlNameNameFormat), xmlutil.Name("", xmlNameFriendlyName):
		case xmlutil.Name(X500AttributeProfile, encodingField):
			if a.Value != ldapEncoding || !validOIDName(v.Name) {
				return false, ErrProfile
			}

			ldap = true
		case xmlutil.Name(XACMLAttributeProfile, dataTypeField):
			if !validXACMLType(a.Value) {
				return false, ErrProfile
			}

			v.XACMLDataType = a.Value
		default:
			return false, ErrProfile
		}
	}

	if (ldap || v.XACMLDataType != "") && (v.NameFormat != AttributeURI || dceName(v.Name) || !profile.URI(v.Name)) {
		return false, ErrProfile
	}

	return ldap, nil
}

func readProfileValue(v *Attribute, value document.Element, raw string, ldap bool) error {
	if ldap {
		typ := LDAPString
		if hasValueType(value, lexicon.NamespaceXSD, LDAPBinary) {
			typ = LDAPBinary
		} else if !hasValueType(value, lexicon.NamespaceXSD, LDAPString) {
			return ErrProfile
		}

		if v.LDAPType != "" && v.LDAPType != typ {
			return ErrProfile
		}

		v.LDAPType = typ
	}

	typ := v.LDAPType
	if v.XACMLDataType != "" {
		if !strings.HasPrefix(v.XACMLDataType, schemaTypePrefix) {
			if _, typed := value.Attribute(xmlutil.Name(lexicon.NamespaceXSI, lexicon.AttrType)); typed || ldap || !validXACMLValue(v.XACMLDataType, raw) {
				return ErrProfile
			}

			return nil
		}

		typ = strings.TrimPrefix(v.XACMLDataType, schemaTypePrefix)
		if ldap && v.LDAPType != typ {
			return ErrProfile
		}

		if _, present := value.Attribute(xmlutil.Name(lexicon.NamespaceXSI, lexicon.AttrType)); present && !hasValueType(value, lexicon.NamespaceXSD, typ) {
			return ErrProfile
		}
	}

	if typ != lexicon.TypeString && lexical.ValidateBuiltin(xmlchar.CollapseSpace(raw), typ, lexical.Version10) != nil {
		return ErrProfile
	}

	return nil
}
