package protocol

import (
	"strings"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/transform/xdm/lexical"
	"github.com/skarm/xmlsec/internal/xmlchar"
	"github.com/skarm/xmlsec/saml/internal/xmlutil"
)

// AttributeBasic selects the Basic naming format.
const AttributeBasic = "urn:oasis:names:tc:SAML:2.0:attrname-format:basic"

// BasicAttributeProfile identifies the profile, not the NameFormat on the wire.
const BasicAttributeProfile = "urn:oasis:names:tc:SAML:2.0:profiles:attribute:basic"

func validAttributeName(name, format string) bool {
	// xs:Name permits colons. They are part of the name, not QName prefixes.
	switch format {
	case AttributeBasic:
		return xmlchar.IsValidName(name)
	case AttributeURI:
		return name != "" && uriReference(name)
	default:
		return true
	}
}

func hasValueType(value document.Element, namespace, name string) bool {
	typ, present := value.Attribute(xmlutil.Name(lexicon.NamespaceXSI, lexicon.AttrType))
	if !present || len(typ) > maximumAttributeTypeNameBytes {
		return false
	}

	prefix, local, qualified := strings.Cut(strings.Trim(typ, lexicon.XMLWhitespace), ":")
	if !qualified {
		local, prefix = prefix, ""
	} else if !xmlchar.IsValidNCName(prefix) {
		return false
	}

	uri, bound := value.Namespace(prefix)

	return bound && uri == namespace && local == name
}

// Only accept XSD 1.0 built-ins with standalone lexical semantics.
// QName and NOTATION require additional namespace/declaration context,
// and entity and ID types depend on document-wide declarations or identity.
func validStandaloneValue(local, raw string) bool {
	switch local {
	case lexicon.TypeString, lexicon.TypeNormalizedString, lexicon.TypeToken, lexicon.TypeLanguage,
		lexicon.TypeName, lexicon.TypeNCName, lexicon.TypeNMToken, lexicon.TypeNMTokens,
		lexicon.TypeBoolean, lexicon.TypeDecimal, lexicon.TypeFloat, lexicon.TypeDouble,
		lexicon.TypeInteger, lexicon.TypeNonPositiveInteger, lexicon.TypeNegativeInteger,
		lexicon.TypeLong, lexicon.TypeInt, lexicon.TypeShort, lexicon.TypeByte,
		lexicon.TypeNonNegativeInteger, lexicon.TypeUnsignedLong, lexicon.TypeUnsignedInt,
		lexicon.TypeUnsignedShort, lexicon.TypeUnsignedByte, lexicon.TypePositiveInteger,
		lexicon.TypeDuration, lexicon.TypeDateTime, lexicon.TypeTime, lexicon.TypeDate,
		lexicon.TypeGYearMonth, lexicon.TypeGYear, lexicon.TypeGMonthDay, lexicon.TypeGDay, lexicon.TypeGMonth,
		lexicon.TypeHexBinary, lexicon.TypeBase64Binary, lexicon.TypeAnyURI:
		return lexical.ValidateBuiltin(lexical.Normalize(raw, local), local, lexical.Version10) == nil
	default:
		return false
	}
}

func readStandaloneType(v *Attribute, x document.Element, raw string) error {
	typ, ok := x.Attribute(xmlutil.Name(lexicon.NamespaceXSI, lexicon.AttrType))
	if !ok && v.NameFormat != AttributeBasic {
		return nil
	}

	local := strings.Trim(typ, lexicon.XMLWhitespace)
	if _, suffix, qualified := strings.Cut(local, ":"); qualified {
		local = suffix
	}

	if !hasValueType(x, lexicon.NamespaceXSD, local) || !validStandaloneValue(local, raw) {
		return ErrProfile
	}

	v.ValueType = local

	return nil
}
