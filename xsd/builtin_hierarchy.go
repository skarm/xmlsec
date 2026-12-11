// Derived from github.com/lestrrat-go/helium v0.12.0. Copyright (c) 2015 lestrrat.
// MIT License; see licenses/MIT-helium.txt at the repository root.

package xsd

import "github.com/skarm/xmlsec/internal/lexicon"

// builtinSimpleBase maps each XSD built-in SIMPLE type's local name (XSD
// namespace) to the local name of the type it is derived from — its {base type
// definition} — forming the built-in datatype hierarchy of XSD §3.2/§3.4. The
// chain bottoms out at "anySimpleType"; the complex xs:anyType is intentionally
// excluded, so this encodes only the SIMPLE-type hierarchy.
//
// The built-in types are registered (registerBuiltinTypes) WITHOUT BaseType
// pointer links, so isDerivedFrom cannot chain e.g. xs:nonNegativeInteger →
// xs:integer → xs:decimal. This lookup is used wherever
// that chaining is needed. Keep it accurate if built-in types are added/changed.
func builtinSimpleBase(local string) string {
	switch local {
	case lexicon.TypeAnyAtomicType, lexicon.TypeNMTokens, lexicon.TypeIDREFS, lexicon.TypeENTITIES:
		return lexicon.TypeAnySimpleType
	case lexicon.TypeString, lexicon.TypeBoolean, lexicon.TypeDecimal, lexicon.TypeFloat, lexicon.TypeDouble, lexicon.TypeDuration, lexicon.TypeDateTime, lexicon.TypeTime, lexicon.TypeDate, lexicon.TypeGYearMonth, lexicon.TypeGYear, lexicon.TypeGMonthDay, lexicon.TypeGDay, lexicon.TypeGMonth, lexicon.TypeHexBinary, lexicon.TypeBase64Binary, lexicon.TypeAnyURI, lexicon.TypeQName, lexicon.TypeNotation:
		return lexicon.TypeAnyAtomicType
	case lexicon.TypeNormalizedString:
		return lexicon.TypeString
	case lexicon.TypeToken:
		return lexicon.TypeNormalizedString
	case lexicon.TypeLanguage, lexicon.TypeNMToken, lexicon.TypeName:
		return lexicon.TypeToken
	case lexicon.TypeNCName:
		return lexicon.TypeName
	case lexicon.TypeID, lexicon.TypeIDREF, lexicon.TypeENTITY:
		return lexicon.TypeNCName
	case lexicon.TypeInteger:
		return lexicon.TypeDecimal
	case lexicon.TypeNonPositiveInteger, lexicon.TypeLong, lexicon.TypeNonNegativeInteger:
		return lexicon.TypeInteger
	case lexicon.TypeNegativeInteger:
		return lexicon.TypeNonPositiveInteger
	case lexicon.TypeInt:
		return lexicon.TypeLong
	case lexicon.TypeShort:
		return lexicon.TypeInt
	case lexicon.TypeByte:
		return lexicon.TypeShort
	case lexicon.TypeUnsignedLong, lexicon.TypePositiveInteger:
		return lexicon.TypeNonNegativeInteger
	case lexicon.TypeUnsignedInt:
		return lexicon.TypeUnsignedLong
	case lexicon.TypeUnsignedShort:
		return lexicon.TypeUnsignedInt
	case lexicon.TypeUnsignedByte:
		return lexicon.TypeUnsignedShort
	case lexicon.TypeYearMonthDuration, lexicon.TypeDayTimeDuration:
		return lexicon.TypeDuration
	case lexicon.TypeDateTimeStamp:
		return lexicon.TypeDateTime
	default:
		return ""
	}
}

// builtinSimpleDerivedFrom reports whether the XSD built-in simple type whose
// local name is sub is the same as, or transitively derived from, the built-in
// simple type whose local name is super (both XSD-namespace local names). It is
// used where TypeDef.BaseType pointers cannot chain because the built-in types are
// registered without links. Empty names never match.
func builtinSimpleDerivedFrom(sub, super string) bool {
	if sub == "" || super == "" {
		return false
	}

	for cur := sub; cur != ""; cur = builtinSimpleBase(cur) {
		if cur == super {
			return true
		}
	}

	return false
}

// isAnyType reports whether td is the ur-type xs:anyType (the complex root of the
// whole type hierarchy). Its BaseType chain is not pointer-linked from the simple
// types, so callers that need to recognize it compare by expanded name.
func isAnyType(td *typeDefinition) bool {
	return td != nil && td.Name.NS == lexicon.NamespaceXSD && td.Name.Local == lexicon.TypeAnyType
}

// isBuiltinSimpleType reports whether td is a built-in (XSD-namespace) SIMPLE type
// definition. The built-in simple types are registered WITHOUT BaseType pointer
// links, so their derivation must be resolved through the builtinSimpleBase table,
// and never by walking BaseType.
func isBuiltinSimpleType(td *typeDefinition) bool {
	return td != nil && td.Name.NS == lexicon.NamespaceXSD && !td.IsComplex
}

// strictBuiltinAwareDerivedFrom reports whether sub is validly derived from super
// (Type Derivation OK), additionally consulting the built-in simple-type hierarchy
// when super is a built-in simple type (whose BaseType chain is not linked, so
// isDerivedFrom alone cannot confirm e.g. xs:int ⊂ xs:integer). Unlike the CTA
// substitutability fallback it has NO permissive simple-vs-simple acceptance: it is
// the STRICT derivation predicate used both for the xsi:type-must-derive-from-the-
// declared-type check and as the decisive built-in branch of isValidlySubstitutable.
func strictBuiltinAwareDerivedFrom(sub, super *typeDefinition) bool {
	if isDerivedFrom(sub, super) {
		return true
	}

	if !isBuiltinSimpleType(super) {
		return false
	}
	// xs:anySimpleType is the root of the simple-type hierarchy: EVERY simple type —
	// and every complex type with simple content — is validly derived from it,
	// including USER list/union types whose BaseType is not pointer-linked to it (so
	// builtinBaseLocal cannot see them). A type "has simple content" iff its
	// {content type} is a simple type, i.e. ContentType == ContentTypeSimple (true
	// for atomic/list/union simple types AND complex types with <xs:simpleContent>).
	if super.Name.Local == lexicon.TypeAnySimpleType {
		return sub != nil && sub.ContentType == contentTypeSimple
	}

	return builtinSimpleDerivedFrom(builtinBaseLocal(sub), super.Name.Local)
}
