// Derived from github.com/lestrrat-go/helium v0.12.0. Copyright (c) 2015 lestrrat.
// MIT License; see licenses/MIT-helium.txt at the repository root.

package xsd

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/transform/xdm"
	"github.com/skarm/xmlsec/internal/transform/xdm/lexical"
	ixpath "github.com/skarm/xmlsec/internal/transform/xpath"
	"github.com/skarm/xmlsec/internal/xmlchar"
)

// msgAbstractType is the validity-error message reported when an element's
// effective type definition is abstract (cvc-elt / cvc-type).
const msgAbstractType = "The type definition is abstract."

// msgAbstractElement is the validity-error message reported when an instance
// element directly matches an abstract element declaration.
const msgAbstractElement = "The element declaration is abstract."

// fixedValueMatches reports whether an instance value satisfies a fixed value
// constraint whose declared simple type is td. The comparison is performed in
// the type's value space (XSD 1.1 §3.16, cvc-au/cvc-elt fixed-value rules):
//
//   - The comparison branches on the type's variety *before* applying any
//     whiteSpace facet. A union has no whiteSpace facet of its own, so its raw
//     values are forwarded to fixedUnionMatches, which resolves each value's
//     active member (ordered union semantics) and compares in that member's
//     value space — preserving significant whitespace for an xs:string member
//     that a "collapse" at the union level would have stripped.
//   - For atomic and list types, both values are first whitespace-normalized
//     using the type's *effective* whiteSpace facet, resolved up the derivation
//     chain via resolveWhiteSpace. This honours a facet derived on a restriction
//     (e.g. xs:string restricted with whiteSpace="collapse"), which a
//     builtin-name-only canonicalization would ignore.
//   - For list types, the normalized values are split into items and compared
//     item-by-item in the item type's value space.
//   - For atomic types, the comparison uses the declared builtin's value space:
//     value-comparable builtins (numeric, boolean, date/time, binary including
//     hexBinary/base64Binary) compare via lexical.Compare, so "0A" == "0a" and
//     "1" == "+1"; QName/NOTATION resolve each lexical QName against its own
//     in-scope namespaces (instanceNS for the instance, fixedNS for the schema
//     fixed value) and compare the resolved {namespace URI, local name}, so two
//     different prefixes bound to the same URI are equal; non-comparable
//     (string-family/anyURI) types compare their whitespace-normalized lexical
//     forms, so a numeric-looking string fixed value "5" does not accept "5.0".
//
// instanceNS and fixedNS carry the in-scope namespace bindings for the instance
// value and the schema fixed value respectively; they are only consulted for
// QName/NOTATION types. When td is nil the comparison falls back to raw string
// equality.
func fixedValueMatches(ctx context.Context, instance, fixed string, td *typeDefinition, instanceNS, fixedNS map[string]string, schema *Schema, version Version) bool {
	return fixedValueMatchesInternal(ctx, instance, fixed, td, instanceNS, fixedNS, schema, version, false)
}

func fixedValueMatchesForInstance(ctx context.Context, instance, fixed string, td *typeDefinition, instanceNS, fixedNS map[string]string, schema *Schema, version Version, allowXSD10LegacyGMonthInstance bool) bool {
	return fixedValueMatchesInternal(ctx, instance, fixed, td, instanceNS, fixedNS, schema, version, allowXSD10LegacyGMonthInstance)
}

func fixedValueMatchesInternal(ctx context.Context, instance, fixed string, td *typeDefinition, instanceNS, fixedNS map[string]string, schema *Schema, version Version, allowXSD10LegacyGMonthInstance bool) bool {
	if td == nil {
		return instance == fixed
	}

	// XSD 1.1: a simpleContent complex type's fixed value lives in its NARROWED
	// content simple type, not the outer complex type's own base chain — compare in
	// the effective content type so e.g. a content type restricted to xs:QName uses
	// QName VALUE-space equality (a different prefix bound to the same URI matches).
	// effectiveContentSimpleType returns a non-simpleContent type unchanged, so the
	// simple (attribute / element / list-item / union-member) callers are
	// unaffected. Centralized here so EVERY caller — runtime element/attribute fixed
	// checks AND the compile-time content-model restriction check
	// (restriction_particle.go) — is consistent. XSD 1.0 keeps the raw declared type.
	if version == Version11 {
		td = effectiveContentSimpleType(td)
	}

	// Branch on variety *before* normalizing with the type's own whiteSpace
	// facet. A union type has no meaningful whiteSpace of its own — each member
	// applies its own facet — so normalizing here (the union default is
	// "collapse") would strip significant whitespace before an xs:string member
	// ever sees it. The union path therefore receives the raw values and lets
	// each member normalize with its own facet. List and atomic types keep their
	// type-level normalization.
	if resolveVariety(td) == typeVarietyUnion {
		return fixedUnionMatches(ctx, instance, fixed, td, instanceNS, fixedNS, schema, version, allowXSD10LegacyGMonthInstance)
	}

	ws := resolveWhiteSpace(td)
	ni := lexical.NormalizeWhiteSpace(instance, ws)
	nf := lexical.NormalizeWhiteSpace(fixed, ws)

	if resolveVariety(td) == typeVarietyList {
		return fixedListMatches(ctx, ni, nf, td, instanceNS, fixedNS, schema, version, allowXSD10LegacyGMonthInstance)
	}

	return fixedAtomicMatches(ni, nf, td, instanceNS, fixedNS, version, allowXSD10LegacyGMonthInstance)
}

// fixedListMatches compares two whitespace-normalized list values item by item
// in the list's item-type value space. Each item is dispatched through the
// variety-aware comparator on the actual item type, so a list whose item type is
// a union (or itself a list) is compared in the correct value space, and never as
// raw lexical text.
func fixedListMatches(ctx context.Context, instance, fixed string, td *typeDefinition, instanceNS, fixedNS map[string]string, schema *Schema, version Version, allowXSD10LegacyGMonthInstance bool) bool {
	ii := lexical.XSDFields(instance)

	fi := lexical.XSDFields(fixed)
	if len(ii) != len(fi) {
		return false
	}

	itemType := resolveItemType(td)
	for i := range ii {
		if !fixedValueMatchesInternal(ctx, ii[i], fi[i], itemType, instanceNS, fixedNS, schema, version, allowXSD10LegacyGMonthInstance) {
			return false
		}
	}

	return true
}

// fixedUnionMatches compares an instance value against a fixed value whose
// declared type is a union, using XSD's *ordered* union semantics. Union
// membership is not "any member that makes the two lexicals compare equal":
// each lexical value has a single ACTIVE member — the first member type, in
// declaration order, that the value fully validates against (facets, lists, and
// nested unions all enforced). The fixed value and the instance value each
// resolve their own active member (the fixed value uses the schema's in-scope
// namespaces, the instance the document's). The comparison is then:
//
//   - If either value has no valid active member, it is not a valid union value,
//     so for fixed-comparison purposes it is treated as not-equal.
//   - If the active member is the same, the two values are compared in *that*
//     member's value space by recursing through fixedValueMatches with the
//     member type (which applies the member's own whiteSpace facet). Thus
//     memberTypes="xs:string xs:integer" with fixed="1" resolves both sides to
//     the xs:string member (the first member, which accepts any text), so "1"
//     and "01" compare as strings and do NOT match.
//   - If the active members DIFFER, the values may still be equal when both
//     members reduce to the same PRIMITIVE value-space family (XSD 1.1 §2.3:
//     restrictions do not create new values). e.g. memberTypes="xs:integer
//     xs:decimal" with fixed="1.0" → active member xs:decimal, instance "1" →
//     active member xs:integer: both reduce to the decimal value space, and
//     1.0 == 1, so they MUST compare equal. This includes string-derived members:
//     fixed "a b" (active in one xs:string restriction) and instance " a   b "
//     (active in another xs:string restriction with whiteSpace="collapse") both
//     reduce to the string value space and denote "a b". The shared family is
//     determined by primitiveValueSpaceFamily; value-comparable families compare
//     with lexical.Compare, while the string family compares whitespace-normalized
//     lexical forms. Cross-family pairs (xs:string vs xs:integer, xs:integer vs
//     xs:boolean, …) have no shared value space and remain unequal.
//
// The active member is resolved with fixedUnionActiveMember, which reuses the
// same per-member validateValue path the normal (non-fixed) validation uses, so
// the fixed-comparison and ordinary-validation notions of "active member" stay
// consistent.
func fixedUnionMatches(ctx context.Context, instance, fixed string, td *typeDefinition, instanceNS, fixedNS map[string]string, schema *Schema, version Version, allowXSD10LegacyGMonthInstance bool) bool {
	members := resolveUnionMembers(td)

	fixedMember := fixedUnionActiveMember(ctx, fixed, fixedNS, members, schema, version, false)
	if fixedMember == nil {
		return false
	}

	instanceMember := fixedUnionActiveMember(ctx, instance, instanceNS, members, schema, version, allowXSD10LegacyGMonthInstance)
	if instanceMember == nil {
		return false
	}

	if fixedMember == instanceMember {
		// Same active member: compare in that member's value space. A union has no
		// whiteSpace facet of its own, so the raw values are forwarded and the
		// member normalizes both with its own facet inside fixedValueMatches.
		return fixedValueMatchesInternal(ctx, instance, fixed, fixedMember, instanceNS, fixedNS, schema, version, allowXSD10LegacyGMonthInstance)
	}

	// Different active members. XSD 1.1 §2.3 — restrictions do not create new
	// values, so two values are equal iff they denote the same value in their
	// SHARED value space. This is dispatched on each member's variety: list members
	// compare item-by-item in their item type's value space (so an intList member
	// and a decimalList member both denote the same sequence of decimals), and
	// atomic members reduce to their primitive value-space family. Cross-variety
	// pairs (a list member vs an atomic member) have no shared value space and
	// remain unequal.
	return crossMemberValueEqual(ctx, instance, fixed, instanceMember, fixedMember, instanceNS, fixedNS, schema, version, allowXSD10LegacyGMonthInstance)
}

// crossMemberValueComparisonMaxDepth bounds the recursion of
// crossMemberValueEqual so a pathological cyclic type reference (a union or list
// type whose active member resolves back to itself) cannot loop forever. Real
// simple-type variety lattices are shallow; this ceiling is far above any
// legitimate nesting depth.
const crossMemberValueComparisonMaxDepth = 64

// crossMemberValueEqual reports whether two values active in DIFFERENT union
// members denote the same value across the members' shared value space. It is
// FULLY recursive over the entire simple-type variety lattice — atomic, list,
// and union — so NO nesting level is dropped. A union of lists
// (memberTypes="intList decimalList") compares the instance "1 2" (active in
// intList) and the literal "1.0 2.0" (active in decimalList) item-by-item in
// the decimal value space, value-comparing no whole multi-token
// strings as scalars; and an item or member type that is itself a union (a
// list-of-union, or a union-of-list-of-union) is resolved to its per-value
// active member and recursed into, so arbitrary nesting bottoms out at atomic
// comparison.
//
// Dispatch, per side's effective variety:
//
//   - UNION (either side): resolve THIS value's active member within the union
//     (via fixedUnionActiveMember) and recurse on the resolved member type. A
//     value with no valid active member has no comparable value, so unequal.
//   - Both LIST: split each value (in its own whiteSpace value space) and compare
//     items pairwise by recursing on the two item types (which may themselves be
//     atomic, list, or union).
//   - Both ATOMIC: if both members are QName-derived (or both NOTATION-derived),
//     compare resolved expanded names so different prefixes bound to the same URI
//     are equal (QName-vs-NOTATION stays unequal). Otherwise reduce each to its
//     primitive value-space family (XSD 1.1 §2.3); equal iff the families match and
//     the values compare equal there (lexical.Compare for comparable families,
//     normalized-lexical for the string family).
//   - Any other variety mismatch that cannot be reconciled (e.g. list vs atomic):
//     no shared value space → unequal.
func crossMemberValueEqual(ctx context.Context, instance, fixed string, instanceMember, fixedMember *typeDefinition, instanceNS, fixedNS map[string]string, schema *Schema, version Version, allowXSD10LegacyGMonthInstance bool) bool {
	return crossMemberValueEqualDepth(ctx, instance, fixed, instanceMember, fixedMember, instanceNS, fixedNS, 0, schema, version, allowXSD10LegacyGMonthInstance)
}

func crossMemberValueEqualDepth(ctx context.Context, instance, fixed string, instanceMember, fixedMember *typeDefinition, instanceNS, fixedNS map[string]string, depth int, schema *Schema, version Version, allowXSD10LegacyGMonthInstance bool) bool {
	if depth > crossMemberValueComparisonMaxDepth {
		return false
	}

	if instanceMember == nil || fixedMember == nil {
		return false
	}

	instanceVariety := resolveVariety(instanceMember)
	fixedVariety := resolveVariety(fixedMember)

	// UNION on either side: resolve the active member for THAT value and recurse
	// on the resolved member type. This handles a list whose item type is a union,
	// a union nested directly inside another union, and any deeper combination, so
	// the recursion always descends to a non-union variety before comparing.
	if instanceVariety == typeVarietyUnion {
		active := fixedUnionActiveMember(ctx, instance, instanceNS, resolveUnionMembers(instanceMember), schema, version, allowXSD10LegacyGMonthInstance)
		if active == nil {
			return false
		}

		return crossMemberValueEqualDepth(ctx, instance, fixed, active, fixedMember, instanceNS, fixedNS, depth+1, schema, version, allowXSD10LegacyGMonthInstance)
	}

	if fixedVariety == typeVarietyUnion {
		active := fixedUnionActiveMember(ctx, fixed, fixedNS, resolveUnionMembers(fixedMember), schema, version, false)
		if active == nil {
			return false
		}

		return crossMemberValueEqualDepth(ctx, instance, fixed, instanceMember, active, instanceNS, fixedNS, depth+1, schema, version, allowXSD10LegacyGMonthInstance)
	}

	if instanceVariety == typeVarietyList && fixedVariety == typeVarietyList {
		ni := lexical.NormalizeWhiteSpace(instance, resolveWhiteSpace(instanceMember))
		nf := lexical.NormalizeWhiteSpace(fixed, resolveWhiteSpace(fixedMember))
		ii := lexical.XSDFields(ni)

		fi := lexical.XSDFields(nf)
		if len(ii) != len(fi) {
			return false
		}

		instanceItem := resolveItemType(instanceMember)

		fixedItem := resolveItemType(fixedMember)
		if instanceItem == nil || fixedItem == nil {
			return false
		}

		for i := range ii {
			if !crossMemberValueEqualDepth(ctx, ii[i], fi[i], instanceItem, fixedItem, instanceNS, fixedNS, depth+1, schema, version, allowXSD10LegacyGMonthInstance) {
				return false
			}
		}

		return true
	}

	if instanceVariety != typeVarietyAtomic || fixedVariety != typeVarietyAtomic {
		return false
	}

	// Both atomic. When the two item/member types are the SAME (e.g. both list
	// items are xs:integer), compare in that one type's value space directly so a
	// QName/NOTATION item pair resolves namespaces, and is never dropped by the
	// no-shared-family rule.
	if instanceMember == fixedMember {
		return fixedValueMatchesInternal(ctx, instance, fixed, fixedMember, instanceNS, fixedNS, schema, version, allowXSD10LegacyGMonthInstance)
	}

	fixedLocal := builtinBaseLocal(fixedMember)
	instanceLocal := builtinBaseLocal(instanceMember)

	// QName/NOTATION have no shared primitive family in primitiveValueSpaceFamily
	// (their equality is namespace-context dependent, not a value/lexical compare),
	// so handle them here before that fallback. When BOTH members are QName-derived
	// (or BOTH NOTATION-derived), normalize each side with its member's effective
	// whiteSpace facet and compare the resolved expanded names: cross-member equality
	// holds iff both resolve to the same {namespace, local}, even when the two
	// members bind different prefixes to the same URI. QName-vs-NOTATION stays
	// unequal (no shared value space).
	instanceIsQName := instanceLocal == lexicon.TypeQName
	fixedIsQName := fixedLocal == lexicon.TypeQName
	instanceIsNotation := instanceLocal == lexicon.TypeNotation

	fixedIsNotation := fixedLocal == lexicon.TypeNotation
	if (instanceIsQName && fixedIsQName) || (instanceIsNotation && fixedIsNotation) {
		return equalNamedMemberValues(instance, fixed, instanceMember, fixedMember, instanceNS, fixedNS, instanceLocal)
	}

	return equalSharedPrimitiveValues(instance, fixed, instanceMember, fixedMember, instanceLocal, fixedLocal, version, allowXSD10LegacyGMonthInstance)
}

func equalSharedPrimitiveValues(instance, fixed string, instanceMember, fixedMember *typeDefinition, instanceLocal, fixedLocal string, version Version, allowXSD10LegacyGMonthInstance bool) bool {
	fixedFamily, fComparable, fok := primitiveValueSpaceFamily(fixedLocal)

	instanceFamily, _, iok := primitiveValueSpaceFamily(instanceLocal)
	if !fok || !iok || fixedFamily != instanceFamily {
		return false
	}
	// Normalize each operand with ITS active member's effective whiteSpace facet
	// before comparing, so an instance " 1 " (whose member collapses the spaces)
	// or " a   b " (whose member collapses to "a b") is reduced to its value-space
	// form first.
	ni := lexical.NormalizeWhiteSpace(instance, resolveWhiteSpace(instanceMember))
	nf := lexical.NormalizeWhiteSpace(fixed, resolveWhiteSpace(fixedMember))

	if current, ok := xsd10LegacyGMonthCurrentLexicalForType(ni, instanceLocal, instanceMember, allowXSD10LegacyGMonthInstance, version); ok {
		ni = current
	}

	if !fComparable {
		// String-family: the value space equals the whitespace-processed lexical
		// space, so compare the normalized lexical forms directly.
		return ni == nf
	}

	cmp, ok := lexical.Compare(ni, nf, fixedFamily)

	return ok && cmp == 0
}

func equalNamedMemberValues(instance, fixed string, instanceMember, fixedMember *typeDefinition, instanceNS, fixedNS map[string]string, builtinLocal string) bool {
	ni := lexical.NormalizeWhiteSpace(instance, resolveWhiteSpace(instanceMember))
	nf := lexical.NormalizeWhiteSpace(fixed, resolveWhiteSpace(fixedMember))
	// resolveNotationOrQNameValue applies the unprefixed-NOTATION default-namespace
	// resolution (both members are NOTATION-derived here), consistent with the
	// same-member fixedAtomicMatches bottom; QName-derived members are unchanged.
	iqn, ierr := resolveNotationOrQNameValue(ni, builtinLocal, instanceNS)
	if ierr != nil {
		return false
	}

	fqn, ferr := resolveNotationOrQNameValue(nf, builtinLocal, fixedNS)
	if ferr != nil {
		return false
	}

	return iqn == fqn
}

// primitiveValueSpaceFamily maps a builtin's local name to the local name of the
// PRIMITIVE built-in whose value space it shares, for cross-member fixed-value
// comparison (XSD 1.1 §2.3: restrictions do not create new values). It returns
// (family, comparable, true) for every type with a recognized primitive ancestor,
// where:
//
//   - family is a stable key identifying the shared primitive value space. All
//     xs:decimal-derived integer types collapse to "decimal"; all xs:string-derived
//     types (string, normalizedString, token, language, Name, NCName, NMTOKEN,
//     IDREF, ENTITY, …) and anyURI collapse to "string"; every other primitive
//     (boolean, float, double, each date/time-family type, hexBinary,
//     base64Binary) is its own family.
//   - comparable is true when lexical.Compare implements value-space equality for
//     that family (the hasEnumerationValueSpace allowlist); for the "string" family it
//     is false, so callers compare whitespace-normalized lexical forms instead
//     (the string value space equals the whitespace-processed lexical space).
//
// QName/NOTATION return ("", false, false): their equality is namespace-context
// dependent, not a cross-member value/lexical comparison, so they have no shared
// primitive family for this path.
func primitiveValueSpaceFamily(builtinLocal string) (string, bool, bool) {
	switch builtinLocal {
	case lexicon.TypeQName, lexicon.TypeNotation, "":
		return "", false, false
	case lexicon.TypeDecimal, lexicon.TypeInteger,
		lexicon.TypeNonPositiveInteger, lexicon.TypeNegativeInteger, lexicon.TypeLong, lexicon.TypeInt, lexicon.TypeShort, lexicon.TypeByte,
		lexicon.TypeNonNegativeInteger, lexicon.TypeUnsignedLong, lexicon.TypeUnsignedInt, lexicon.TypeUnsignedShort,
		lexicon.TypeUnsignedByte, lexicon.TypePositiveInteger:
		return lexicon.TypeDecimal, true, true
	case lexicon.TypeString, lexicon.TypeNormalizedString, lexicon.TypeToken, lexicon.TypeLanguage,
		lexicon.TypeName, lexicon.TypeNCName, lexicon.TypeID, lexicon.TypeIDREF, lexicon.TypeIDREFS, lexicon.TypeENTITY, lexicon.TypeENTITIES,
		lexicon.TypeNMToken, lexicon.TypeNMTokens, lexicon.TypeAnyURI:
		// String value space equals the whitespace-processed lexical space; not
		// value-comparable via lexical.Compare, so the caller compares lexically.
		return lexicon.TypeString, false, true
	case lexicon.TypeDateTimeStamp:
		// XSD 1.1 subtype of xs:dateTime; compares in the dateTime value space.
		return lexicon.TypeDateTime, true, true
	case lexicon.TypeDayTimeDuration, lexicon.TypeYearMonthDuration:
		// XSD 1.1 subtypes of xs:duration; compare in the duration value space.
		return lexicon.TypeDuration, true, true
	default:
		// Remaining comparable primitives (boolean, float, double, date/time
		// family, binary) are gated on the same allowlist the enumeration path uses.
		if !hasEnumerationValueSpace(builtinLocal) {
			return "", false, false
		}

		return builtinLocal, true, true
	}
}

// fixedUnionActiveMember returns the active BASIC (atomic) member type for a
// value within a union: the first member (in declaration order) the value fully
// validates against, descending through nested unions to the basic member that
// actually accepts the value. It reuses the validateValue path so the validity
// criteria match the main validation engine exactly (facets, list items, nested
// unions, and QName/NOTATION namespace resolution). Errors are discarded via a
// suppressing validation context with a NilErrorHandler. Returns nil when no
// member accepts the value.
//
// Descending into nested unions matters for cross-member value-space comparison:
// an outer member that is itself a union must contribute its active basic member
// (e.g. xs:integer), not the union TypeDef, so valueSpaceFamily can reduce it to
// the comparable family (decimal) and compare it against a sibling decimal
// member's value.
//
// version is the schema's effective XSD version, threaded from the caller so the
// throwaway validation context applies the same version-sensitive lexical rules
// the main validation path uses — e.g. a 1.1-only lexical form ("+INF" for
// xs:double) appearing INSIDE a union fixed-value or enumeration literal is
// accepted in 1.1 mode, and never rejected under a defaulted Version10.
// fixedUnionActiveMember returns the union member that accepts value. The schema
// argument (nil when none is available) is threaded onto the throwaway
// validation context so a member whose own xs:assertion needs schema-aware
// resolution (e.g. `castable as t:T`) validates the same way as the real path;
// the per-validation cast guard flows through ctx. Most callers pass nil
// (schema-awareness is immaterial for plain fixed/enumeration comparisons); the
// assertion $value path passes the real schema so union member typing is
// consistent with validation.
func fixedUnionActiveMember(ctx context.Context, value string, valueNS map[string]string, members []*typeDefinition, schema *Schema, version Version, allowXSD10LegacyGMonthInstance bool) *typeDefinition {
	for _, member := range members {
		vc := &validationContext{
			schema:                         schema,
			errorHandler:                   discardDiagnostics{},
			suppressDepth:                  1,
			version:                        version,
			allowXSD10LegacyGMonthInstance: allowXSD10LegacyGMonthInstance,
		}
		if validateValue(ctx, value, valueNS, member, "", "", 0, vc) != nil {
			continue
		}
		// The member accepts the value. If it is itself a union, recurse to find
		// the active basic member within it; the validateValue success above
		// guarantees at least one nested member accepts the value.
		if resolveVariety(member) == typeVarietyUnion {
			if basic := fixedUnionActiveMember(ctx, value, valueNS, resolveUnionMembers(member), schema, version, allowXSD10LegacyGMonthInstance); basic != nil {
				return basic
			}
		}

		return member
	}

	return nil
}

// fixedAtomicMatches compares two already whitespace-normalized atomic values in
// the builtin type's value space. QName/NOTATION resolve each side's prefix
// against its own in-scope namespaces and compare the resolved {URI, local}.
// Other value-comparable builtins use lexical.Compare (covering numeric, boolean,
// date/time, and binary value spaces); everything else falls back to exact
// equality of the normalized lexical forms.
func fixedAtomicMatches(instance, fixed string, td *typeDefinition, instanceNS, fixedNS map[string]string, version Version, allowXSD10LegacyGMonthInstance bool) bool {
	builtinLocal := builtinBaseLocal(td)
	if builtinLocal == lexicon.TypeQName || builtinLocal == lexicon.TypeNotation {
		// resolveNotationOrQNameValue applies the unprefixed-NOTATION default-namespace
		// resolution (instance value → instanceNS[""], fixed/enum literal → fixedNS[""])
		// so this shared bottom — reached by the direct atomic, list-item, and
		// union-member comparison paths — agrees with the compile-time declared-notation
		// value space. xs:QName keeps the no-default-namespace value-space rule.
		iqn, ierr := resolveNotationOrQNameValue(instance, builtinLocal, instanceNS)
		fqn, ferr := resolveNotationOrQNameValue(fixed, builtinLocal, fixedNS)
		// A prefix that cannot be resolved makes the QName/NOTATION itself invalid;
		// the fixed comparison must NOT fall back to raw lexical equality (which
		// would wrongly accept a fixed "s:name" against an instance "s:name" that
		// has no binding for s). Reject instead.
		if ierr != nil || ferr != nil {
			return false
		}

		return iqn == fqn
	}

	if current, ok := xsd10LegacyGMonthCurrentLexicalForType(instance, builtinLocal, td, allowXSD10LegacyGMonthInstance, version); ok {
		instance = current
	}

	if hasEnumerationValueSpace(builtinLocal) {
		if (builtinLocal == lexicon.TypeFloat || builtinLocal == lexicon.TypeDouble) &&
			lexical.IsFloatNaN(instance) && lexical.IsFloatNaN(fixed) {
			return true
		}

		if cmp, ok := lexical.Compare(instance, fixed, builtinLocal); ok {
			return cmp == 0
		}
	}

	return instance == fixed
}

type validationContext struct {
	errorHandler diagnosticHandler
	schema       *Schema
	cfg          *instanceValidationOptions
	idcDocOrder  *ixpath.DocOrderCache
	// idcGathered memoizes the per-occurrence key/unique evaluations that
	// indexSubtreeKeys feeds into idcSubtreeIndex, keyed by the descendant
	// ELEMENT OCCURRENCE (not declaration), since two occurrences of the same
	// key/unique declaration hold different values. It is per-run (created fresh
	// by newValidationContext, dropped when Validate returns) and never
	// invalidated during the run, matching the document-must-not-mutate
	// assumption idcDocOrder/actualElemType/assessedElemType/skipContentNodes
	// already make. See gatherIDCTable.
	idcGathered map[idcOccurrenceKey]*idcTable
	// idcSubtreeIndex holds one subtreeKeyIndex per key/unique QName that a
	// keyref host resolves against its descendants (subtreeKeyScope). Nil until
	// first use; per-run like idcGathered.
	idcSubtreeIndex map[schemaQName]*subtreeKeyIndex
	// edcType is the complex type whose content model is currently being matched.
	// It is set (and restored) by validateContentByType, so the wildcard
	// Element-Declarations-Consistent check (validateWildcardElementConsistent) can
	// consult the type's BASE chain for a same-named local element declaration: a
	// derived type's wildcard may match an element the base type declared locally
	// with a different type, which the dynamic EDC check must reject even when the
	// derived content model itself no longer declares it. XSD 1.1 only.
	edcType *typeDefinition
	// skipContentNodes records every element node inside a processContents="skip"
	// wildcard-matched subtree (and the matched elements themselves). Such content
	// is NOT schema-assessed, so a pass-2 identity-constraint selector must not
	// pick it: an xs:key/xs:unique selecting an unassessed skip-content element
	// would impose key/uniqueness on a node that carries no PSVI contribution.
	// Populated by annotateSkipChildren; consulted by evaluateIDC. XSD 1.1 only.
	skipContentNodes map[xdm.Node]struct{}
	// actualElemType records the ACTUAL *TypeDef determined for each element
	// during pass-1 content validation, including any xsi:type override. Pass-2
	// identity-constraint field resolution consults this before falling back to
	// descending the declared content model, so an IDC field whose type is
	// contributed by xsi:type is canonicalized in the correct value space.
	actualElemType map[*xdm.Element]*typeDefinition
	// actualElemDecl records the resolved *ElementDecl matched for each element
	// instance during pass-1, including LOCAL declarations buried inside content
	// models (which lookupElemDecl, finding only GLOBAL declarations, cannot
	// recover). It is written AS SOON AS a child MATCHES a particle (recordElemDecl)
	// — BEFORE the child's content is validated/assessed — so a partially-satisfied
	// occurrence (e.g. an unsatisfied minOccurs) still records the matched decl.
	// Pass-2 identity-constraint evaluation consults this map (for the host decl and
	// its IDCs / default / fixed / nillable metadata) BEFORE falling back to
	// lookupElemDecl, so xs:key/xs:unique/xs:keyref declared on a local element are
	// evaluated, and never silently skipped. Because it is written pre-assessment,
	// it must NOT be used as a "was assessed" signal — the ID/IDREF pass uses
	// assessedElemType for that.
	actualElemDecl map[*xdm.Element]*elementDeclaration
	// assertAnnotations maps assessed element and attribute nodes to their XSD
	// type name (the xpath3 annotation form, e.g. "xs:integer"). It is populated
	// during validation in XSD 1.1 mode when the schema carries an assertion
	// (Schema.hasAssertions; nil otherwise) so xs:assert tests
	// evaluate against a PSVI-typed tree: a typed attribute like @length atomizes
	// to xs:nonNegativeInteger, and never xs:untypedAtomic (which a value
	// comparison would cast to xs:string), and "instance of" tests see the
	// declared type. Unassessed skip/lax-no-declaration content is deliberately
	// excluded even when actualElemType records an xsi:type for IDC canonicalization.
	assertAnnotations typeAnnotations
	// assertAnonTypes / assertAnonNames register INLINE ANONYMOUS list/union simple
	// types under stable synthetic annotation names (Q{assertAnonNS}N). An anonymous
	// type has no schema-table name, so xsdTypeName collapses it to a named ancestor
	// (or xs:anyType) and its list-item / union-member metadata would be lost to
	// xs:assert node atomization. Recording the actual *TypeDef lets schemaDecls
	// recover that metadata. assertAnonNames dedups by *TypeDef so one inline type
	// gets one stable name across all nodes that use it.
	assertAnonTypes map[string]*typeDefinition
	assertAnonNames map[*typeDefinition]string
	// assertEffectiveValues records, per EMPTY element node that has a schema
	// default/fixed value, the effective (schema-normalized) value and the namespace
	// context to resolve a QName/NOTATION default's prefix (the DECLARATION's
	// context). isolatedAssertTree materializes these onto the isolated copy so
	// data(c) on a DEFAULTED descendant atomizes the default, and never "" —
	// matching the asserted element's own $value (which already substitutes it).
	assertEffectiveValues map[xdm.Node]assertEffectiveValue
	// attrInheritable records, for XSD 1.1, the instance attribute nodes matched to
	// an AttrUse whose {inheritable} is true. The top-down validation walk populates
	// it for every ancestor before a descendant's conditional type assignment runs,
	// so inheritedAttributes can resolve a CTA/assertion @test against inherited
	// ancestor attributes.
	attrInheritable map[*xdm.Attribute]struct{}
	// assessedElemType records the ACTUAL *TypeDef of each element that was truly
	// SCHEMA-ASSESSED during pass-1 — the validation root, a content-model particle
	// match whose content was actually validated, or an xs:anyType/lax child WITH a
	// matching global declaration (all post-xsi:type). It is the element-side
	// counterpart of actualAttrType. It is deliberately NOT populated by
	// annotateSkipChildren or the lax-no-declaration branch (which write
	// actualElemType purely for pass-2 IDC canonicalization), NOR at the
	// recordElemDecl match site (which fires before assessment), so an element
	// admitted through a processContents="skip" wildcard — even one carrying
	// xsi:type="xs:ID" — and a matched-but-unassessed child (e.g. an unsatisfied
	// minOccurs) are both absent here. The XSD 1.1 ID/IDREF pass uses ONLY this map
	// for element typing (never actualElemType and never actualElemDecl), so neither
	// skip content nor matched-but-failed children are mistaken for an xs:ID/xs:IDREF.
	assessedElemType map[*xdm.Element]*typeDefinition
	// actualAttrType records the declared *TypeDef of each attribute that was
	// actually SCHEMA-ASSESSED during pass-1 — matched by an explicit attribute
	// use, or admitted by a strict/lax xs:anyAttribute wildcard with a matching
	// global declaration, or inserted as a default/fixed value. An attribute
	// admitted by a processContents="skip" wildcard is NOT assessed and is
	// therefore absent here. The XSD 1.1 ID/IDREF pass consults ONLY this map so a
	// skip-admitted attribute is never mistaken for an xs:ID/xs:IDREF via a global
	// fallback (which would false-reject duplicate skipped IDs).
	actualAttrType map[*xdm.Attribute]*typeDefinition
	// assessedAttrs records every attribute node that was genuinely SCHEMA-ASSESSED
	// during pass-1 — matched by an explicit attribute use (typed OR untyped),
	// inserted as a default/fixed value, or admitted by a strict/lax xs:anyAttribute
	// wildcard WITH a matching global declaration. It is the presence-only companion
	// of actualAttrType: an UNTYPED assessed attribute (a declared use or a
	// wildcard-admitted global with no @type — {type definition} = xs:anySimpleType)
	// has no *TypeDef but IS assessed, so it is absent from actualAttrType yet present
	// here. The §3.11.4 identity-constraint field-node classification consults this
	// map (not actualAttrType, and never a canonicalization-only owner-type walk) so
	// an untyped assessed attribute is a GOVERNED simple field while a skip/
	// lax-without-global-admitted or ancestor-skipped attribute is unassessed.
	// Populated in BOTH versions (the field classification runs in 1.0 too).
	assessedAttrs map[*xdm.Attribute]struct{}
	// typeInfo memoizes simpleTypeInfo per *TypeDef for this run (see
	// (*validationContext).simpleTypeInfo). newValidationContext creates it, and
	// a diagnostic-suppressing sub-context derived from a run context shares the
	// run's map by copying this field. Every other throwaway context
	// (compile-time checks, TypeDef.Validate, union active-member probes) leaves
	// it nil and uses the base-chain walkers directly. The map lives only as long
	// as the run, so nothing is written to the shared Schema.
	typeInfo map[*typeDefinition]*simpleTypeInfo
	// silent is the run's diagnostic-suppressing sub-context for attribute value
	// checks, whose failures the caller reports itself. silentContext creates it
	// on first use and refreshes its allowXSD10LegacyGMonthInstance before each
	// use.
	silent *validationContext
	// attrIndex memoizes attrUseIndexFor per complex type for this run.
	attrIndex map[*typeDefinition]attrUseIndex
	// typeNames memoizes xsdTypeName per *TypeDef for this run (see
	// annotationTypeName). Nil until first use.
	typeNames map[*typeDefinition]string
	// displayNames interns elemDisplayName results per namespaced expanded name
	// for this run (see displayName).
	displayNames  map[schemaQName]string
	filename      string
	suppressDepth int
	// entityLine is non-zero while the validator is inside an entity
	// reference's expansion: the line of the outermost reference, which every
	// diagnostic reports in place of the entity-relative line of the node it
	// names (see entity_expansion.go).
	entityLine int
	version    Version // XSD spec version governing version-sensitive lexical rules
	// allowXSD10LegacyGMonthInstance is set only for real instance-validation
	// contexts. Compile-time schema literals, default/fixed constraints, and
	// standalone TypeDef.Validate stay strict even when they carry diagnostic
	// source metadata.
	allowXSD10LegacyGMonthInstance bool
	// entityTyped records that pass 1 assessed some node whose type can carry
	// xs:ENTITY values: an element of simple content or an attribute whose type
	// is in the ENTITY family (entityFamilyType). Written in XSD 1.1 only. The
	// xs:ENTITY pass (validateEntities) checks only such nodes, so a run that
	// never sets it skips that walk. It sits next to the other bool to use that
	// field's padding.
	entityTyped bool
}

// assertEffectiveValue is a recorded element default/fixed effective value plus the
// namespace context used to resolve a QName/NOTATION value's prefix.
type assertEffectiveValue struct {
	value string
	ns    map[string]string
	td    *typeDefinition
	// qname is true when the effective value's active type carries xs:QName or
	// xs:NOTATION values, including list item types and active union members. The
	// isolated assert tree then materializes every QName/NOTATION token's prefix
	// against ns; a non-QName value that happens to contain a colon is appended
	// verbatim with no prefix rewrite.
	qname bool
}

// assertAnonNS is the synthetic namespace for inline anonymous list/union type
// annotation names recorded for xs:assert node atomization (see assertAnonTypes).
const assertAnonNS = "urn:x-helium:assert-anon"

// pendingKeyRef is an evaluated keyref table awaiting resolution against the
// key/unique tables built for the SAME host-element occurrence (XSD
// identity-constraint scope), once every key/unique on that occurrence has been
// evaluated.
type pendingKeyRef struct {
	idc   *idConstraint
	table *idcTable
}

// newValidationContext creates the per-run state for one validation. sizes
// pre-sizes the per-run PSVI maps, so a whole-document run does not rehash them
// as they grow; the zero psviSizeHint leaves them at the default size.
func newValidationContext(schema *Schema, cfg *instanceValidationOptions, filename string, handler diagnosticHandler, sizes psviSizeHint) *validationContext {
	var version Version
	if schema != nil {
		version = schema.version
	}

	vc := &validationContext{
		schema:                         schema,
		version:                        version,
		cfg:                            cfg,
		filename:                       filename,
		errorHandler:                   handler,
		typeInfo:                       make(map[*typeDefinition]*simpleTypeInfo),
		allowXSD10LegacyGMonthInstance: true,
		idcDocOrder:                    &ixpath.DocOrderCache{},
		actualElemType:                 make(map[*xdm.Element]*typeDefinition, sizes.elems),
		actualElemDecl:                 make(map[*xdm.Element]*elementDeclaration, sizes.elems),
		assessedElemType:               make(map[*xdm.Element]*typeDefinition, sizes.elems),
		actualAttrType:                 make(map[*xdm.Attribute]*typeDefinition, sizes.attrs),
		assessedAttrs:                  make(map[*xdm.Attribute]struct{}, sizes.attrs),
	}
	// attrInheritable is written only by the 1.1 attribute-inheritance path, so
	// only a 1.1 run sizes it.
	if version != Version11 {
		vc.attrInheritable = make(map[*xdm.Attribute]struct{})
		return vc
	}

	vc.attrInheritable = make(map[*xdm.Attribute]struct{}, sizes.attrs)
	vc.skipContentNodes = make(map[xdm.Node]struct{})
	// The assertion PSVI records feed only xs:assert and xs:assertion
	// evaluation, so a schema without assertions leaves them nil and its run
	// records none.
	if !schema.hasAssertions {
		return vc
	}

	vc.assertAnnotations = make(typeAnnotations, sizes.elems+sizes.attrs)
	vc.assertAnonTypes = make(map[string]*typeDefinition)
	vc.assertAnonNames = make(map[*typeDefinition]string)
	vc.assertEffectiveValues = make(map[xdm.Node]assertEffectiveValue)

	return vc
}

// psviSizeHint holds the element and attribute counts newValidationContext
// sizes the per-run PSVI maps with. It is only a capacity hint: a map that
// outgrows it grows as usual.
type psviSizeHint struct {
	elems int
	attrs int
	// budget is the number of node and attribute steps countPSVINodes may
	// still take.
	budget int
}

// psviSizeHintBudget bounds countPSVINodes. The count is a capacity hint, so a
// document larger than the budget only starts its maps smaller than their final
// size. The bound also ends the count on a corrupt linked graph (a sibling,
// parent, or attribute cycle), which the full-tree identity-constraint walk in
// validateDocument then reports as ErrWalkCycle.
const psviSizeHintBudget = 1 << 18

// countPSVINodes counts the elements and attributes of doc's element trees for
// sizing the per-run PSVI maps. It follows the node link pointers directly (first
// child, next sibling, parent) and allocates nothing. It descends only into
// elements, so entity content reached through an entity reference and the DTD
// are not counted.
func countPSVINodes(doc *xdm.Document) psviSizeHint {
	h := psviSizeHint{budget: psviSizeHintBudget}

	node := doc.FirstChild()
	for node != nil && h.budget > 0 {
		h.budget--
		if elem, ok := xdm.AsNode[*xdm.Element](node); ok {
			h.elems++
			elem.ForEachAttribute(h.countAttribute)

			if first := elem.FirstChild(); first != nil {
				node = first
				continue
			}
		}

		node = h.nextNode(node)
	}

	return h
}

// countAttribute is the ForEachAttribute callback of countPSVINodes.
func (h *psviSizeHint) countAttribute(*xdm.Attribute) bool {
	h.attrs++
	h.budget--

	return h.budget > 0
}

// nextNode returns the node after node's subtree in document order: its next
// sibling, or the next sibling of its nearest ancestor that has one. It returns
// nil once the climb reaches the document node or the budget runs out.
func (h *psviSizeHint) nextNode(node xdm.Node) xdm.Node {
	for node != nil && h.budget > 0 {
		if next := node.NextSibling(); next != nil {
			return next
		}

		parent := node.Parent()
		if parent == nil || parent.Type() == xdm.DocumentNode {
			return nil
		}

		node = parent
		h.budget--
	}

	return nil
}

// validationErrors is a synchronous ErrorHandler that accumulates error
// strings in order. Used internally by ValidateElement and tests.
type validationErrors struct {
	errors []string
}

func (ve *validationErrors) Handle(_ context.Context, err error) {
	ve.errors = append(ve.errors, err.Error())
}

// reportValidityError formats a validation error and sends it to the ErrorHandler.
func (vc *validationContext) reportValidityError(ctx context.Context, file string, line int, elemName, msg string) {
	if vc.suppressDepth > 0 {
		return
	}

	if vc.entityLine != 0 {
		line = vc.entityLine
	}

	ve := &validationError{
		Filename: file,
		Line:     line,
		Element:  elemName,
		Message:  msg,
	}
	vc.errorHandler.Handle(ctx, newLeveledValidationError(ve, errorLevel))
}

// reportValidityErrorAttr formats an attribute validation error and sends it to the ErrorHandler.
func (vc *validationContext) reportValidityErrorAttr(ctx context.Context, file string, line int, elemName, attrName, msg string) {
	if vc.suppressDepth > 0 {
		return
	}

	if vc.entityLine != 0 {
		line = vc.entityLine
	}

	ve := &validationError{
		Filename:      file,
		Line:          line,
		Element:       elemName,
		AttributeName: attrName,
		Message:       msg,
	}
	vc.errorHandler.Handle(ctx, newLeveledValidationError(ve, errorLevel))
}

// Validate validates a lexical value against this simple type definition.
// nsMap provides prefix-to-URI mappings for QName/NOTATION resolution and may be nil.
func (td *typeDefinition) validateLexicalValue(ctx context.Context, value string, nsMap map[string]string) error {
	if td == nil {
		return errors.New("nil type definition")
	}

	if td.ContentType != contentTypeSimple {
		return fmt.Errorf("type %q is not a simple type", typeQualifiedName(td))
	}
	// Standalone simple-type validation has no schema context, so it applies the
	// default (Version10) lexical rules.
	vc := &validationContext{
		errorHandler: discardDiagnostics{},
	}

	return validateValue(ctx, value, nsMap, td, "", "", 0, vc)
}

// ValidateElement validates an element's content against this type definition.
// This is used by XSLT xsl:type validation where the element is constructed
// in the result tree and must conform to the given type.
func (td *typeDefinition) validateElement(ctx context.Context, elem *xdm.Element, schema *Schema) error {
	return td.validateElementAnnotated(ctx, elem, schema, nil)
}

// ValidateElementAnnotated validates an element's content against this type
// definition, and — when ann is non-nil — records PSVI type annotations for the
// element's descendant elements and attributes into *ann, keyed on the LIVE
// nodes of elem's subtree. The root element's own annotation is the caller's
// responsibility (it is the type named by the xsl:type/type attribute, not a
// content-model match). This is used by XSLT xsl:type validation so that later
// element(*, T) / schema-element() type tests see the schema types of the
// constructed subtree, not just the root.
func (td *typeDefinition) validateElementAnnotated(ctx context.Context, elem *xdm.Element, schema *Schema, ann *typeAnnotations) error {
	if td == nil {
		return errors.New("nil type definition")
	}

	collector := &validationErrors{}
	cfg := &instanceValidationOptions{}

	if ann != nil {
		if *ann == nil {
			*ann = make(typeAnnotations)
		}

		cfg.Annotations = ann
	}

	vc := newValidationContext(schema, cfg, "", collector, psviSizeHint{})

	err := vc.validateElementContent(ctx, elem, nil, td)
	if err == nil {
		return nil
	}

	if len(collector.errors) > 0 {
		var b strings.Builder
		for _, e := range collector.errors {
			b.WriteString(e)
		}

		return fmt.Errorf("%s", strings.TrimSpace(b.String()))
	}

	return err
}

func validateDocument(ctx context.Context, doc *xdm.Document, schema *Schema, cfg *instanceValidationOptions, handler diagnosticHandler) bool {
	if ctx.Err() != nil {
		return false
	}

	filename := doc.URL()
	if filename == "" {
		filename = "(string)"
	}

	valid := true

	// Initialize annotations map if requested.
	if cfg.Annotations != nil && *cfg.Annotations == nil {
		*cfg.Annotations = make(typeAnnotations)
	}
	// Initialize nilled elements map if requested.
	if cfg.NilledElements != nil && *cfg.NilledElements == nil {
		*cfg.NilledElements = make(nilledElements)
	}
	// Initialize is-id nodes map if requested.
	if cfg.IDNodes != nil && *cfg.IDNodes == nil {
		*cfg.IDNodes = make(idNodes)
	}

	root := doc.DocumentElement()
	if root == nil {
		return false
	}

	vc := newValidationContext(schema, cfg, filename, handler, countPSVINodes(doc))

	// Content-model validation. Each element child of the document node is a
	// validation root that must match a global element declaration, and
	// validating a root recurses through its whole subtree, so only the
	// document-level elements are visited here, in document order.
	for elem := range xdm.ChildElements(doc) {
		if ctx.Err() != nil {
			return false
		}

		if err := vc.validateRootElement(ctx, elem); err != nil {
			valid = false
		}
	}

	if ctx.Err() != nil {
		return false
	}

	// Identity constraints (xs:key, xs:keyref, xs:unique). This walk covers the
	// whole tree and always runs, so it is also the pass that reports a tree
	// cycle: ErrWalkCycle leaves the walk partial, and the document is not valid.
	// It visits each element occurrence of the tree entity substitution would
	// build (idcDocument), and nothing in the DTD.
	idc := &idcVisitor{vc: vc, valid: true}
	if err := vc.walkOccurrences(ctx, doc, idc); err != nil || !idc.valid {
		valid = false
	}

	if ctx.Err() != nil {
		return false
	}

	// Document-wide xs:ID / xs:IDREF / xs:IDREFS validation (cvc-id,
	// §3.3.4/§3.3.11). This is a VERSION-INDEPENDENT XSD rule — ID uniqueness and
	// IDREF referential integrity are enforced in both 1.0 and 1.1; only the
	// multiple-IDs-per-element relaxation (recordID) is 1.1-specific. A
	// fragment-validating caller (cfg.SkipDatatypeIntegrity) opts out because it
	// applies document-scope ID/IDREF integrity itself at the correct scope.
	if !cfg.SkipDatatypeIntegrity {
		if !vc.validateIDIDREF(ctx, doc) {
			valid = false
		}
	}

	// XSD 1.1 document-wide xs:ENTITY / xs:ENTITIES value-space
	// validation (cvc-id / §3.3.11). Gated to 1.1 so XSD 1.0 stays byte-identical
	// (helium validates these datatypes only lexically in 1.0), and skipped for a
	// fragment-validating caller (cfg.SkipDatatypeIntegrity). The walk checks only
	// nodes pass 1 assessed with an ENTITY-family type, so it is also skipped when
	// pass 1 assessed none (vc.entityTyped).
	if vc.version == Version11 && !cfg.SkipDatatypeIntegrity && vc.entityTyped {
		if !vc.validateEntities(ctx, doc) {
			valid = false
		}
	}

	// PSVI is-id observation. Independent of skipDatatypeIntegrity (it records a
	// per-node property, it does not enforce document integrity) and of version
	// (is-id is version-independent). Only runs when a collector was supplied.
	if cfg.IDNodes != nil {
		vc.collectIDNodes(ctx, doc, *cfg.IDNodes)
	}

	return valid
}

// idcVisitor is the occurrenceVisitor of validateDocument's identity-constraint
// pass.
type idcVisitor struct {
	vc    *validationContext
	valid bool
}

// visitOccurrence evaluates the identity constraints of the declaration that
// governs one element occurrence.
func (v *idcVisitor) visitOccurrence(ctx context.Context, occ elementOccurrence) {
	// Choose the declaration whose identity constraints apply to this element
	// instance. idcHostDecl uses the non-ref declaration recorded during pass-1
	// if one is present — even when it carries zero IDCs — because a local
	// element that merely shadows a same-named global must NOT inherit the
	// global's IDCs. lookupElemDecl finds only GLOBAL declarations, so IDCs on a
	// local element would otherwise be silently skipped. It falls back to the
	// global lookup only when no declaration was recorded OR the recorded one is
	// a ref: an <xs:element ref="g"> matches a ref declaration (IsRef) that does
	// NOT copy the global's IDCs (IDCs are a property of the referenced global
	// declaration), so for a ref the global lookup is the one that carries the
	// constraints.
	edecl := v.vc.idcHostDecl(occ.elem)
	if edecl != nil && len(edecl.IDCs) > 0 {
		if err := v.vc.validateIDConstraints(ctx, occ.elem, edecl); err != nil {
			v.valid = false
		}
	}
}

func (vc *validationContext) validateRootElement(ctx context.Context, elem *xdm.Element) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	local := elem.LocalName()
	ns := elem.URI()
	// Match on the element's full expanded name. An element with a non-empty
	// namespace must NOT fall back to an unqualified declaration that merely
	// shares the local name: cvc-elt requires the instance and declaration
	// expanded names to be identical (libxml2 rejects {urn:wrong}foo against a
	// no-namespace schema declaring {}foo).
	edecl, ok := vc.schema.elementDeclaration(local, ns)
	if !ok {
		// With no governing element declaration, a present xsi:type can still supply
		// the governing type definition. This is required for schemas that expose
		// only global types and rely on the instance root's xsi:type. If no resolvable
		// xsi:type is present, retain the strict no-root-declaration error.
		td, err := vc.resolveXsiType(ctx, elem, nil, false)
		if err != nil {
			return err
		}

		if td != nil {
			return vc.validateUndeclaredElementWithType(ctx, elem, td)
		}

		msg := "No matching global declaration available for the validation root."
		vc.reportValidityError(ctx, vc.filename, elem.Line(), local, msg)

		return errors.New("no matching global declaration")
	}

	// Keep edecl as the ACTUAL root declaration so its own Nillable flag is
	// honored by the nilled-element check. For a no-type substitution-group
	// member, the effective TYPE is inherited from the head (effectiveDeclType
	// walks the substitutionGroup chain), but the declaration — and thus the
	// nillable flag — stays the member's. This mirrors the particle paths.
	if edecl.Abstract {
		msg := msgAbstractElement
		vc.reportValidityError(ctx, vc.filename, elem.Line(), elemDisplayName(elem), msg)

		return errors.New("abstract element")
	}

	declType := effectiveDeclType(edecl, vc.schema)
	if declType == nil {
		return nil
	}

	if err := vc.rejectMissingTypeRef(ctx, elem, declType); err != nil {
		return err
	}

	// XSD 1.1 conditional type assignment: the alternatives may select a
	// different governing type. xsi:type (resolved next) still takes precedence.
	declType = vc.applyTypeAlternatives(ctx, elem, edecl, declType)

	td, err := vc.resolveXsiType(ctx, elem, declType, vc.hasTypeTable(edecl))
	if err != nil {
		return err
	}
	// Check block flags against xsi:type derivation. A blocked xsi:type is a
	// validity error (cvc-elt.4.3): fail, falling back to no
	// declared type — otherwise a blocked narrowing whose value is also valid under
	// the declared type (e.g. xsi:type="xs:int" / declared xs:integer with
	// block="restriction") would be wrongly accepted. This mirrors the per-child
	// match sites, which already treat a blocked xsi:type as a content error. The
	// blocked set unions the element declaration's block with the declared type's
	// {prohibited substitutions} (cvc-elt.4.3).
	if td != declType && typeDerivationBlocked(td, declType, edecl.Block) {
		msg := "The xsi:type definition is blocked by the element declaration."
		vc.reportValidityError(ctx, vc.filename, elem.Line(), elemDisplayName(elem), msg)

		return errors.New("blocked xsi:type")
	}

	if td != nil && td.Abstract {
		msg := msgAbstractType
		vc.reportValidityError(ctx, vc.filename, elem.Line(), elemDisplayName(elem), msg)

		return errors.New("abstract type")
	}

	// Annotate root element with its type and record its declaration.
	vc.annotateElement(ctx, elem, td, true)
	vc.recordElemDecl(elem, edecl)

	nilled, err := vc.checkXsiNil(ctx, elem, edecl)
	if err != nil {
		return err
	}

	if nilled {
		return vc.validateNilledElement(ctx, elem, edecl, td)
	}

	return vc.validateElementContent(ctx, elem, edecl, td)
}

func (vc *validationContext) validateUndeclaredElementWithType(ctx context.Context, elem *xdm.Element, td *typeDefinition) error {
	if td != nil && td.Abstract {
		vc.reportValidityError(ctx, vc.filename, elem.Line(), elemDisplayName(elem), msgAbstractType)
		return errors.New("abstract type")
	}

	vc.annotateElement(ctx, elem, td, true)

	if td == nil {
		return nil
	}

	if _, nilErr := vc.checkXsiNil(ctx, elem, nil); nilErr != nil {
		return nilErr
	}

	return vc.validateElementContent(ctx, elem, nil, td)
}

func (vc *validationContext) validateElementContent(ctx context.Context, elem *xdm.Element, edecl *elementDeclaration, td *typeDefinition) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	if err := vc.rejectMissingTypeRef(ctx, elem, td); err != nil {
		return err
	}

	// XSD 1.1: a governing type of xs:error (selected by conditional type
	// assignment, or referenced directly) has an empty value space, so any element
	// it governs is invalid. This is the single choke point for every type-selection
	// site (root and the per-child content-model matches).
	if vc.version == Version11 && isErrorType(td) {
		vc.reportValidityError(ctx, vc.filename, elem.Line(), elemDisplayName(elem),
			"The element is not valid: the conditional type assignment selected the type xs:error.")

		return errors.New("xs:error type selected")
	}

	// Validate attributes and annotate them.
	if err := vc.validateAttributes(ctx, elem, td); err != nil {
		return err
	}

	if err := vc.validateContentByType(ctx, elem, edecl, td); err != nil {
		return err
	}

	// XSD 1.1: xs:assert constraints are evaluated against the element once its
	// attributes and content have been validated. edecl carries the element's
	// default/fixed value so $value reflects the effective simple value for an
	// empty element.
	if vc.version == Version11 {
		return vc.checkAssertions(ctx, elem, edecl, td)
	}

	return nil
}

func (vc *validationContext) rejectMissingTypeRef(ctx context.Context, elem *xdm.Element, td *typeDefinition) error {
	qn, ok := missingTypeRef(td)
	if !ok {
		return nil
	}

	elemName := ""
	line := 0

	if elem != nil {
		elemName = elemDisplayName(elem)
		line = elem.Line()
	}

	vc.reportValidityError(ctx, vc.filename, line, elemName, missingTypeRefMessage(qn))

	return errors.New("unresolved type definition")
}

func missingTypeRefMessage(qn schemaQName) string {
	return fmt.Sprintf("The QName value '{%s}%s' does not resolve to a(n) type definition.", qn.NS, qn.Local)
}

// rejectNonWhitespaceText reports a validity error and returns a non-nil error
// if elem has any non-whitespace text or CDATA child, or an entity reference
// whose expansion holds such character data. It is used for element-only
// content types (including the XSD 1.1 synthesized empty+openContent type),
// where character content other than whitespace is not allowed.
func (vc *validationContext) rejectNonWhitespaceText(ctx context.Context, elem *xdm.Element) error {
	for child := range xdm.Children(elem) {
		var allSpace bool

		switch child.Type() {
		case xdm.TextNode, xdm.CDATASectionNode:
			// Use XSD/XML whitespace (space, tab, CR, LF) only: characters like
			// NBSP (U+00A0) are NOT ignorable in element-only content, so
			// strings.TrimSpace (which strips all Unicode space) must not be used.
			allSpace = xmlchar.IsAllSpace(xdm.DirectCharacterData(child))

		default:
			continue
		}

		if !allSpace {
			msg := "Character content other than whitespace is not allowed because the content type is 'element-only'."
			vc.reportValidityError(ctx, vc.filename, elem.Line(), elemDisplayName(elem), msg)

			return errors.New("text content in element-only type")
		}
	}

	return nil
}

// validateContentByType validates an element's content against its type's
// content-type (empty/simple/element-only/mixed). Attribute validation and the
// XSD 1.1 assertion check are handled by the caller (validateElementContent).
func (vc *validationContext) validateContentByType(ctx context.Context, elem *xdm.Element, edecl *elementDeclaration, td *typeDefinition) error {
	// Record the type whose content model is about to be matched so a wildcard
	// match inside it can consult this type's base chain for a same-named local
	// element declaration (dynamic EDC). Restored on exit so a nested element's
	// own content validation does not leak its type to the parent's match.
	prevEDC := vc.edcType

	vc.edcType = td
	defer func() { vc.edcType = prevEDC }()

	// cvc-elt.5.2.2: a FIXED value constraint on an element whose content type is
	// MIXED forbids element children (5.2.2.1) and requires the ·initial value·
	// (the concatenation of the element's direct character-data children, element
	// descendants removed) to equal the fixed value as a string (5.2.2.2.2). This
	// is a string comparison, not a typed value-space comparison. An empty element
	// (no element and no character children) is clause 5.1 — the fixed value is
	// assigned as the element's value — so it is left valid. Version-independent.
	if td.ContentType == contentTypeMixed && edecl != nil && edecl.Fixed != nil {
		if err := vc.validateMixedFixed(ctx, elem, edecl); err != nil {
			return err
		}
	}

	switch td.ContentType {
	case contentTypeEmpty:
		// XSD 1.1 §3.4.2.3.3: an empty explicit content type plus effective open
		// content (mode != none) becomes element-only with an empty particle plus
		// the open content, so extra wildcard-matched children are admitted.
		if vc.version == Version11 && td.OpenContent != nil {
			// The synthesized type is element-only, so non-whitespace character
			// content is not allowed even though extra wildcard-matched children are.
			if err := vc.rejectNonWhitespaceText(ctx, elem); err != nil {
				return err
			}

			mg := td.ContentModel
			if mg == nil {
				mg = &modelGroup{Compositor: compositorSequence, MinOccurs: 1, MaxOccurs: 1}
			}

			return vc.validateContentModelOpen(ctx, elem, mg, td.OpenContent)
		}

		return vc.validateEmptyContent(ctx, elem, false)
	case contentTypeSimple:
		return vc.validateSimpleContent(ctx, elem, edecl, td)
	case contentTypeElementOnly, contentTypeMixed:
		return vc.validateElementOrMixedContent(ctx, elem, td)
	}

	return nil
}

func (vc *validationContext) validateElementOrMixedContent(ctx context.Context, elem *xdm.Element, td *typeDefinition) error {
	// XSD 1.1: a genuinely-EMPTY element-only content type — an empty
	// <xs:sequence/>, an empty model group, or no model group at all — with no
	// effective open content has an "empty" content type per §3.4.2, so it must
	// reject ALL character content INCLUDING whitespace (cvc-complex-type.2.1),
	// not merely non-whitespace text. read_types.go classifies an empty
	// compositor as element-only with a non-nil empty model group, so the
	// emptiness is detected via modelGroupHasContent here, and never at
	// classification time. XSD 1.0 keeps the historical whitespace tolerance
	// (rejectNonWhitespaceText below), byte-identical.
	if td.ContentType == contentTypeElementOnly && vc.version == Version11 && td.OpenContent == nil &&
		(td.ContentModel == nil || !modelGroupHasContent(td.ContentModel)) {
		return vc.validateEmptyContent(ctx, elem, true)
	}
	// For element-only content, non-whitespace text children are not allowed.
	if td.ContentType == contentTypeElementOnly {
		if err := vc.rejectNonWhitespaceText(ctx, elem); err != nil {
			return err
		}
	}

	if td.ContentModel == nil {
		// XSD 1.1: effective open content on a type with NO declared model group
		// (e.g. a mixed or appliesToEmpty type that picked up a
		// <xs:defaultOpenContent>) turns the empty declared content into an empty
		// model plus the open content, so every child element must match the open
		// wildcard — it does NOT admit arbitrary children. Element-only text was
		// already rejected above; mixed text stays allowed (the open-content
		// matcher inspects child elements only).
		if vc.version == Version11 && td.OpenContent != nil {
			mg := &modelGroup{Compositor: compositorSequence, MinOccurs: 1, MaxOccurs: 1}
			return vc.validateContentModelOpen(ctx, elem, mg, td.OpenContent)
		}
		// No content model and no open content means anything goes (for mixed) or
		// empty (for element-only).
		if td.ContentType == contentTypeElementOnly {
			return vc.validateEmptyContent(ctx, elem, false)
		}
		// Mixed content with no model group (xs:anyType and similar lax/open
		// content) admits arbitrary child elements. Pass 2 IDC evaluation can
		// still reach descendants of this subtree, so each child must be
		// lax-annotated with its ACTUAL type (honoring xsi:type) and recursed
		// into — otherwise resolveFieldType falls back to declared types and
		// misses xsi:type overrides on descendants.
		return vc.annotateAnyTypeChildren(ctx, elem)
	}
	// XSD 1.1 open content admits extra wildcard-matched children beyond the
	// declared model (interleaved or as a suffix).
	if vc.version == Version11 && td.OpenContent != nil {
		return vc.validateContentModelOpen(ctx, elem, td.ContentModel, td.OpenContent)
	}

	return vc.validateContentModel(ctx, elem, td.ContentModel)
}

// validateMixedFixed enforces cvc-elt.5.2.2 for an element whose content type is
// MIXED and whose declaration carries a FIXED value constraint. The caller has
// already checked that edecl.Fixed is non-nil. A completely empty element (no
// element and no character children) is clause 5.1 and is left valid — the fixed
// value is simply assigned. Otherwise 5.2.2.1 forbids element children and
// 5.2.2.2.2 requires the initial value (direct character data) to equal the fixed
// value as a string.
func (vc *validationContext) validateMixedFixed(ctx context.Context, elem *xdm.Element, edecl *elementDeclaration) error {
	initial, hasChar, hasElem, invalid := mixedInitialValue(elem, *edecl.Fixed)
	// Fail closed: a cyclic entity graph makes the initial value indeterminate
	// and can never represent a valid fixed value.
	if invalid {
		msg := fmt.Sprintf("The element content could not be evaluated against the fixed value constraint '%s' (cyclic entity expansion).", *edecl.Fixed)
		vc.reportValidityError(ctx, vc.filename, elem.Line(), elemDisplayName(elem), msg)

		return errors.New("fixed value constraint")
	}
	// Clause 5.1: neither element nor character children — the fixed value is
	// assigned, so the element is valid. A present-but-empty character node
	// (hasChar true, initial "") is NOT clause-5.1 empty: it is character
	// content that must match the fixed value.
	if !hasElem && !hasChar {
		return nil
	}
	// Clause 5.2.2.1: a fixed value constraint forbids element children.
	if hasElem {
		msg := fmt.Sprintf("Element children are not allowed because the element declaration has a fixed value constraint '%s'.", *edecl.Fixed)
		vc.reportValidityError(ctx, vc.filename, elem.Line(), elemDisplayName(elem), msg)

		return errors.New("fixed value constraint")
	}
	// Clause 5.2.2.2.2: the initial value of a mixed-content element must equal
	// the fixed value (string comparison of the canonical lexical representation).
	if initial != *edecl.Fixed {
		msg := fmt.Sprintf("The element content '%s' does not match the fixed value constraint '%s'.", initial, *edecl.Fixed)
		vc.reportValidityError(ctx, vc.filename, elem.Line(), elemDisplayName(elem), msg)

		return errors.New("fixed value constraint")
	}

	return nil
}

// assessLaxElement performs XSD lax assessment of an element that matched a
// processContents="lax" wildcard (or is a child of an xs:anyType element) and has
// NO element declaration. Per XSD lax: if a governing type can be found — here via
// xsi:type — the element must be ·valid· against it and IS schema-assessed, so it
// is validated against that type and recorded with assessed=true (its
// xs:ID/xs:IDREF content then participates in the document-wide ID/IDREF pass).
// With no resolvable xsi:type the element is not assessed; only its subtree is
// walked to annotate deeper descendants for pass-2 IDC canonicalization.
//
// An undeclared element has no nillable declaration, so xsi:nil cannot make it
// nil: its content is ALWAYS validated against the governing type (a nilled
// element with non-empty content, or empty content the type forbids such as
// xs:int, is rejected; empty content a type permits stays valid). checkXsiNil
// still runs to surface a malformed xsi:nil boolean.
func (vc *validationContext) assessLaxElement(ctx context.Context, ce *xdm.Element) error {
	actual, hasType := vc.resolveXsiTypeQuiet(ce)
	if !hasType {
		return vc.annotateAnyTypeChildren(ctx, ce)
	}

	return vc.validateUndeclaredElementWithType(ctx, ce, actual)
}

// annotateAnyTypeChildren lax-validates the child elements of an xs:anyType (or
// other mixed, model-group-less) element. There is no content model to walk, so
// children are validated like elements matched by a lax wildcard: each child's
// global element declaration is consulted (skipped when absent), its xsi:type
// override is resolved, the resulting ACTUAL type is recorded via annotateElement,
// and validation recurses into the child. This populates actualElemType for every
// descendant that pass-2 IDC resolution can inspect, so xsi:type on descendants is
// honored during key canonicalization.
func (vc *validationContext) annotateAnyTypeChildren(ctx context.Context, elem *xdm.Element) error {
	var contentErr error

	for child := range xdm.Children(elem) {
		if child.Type() == xdm.ElementNode {
			ce, ok := xdm.AsNode[*xdm.Element](child)
			if !ok {
				continue
			}

			if err := vc.annotateAnyTypeChild(ctx, ce); err != nil {
				contentErr = err
			}
		}
	}

	return contentErr
}

// annotateAnyTypeChild lax-validates one child element ce of an xs:anyType
// element (see annotateAnyTypeChildren).
func (vc *validationContext) annotateAnyTypeChild(ctx context.Context, ce *xdm.Element) error {
	edecl := lookupElemDecl(ce, vc.schema)
	if edecl == nil {
		// Lax with no global declaration: assess the child against its xsi:type
		// (if resolvable), else recurse to annotate deeper descendants.
		return vc.assessLaxElement(ctx, ce)
	}
	// XSD 1.1 conditional type assignment applies to a global element reached
	// through xs:anyType too: select the alternative type BEFORE resolving
	// xsi:type (xsi:type still wins), mirroring the established order at the
	// explicit-particle/wildcard match sites.
	declType := effectiveDeclType(edecl, vc.schema)
	if err := vc.rejectMissingTypeRef(ctx, ce, declType); err != nil {
		return err
	}

	declType = vc.applyTypeAlternatives(ctx, ce, edecl, declType)

	td, xsiErr := vc.resolveXsiType(ctx, ce, declType, vc.hasTypeTable(edecl))
	if xsiErr != nil {
		return xsiErr
	}
	// A blocked xsi:type derivation is a validity error (cvc-elt.4.3), enforced
	// for a global element assessed through xs:anyType too. The blocked set unions
	// the element declaration's block with the declared type's block.
	if td != declType && declType != nil && typeDerivationBlocked(td, declType, edecl.Block) {
		vc.reportValidityError(ctx, vc.filename, ce.Line(), elemDisplayName(ce),
			"The xsi:type definition is blocked by the element declaration.")

		return errors.New("blocked xsi:type")
	}

	if td != nil && td.Abstract {
		msg := msgAbstractType
		vc.reportValidityError(ctx, vc.filename, ce.Line(), elemDisplayName(ce), msg)

		return errors.New("abstract type")
	}

	vc.annotateElement(ctx, ce, td, true)

	if td == nil {
		return nil
	}

	nilled, nilErr := vc.checkXsiNil(ctx, ce, edecl)
	if nilErr != nil {
		return nilErr
	}

	if nilled {
		return vc.validateNilledElement(ctx, ce, edecl, td)
	}

	return vc.validateElementContent(ctx, ce, edecl, td)
}

// annotateSkipChildren walks the subtree of an element matched by an
// `xs:any processContents="skip"` wildcard purely to RECORD actual types for
// pass-2 IDC field canonicalization. Skipped content is NOT schema-assessed, so
// this MUST NOT impose any validation errors and MUST NOT run any content-model
// validation: it only records, for every descendant that carries a resolvable
// xsi:type, the ACTUAL type that override denotes (via annotateElement), then
// recurses. A nested global IDC host's fields would otherwise be canonicalized
// with declared (or raw) types, missing xsi:type overrides on descendants — even
// LOCAL descendants with no global declaration — under the skipped wrapper.
//
// The matched element ITSELF is annotated too: a PARENT IDC that selects this
// skip-wildcard-matched element directly must see its xsi:type ACTUAL type, so an
// xsi:type-introduced field (e.g. an inline xs:integer attribute) is canonicalized
// in the actual type's value space, and never compared lexically.
func (vc *validationContext) annotateSkipChildren(ctx context.Context, elem *xdm.Element) {
	// Record this element as un-assessed skip content so a pass-2 IDC selector
	// does not pick it (an xs:key/xs:unique must not constrain unassessed nodes).
	if vc.skipContentNodes != nil {
		vc.skipContentNodes[elem] = struct{}{}
	}
	// Skipped content is NOT schema-assessed: annotate for pass-2 IDC
	// canonicalization only (assessed=false), so a skipped element carrying
	// xsi:type="xs:ID"/"xs:IDREF" is never picked up by the ID/IDREF pass.
	if actual, ok := vc.resolveXsiTypeQuiet(elem); ok {
		vc.annotateElement(ctx, elem, actual, false)
	}

	for child := range xdm.Children(elem) {
		if child.Type() == xdm.ElementNode {
			ce, ok := xdm.AsNode[*xdm.Element](child)
			if !ok {
				continue
			}

			vc.annotateSkipChild(ctx, ce)
		}
	}
}

// annotateSkipChild records the actual type of one child element ce of skipped
// content and walks its subtree (see annotateSkipChildren).
func (vc *validationContext) annotateSkipChild(ctx context.Context, ce *xdm.Element) {
	// Resolve xsi:type WITHOUT reporting: skipped content is not assessed, so
	// an unresolvable or non-derived xsi:type must not raise a validity error.
	// Only an xsi:type override contributes an actual type distinct from what
	// pass-2 can already derive from the content model, so record only that
	// (assessed=false — skipped content is not schema-assessed).
	if actual, ok := vc.resolveXsiTypeQuiet(ce); ok {
		vc.annotateElement(ctx, ce, actual, false)
	}

	vc.annotateSkipChildren(ctx, ce)
}

func (vc *validationContext) validateSimpleContent(ctx context.Context, elem *xdm.Element, edecl *elementDeclaration, td *typeDefinition) error {
	// Simple content types must not have child elements, including the elements
	// of an entity reference's expansion.
	for child := range xdm.Children(elem) {
		switch child.Type() {
		case xdm.ElementNode:

		default:
			continue
		}

		vc.reportValidityError(ctx, vc.filename, elem.Line(), elem.LocalName(),
			"Element content is not allowed, because the content type is a simple type definition.")

		return errors.New("element content not allowed")
	}

	value := xdm.DirectCharacterData(elem)
	isEmpty := value == ""

	// The element's in-scope namespaces, built only if a value check reads them.
	nsc := elemNSContext{elem: elem}

	// Effective value: substitute default/fixed for empty elements.
	effectiveValue := value

	if isEmpty && edecl != nil {
		if edecl.Fixed != nil {
			effectiveValue = *edecl.Fixed
		} else if edecl.Default != nil {
			effectiveValue = *edecl.Default
		}
	}

	// Record the effective default/fixed value of an EMPTY element so an xs:assert on
	// an ANCESTOR atomizes data(thisElement) as the schema-normalized default rather
	// than "" (isolatedAssertTree materializes it onto the copy). A QName/NOTATION
	// default's prefix resolves in the DECLARATION's namespace context (effectiveValueNS).
	if isEmpty && effectiveValue != "" && vc.assertEffectiveValues != nil {
		ns := effectiveValueNS(elem, edecl, true)
		contentTD := effectiveContentSimpleType(td)
		vc.assertEffectiveValues[elem] = assertEffectiveValue{
			value: effectiveValue,
			ns:    ns,
			td:    contentTD,
			qname: vc.valueHasQNameNotationCarrier(ctx, contentTD, effectiveValue, ns),
		}
	}

	// Fixed value mismatch check (only when element has actual content).
	// Compare in the *declared* type's value space (applying its whitespace
	// facet), and never through an unconditional TrimSpace, so value-equal lexical
	// variants are accepted and significant whitespace stays significant. The
	// fixed-value constraint is defined by the element declaration's own type,
	// not by an xsi:type actual type that may derive a different whiteSpace
	// facet — content is still validated against the actual td below, but the
	// fixed comparison must use edecl.Type so e.g. a declared xs:string
	// fixed="abc " keeps its trailing space even when xsi:type collapses.
	if !isEmpty && edecl != nil && edecl.Fixed != nil {
		fixedType := edecl.Type
		if fixedType == nil {
			fixedType = td
		}
		// In XSD 1.1 fixedValueMatches itself narrows a simpleContent type to its
		// effective content simple type, so the raw declared type is passed here.
		if !fixedValueMatchesForInstance(ctx, value, *edecl.Fixed, fixedType, nsc.forType(vc, fixedType), edecl.FixedNS, vc.schema, vc.version, vc.allowXSD10LegacyGMonthInstance) {
			msg := fmt.Sprintf("The element content '%s' does not match the fixed value constraint '%s'.", value, *edecl.Fixed)
			vc.reportValidityError(ctx, vc.filename, elem.Line(), vc.displayName(elem), msg)

			return errors.New("fixed value constraint")
		}
	}

	// XSD 1.1: validate the text against the EFFECTIVE content simple type, composed
	// across the whole simpleContent derivation chain (effectiveContentSimpleType):
	// a base type's facets/assertions are enforced (e.g. an extension of a named
	// faceted type), and a narrowed content type is inherited through derived
	// simpleContent types (e.g. a restriction's enumeration survives a further
	// restriction or extension). A QName/NOTATION value substituted from the
	// declaration's fixed/default (empty element) resolves its prefix against the
	// DECLARATION's namespace context, not the instance's. XSD 1.0 keeps the original
	// gating and instance-context resolution, byte-identical.
	if vc.version == Version11 {
		valueNS := declValueNS(edecl, isEmpty)
		if valueNS == nil {
			valueNS = nsc.forType(vc, td)
		}

		return vc.validateSimpleContentValue(ctx, effectiveValue, valueNS, td, vc.displayName(elem), elem.Line())
	}

	// XSD 1.0: validate the text value against the type. simpleContentNeedsValidation
	// reports whether td constrains the value — a list/union variety, a non-string
	// builtin, or a facet ANYWHERE along the base chain — so a simpleContent EXTENSION
	// of a named faceted simple type (whose facets live on the base, not on td itself)
	// still enforces the base type's minLength/maxLength/etc.
	ns := nsc.forType(vc, td)
	if td != nil && simpleContentNeedsValidation(td) {
		if err := validateValue(ctx, effectiveValue, ns, td, vc.displayName(elem), vc.filename, elem.Line(), vc); err != nil {
			return err
		}
	}
	// A simpleContent RESTRICTION keeps its narrowing (direct facets or a nested
	// <xs:simpleType>) on ContentSimpleType, which the base-chain walk above never
	// reads. Check the value against the full narrowed content type as well, so
	// e.g. a minInclusive added by a restriction rejects a smaller value. The
	// check runs after the one above so a value that already failed keeps its
	// earlier diagnostic.
	if hasSimpleContentNarrowing(td) {
		return vc.validateSimpleContentValue(ctx, effectiveValue, ns, td, vc.displayName(elem), elem.Line())
	}

	return nil
}

// hasSimpleContentNarrowing reports whether td, or any simpleContent complex
// type in its base chain, is a simpleContent restriction that narrows its
// content type (TypeDef.ContentSimpleType is set).
func hasSimpleContentNarrowing(td *typeDefinition) bool {
	visited := make(map[*typeDefinition]struct{})
	for cur := td; cur != nil && cur.IsSimpleContent; cur = cur.BaseType {
		if _, seen := visited[cur]; seen {
			return false
		}

		visited[cur] = struct{}{}
		if cur.ContentSimpleType != nil {
			return true
		}
	}

	return false
}

// validateSimpleContentValue validates a value against a simpleContent (or plain
// simple) type's FULL effective constraint set: the composed effective content
// simple type (effectiveContentSimpleType) PLUS every inherited base content type
// reached through a nested <xs:simpleType> restriction (validateNestedSimpleContentBases).
// It is the single source of truth shared by the runtime simpleContent check
// (validateSimpleContent) and the compile-time element default/fixed check
// (checkElementDeclConstraints), so a default validated at compile time enforces
// exactly the same constraints the instance value does. displayName/line are used
// only for diagnostics (the schema error is emitted by the caller, so a suppressed
// validationContext drops the inner reports).
func (vc *validationContext) validateSimpleContentValue(ctx context.Context, value string, ns map[string]string, td *typeDefinition, displayName string, line int) error {
	effTD := effectiveContentSimpleType(td)
	if simpleContentNeedsValidation(effTD) {
		if err := validateValue(ctx, value, ns, effTD, displayName, vc.filename, line, vc); err != nil {
			return err
		}
	}

	return vc.validateNestedSimpleContentBases(ctx, value, ns, td, effTD, displayName, line)
}

func (vc *validationContext) validateNestedSimpleContentBases(ctx context.Context, value string, ns map[string]string, td, effTD *typeDefinition, displayName string, line int) error {
	visited := make(map[*typeDefinition]struct{})
	for cur := td; cur != nil && cur.IsSimpleContent; cur = cur.BaseType {
		if _, seen := visited[cur]; seen {
			return nil
		}

		visited[cur] = struct{}{}
		// A nested <xs:simpleType> restriction (or a nested type narrowed further by
		// sibling facets) restricts the base content type per XSD §3.4.2.2; it does
		// not REPLACE it. effectiveContentSimpleType returns such an inline type with
		// its own declared base chain, so any ancestor complex type's inherited content
		// facets would otherwise be bypassed after a further derivation hop. Validate
		// each such ancestor base content type as well so both sets apply. The
		// facet-only synthetic case (ContentSimpleType.BaseType == cur) is already
		// re-based onto the effective base content by effectiveContentSimpleType, so
		// it is excluded here to avoid redundant work.
		if cur.ContentSimpleType == nil || cur.ContentSimpleType.BaseType == cur {
			continue
		}

		baseContent := effectiveContentSimpleType(cur.BaseType)
		if baseContent == effTD || !simpleContentNeedsValidation(baseContent) {
			continue
		}

		if err := validateValue(ctx, value, ns, baseContent, displayName, vc.filename, line, vc); err != nil {
			return err
		}
	}

	return nil
}

// effectiveValueNS returns the namespace context for resolving a QName/NOTATION
// in a simpleContent element's effective value. A non-empty element's content is
// the instance's own text, resolved against the instance's in-scope namespaces.
// An EMPTY element's value is substituted from the declaration's fixed/default,
// which was authored in the schema, so its prefixes resolve against the
// DECLARATION's namespace context (FixedNS/DefaultNS).
func effectiveValueNS(elem *xdm.Element, edecl *elementDeclaration, isEmpty bool) map[string]string {
	if ns := declValueNS(edecl, isEmpty); ns != nil {
		return ns
	}

	return xdm.LexicalNamespaceBindings(elem)
}

// declValueNS returns the declaration's namespace context that effectiveValueNS
// resolves an EMPTY element's substituted fixed/default value against, or nil
// when the value is the instance's own text (resolved against the element's
// in-scope namespaces).
func declValueNS(edecl *elementDeclaration, isEmpty bool) map[string]string {
	if !isEmpty || edecl == nil {
		return nil
	}

	if edecl.Fixed != nil && edecl.FixedNS != nil {
		return edecl.FixedNS
	}

	if edecl.Default != nil && edecl.DefaultNS != nil {
		return edecl.DefaultNS
	}

	return nil
}

// effectiveContentSimpleType returns the simple type that constrains the text
// content of a simpleContent complex type, composed across the WHOLE simpleContent
// derivation chain. It recurses through simpleContent complex types (IsSimpleContent)
// and stops at the underlying simpleType/builtin, which IS its own content type:
//
//   - extension / restriction with no own narrowing: content = base content;
//   - restriction with a nested <xs:simpleType>: that simpleType (carries its base
//     and facets);
//   - restriction with direct facets (a synthetic type whose BaseType is the owning
//     complex type): a fresh restriction of the base's EFFECTIVE content type with
//     those facets, so an ancestor's facets compose with the derived ones.
//
// A visited set guards against a cyclic base chain (an invalid schema reported by
// the circular-type check) without bounding the depth, so EVERY finite acyclic
// chain — however deep — is walked fully and a narrowing facet far down the chain
// is never silently skipped.
func effectiveContentSimpleType(td *typeDefinition) *typeDefinition {
	return effectiveContentSimpleTypeRec(td, make(map[*typeDefinition]struct{}))
}

func effectiveContentSimpleTypeRec(td *typeDefinition, visited map[*typeDefinition]struct{}) *typeDefinition {
	if td == nil || !td.IsSimpleContent {
		return td
	}

	if _, seen := visited[td]; seen {
		return td // cyclic base chain; the circular-type check reports the error
	}

	visited[td] = struct{}{}
	base := effectiveContentSimpleTypeRec(td.BaseType, visited)

	cst := td.ContentSimpleType
	if cst == nil {
		return base
	}

	if cst.BaseType == td {
		// Synthetic facet-only restriction: re-base on the effective base content
		// type so the ancestor's facets are still applied alongside these.
		return &typeDefinition{
			ContentType: contentTypeSimple,
			Derivation:  derivationRestriction,
			Facets:      cst.Facets,
			BaseType:    base,
		}
	}
	// Nested <xs:simpleType>: it already carries its own base and facets.
	return cst
}

// simpleContentNeedsValidation reports whether the effective content simple type
// constrains its value (so validateValue must run): a list/union variety, a
// non-string builtin base, or any facet/assertion anywhere along its base chain.
func simpleContentNeedsValidation(td *typeDefinition) bool {
	if td == nil {
		return false
	}

	switch resolveVariety(td) {
	case typeVarietyList, typeVarietyUnion:
		return true
	}

	if bl := builtinBaseLocal(td); bl != "" && bl != lexicon.TypeString && bl != lexicon.TypeAnySimpleType {
		return true
	}

	for cur := range baseChain(td) {
		if cur.Facets != nil {
			return true
		}
	}

	return false
}

// validateEmptyContent validates an element whose content type permits no child
// elements. When strict is true (an XSD 1.1 "empty" content type, e.g. a
// genuinely-empty <xs:sequence/> with no effective open content), ALL character
// content is rejected including whitespace (cvc-complex-type.2.1). When strict
// is false (a simple/empty content type, or the historical XSD 1.0 behavior),
// whitespace-only character content is tolerated.
func (vc *validationContext) validateEmptyContent(ctx context.Context, elem *xdm.Element, strict bool) error {
	for child := range xdm.Children(elem) {
		switch child.Type() {
		case xdm.ElementNode:
			ce, ok := xdm.AsNode[*xdm.Element](child)
			if !ok {
				continue
			}

			vc.reportValidityError(ctx, vc.filename, ce.Line(), ce.LocalName(), "This element is not expected.")

			return errors.New("not expected")
		case xdm.TextNode, xdm.CDATASectionNode:
			if strict {
				vc.reportValidityError(ctx, vc.filename, elem.Line(), elem.LocalName(), "Character content is not allowed, because the content type is empty.")
				return errors.New("not expected")
			}

			if !xmlchar.IsAllSpace(xdm.DirectCharacterData(child)) {
				vc.reportValidityError(ctx, vc.filename, elem.Line(), elem.LocalName(), "Character content is not allowed, because the type definition is simple.")
				return errors.New("not expected")
			}
		}
	}

	return nil
}

func (vc *validationContext) validateContentModel(ctx context.Context, elem *xdm.Element, mg *modelGroup) error {
	children := vc.collectChildElements(elem)
	return vc.validateContentModelTop(ctx, elem, mg, children)
}

type childElem struct {
	elem        *xdm.Element
	name        string // local name (for matching)
	ns          string // namespace URI (for matching)
	displayName string // namespace-qualified name (for error messages)
	// refLine is non-zero for an element reached through an entity reference:
	// the line of the outermost reference (see expansionLine).
	refLine int
}

// reportLine returns the line diagnostics about the child report.
func (c childElem) reportLine() int {
	if c.refLine != 0 {
		return c.refLine
	}

	return c.elem.Line()
}

// collectChildElements collects the expanded XML tree's element children in
// document order. The counting pass sizes the result before allocation.
func (vc *validationContext) collectChildElements(elem *xdm.Element) []childElem {
	n := 0

	for child := range xdm.Children(elem) {
		if child.Type() == xdm.ElementNode {
			n++
		}
	}

	if n == 0 {
		return nil
	}

	children := make([]childElem, 0, n)

	for child := range xdm.Children(elem) {
		if child.Type() == xdm.ElementNode {
			ce, ok := xdm.AsNode[*xdm.Element](child)
			if !ok {
				continue
			}

			children = append(children, childElem{elem: ce, name: ce.LocalName(), ns: ce.URI(), displayName: vc.displayName(ce)})
		}
	}

	return children
}

// isSpecialAttr reports whether an attribute is always permitted regardless of
// the type's attribute declarations. In XSD 1.1 the XML-namespace
// attributes (xml:lang/space/base/id) are NOT implicitly allowed: they are
// subject to ordinary attribute-use and wildcard matching, so a wildcard's
// @notQName can legitimately exclude e.g. xml:space. Only xmlns and the four xsi:
// processor attributes remain unconditionally special. In 1.0 the historical
// lenient behavior (XML namespace always allowed) is preserved.
//
// Only xsi:type, xsi:nil, xsi:schemaLocation and xsi:noNamespaceSchemaLocation
// are exempt (cvc-complex-type clause 3 in 1.0 §3.4.4, clause 2 in 1.1
// §3.4.4.2). Any other attribute in the xsi namespace (e.g. xsi:bogus) is an
// ordinary attribute: it must be admitted by an attribute wildcard or it is not
// allowed.
func (vc *validationContext) isSpecialAttr(a *xdm.Attribute) bool {
	p := a.Prefix()
	if p == lexicon.PrefixXMLNS || (p == "" && a.LocalName() == lexicon.PrefixXMLNS) {
		return true
	}

	if a.URI() == lexicon.NamespaceXSI {
		return isKnownXsiProcessorAttr(a.LocalName())
	}

	if vc.version != Version11 && a.URI() == lexicon.NamespaceXML {
		return true
	}

	return false
}

func elemDisplayName(elem *xdm.Element) string {
	if elem.URI() != "" {
		return xdm.ClarkName(elem.URI(), elem.LocalName())
	}

	return elem.LocalName()
}

// displayName returns elemDisplayName(elem), interning the namespaced form per
// expanded name for the run so an element name is formatted once, not once per
// element or attribute.
func (vc *validationContext) displayName(elem *xdm.Element) string {
	uri := elem.URI()
	if uri == "" {
		return elem.LocalName()
	}

	key := schemaQName{Local: elem.LocalName(), NS: uri}
	if name, ok := vc.displayNames[key]; ok {
		return name
	}

	if vc.displayNames == nil {
		vc.displayNames = make(map[schemaQName]string)
	}

	name := xdm.ClarkName(uri, key.Local)
	vc.displayNames[key] = name

	return name
}

// silentContext returns the run's sub-context that validates a value without
// reporting diagnostics (a NilErrorHandler), for callers that report the
// failure themselves. It shares the run's simpleTypeInfo memo. The sub-context
// is created once per run; allowXSD10LegacyGMonthInstance is copied from vc on
// every call because list and union validation change it on the context they
// run with.
func (vc *validationContext) silentContext() *validationContext {
	if vc.silent == nil {
		vc.silent = &validationContext{
			schema:       vc.schema,
			version:      vc.version,
			errorHandler: discardDiagnostics{},
			typeInfo:     vc.typeInfo,
		}
	}

	vc.silent.allowXSD10LegacyGMonthInstance = vc.allowXSD10LegacyGMonthInstance

	return vc.silent
}

// valueConsultsNS reports whether validating a value of td can read the
// in-scope namespace map, from the run's simpleTypeInfo memo when vc has one.
func (vc *validationContext) valueConsultsNS(td *typeDefinition) bool {
	if info := vc.simpleTypeInfo(td); info != nil {
		return info.consultsNS
	}

	return typeConsultsNS(td, vc.version)
}

// elemNSContext builds an element's lexical namespace map
// on first use and keeps it for the rest of one validateAttributes or
// validateSimpleContent call, so the map is built at most once per element and
// only when a value's type reads it. It is never kept across elements, and
// validateAttributes reads it only in its present-attribute loop, which changes
// no namespace declaration: the XSD 1.1 default-attribute namespace fixup runs
// after that loop.
type elemNSContext struct {
	elem  *xdm.Element
	m     map[string]string
	built bool
}

func (h *elemNSContext) get() map[string]string {
	if !h.built {
		h.m = xdm.LexicalNamespaceBindings(h.elem)
		h.built = true
	}

	return h.m
}

// forType returns the in-scope namespace map when validating or comparing a
// value of td can read it, and nil otherwise. A nil td (an untyped value,
// compared as a raw string) never reads it.
func (h *elemNSContext) forType(vc *validationContext, td *typeDefinition) map[string]string {
	if td == nil || !vc.valueConsultsNS(td) {
		return nil
	}

	return h.get()
}

// attrUseIndex is validateAttributes' lookup table for one complex type's
// {attribute uses}. It depends only on td.Attributes, which the compiled schema
// never changes, so it is built once per type per run (attrUseIndexFor). The
// zero value is the index of a type that declares no attribute uses.
type attrUseIndex struct {
	// byName maps every QName declared in td.Attributes to its entry.
	byName map[schemaQName]attrUseEntry
	// slots[i] is the present-set slot of td.Attributes[i]'s QName.
	slots []int
	// nslots is the number of distinct declared QNames.
	nslots int
}

// attrUseEntry is the resolved attribute use for one declared QName. use is the
// last non-prohibited use of the QName, or nil when every use of it is
// prohibited; prohibited is true only in that second case, since a
// non-prohibited use of the same QName always wins over a prohibition.
type attrUseEntry struct {
	use        *attributeUse
	prohibited bool
	slot       int
}

// attrUseIndexFor returns td's attrUseIndex, building it on first use in the
// run. A type with no attribute uses (xs:anyType, a wildcard-only type) gets the
// zero index without touching the memo.
func (vc *validationContext) attrUseIndexFor(td *typeDefinition) attrUseIndex {
	if len(td.Attributes) == 0 {
		return attrUseIndex{}
	}

	if idx, ok := vc.attrIndex[td]; ok {
		return idx
	}

	idx := attrUseIndex{
		byName: make(map[schemaQName]attrUseEntry, len(td.Attributes)),
		slots:  make([]int, len(td.Attributes)),
	}
	for i, au := range td.Attributes {
		ent, seen := idx.byName[au.Name]
		if !seen {
			ent.slot = idx.nslots
			idx.nslots++
		}

		idx.slots[i] = ent.slot
		switch {
		case !au.Prohibited:
			ent.use = au
			ent.prohibited = false
		case ent.use == nil:
			ent.prohibited = true
		}

		idx.byName[au.Name] = ent
	}

	if vc.attrIndex == nil {
		vc.attrIndex = make(map[*typeDefinition]attrUseIndex)
	}

	vc.attrIndex[td] = idx

	return idx
}

// attrPresentInline is the number of declared attribute QNames whose present
// flags validateAttributes keeps in a stack array; a type declaring more uses a
// heap slice.
const attrPresentInline = 32

func attrDisplayName(a *xdm.Attribute) string {
	uri := a.URI()
	if uri != "" {
		return xdm.ClarkName(uri, a.LocalName())
	}

	return a.LocalName()
}

// isKnownXsiProcessorAttr reports whether local is one of the FOUR processor
// attributes that actually exist in the XSI namespace (xsi:type, xsi:nil,
// xsi:schemaLocation, xsi:noNamespaceSchemaLocation). The XSI namespace is
// reserved to exactly these; any other xsi:-namespace local name (e.g.
// xsi:foo) is not a real attribute and must NOT receive the declared-xsi
// special handling.
func isKnownXsiProcessorAttr(local string) bool {
	switch local {
	case attrType, attrNil, attrSchemaLocation, attrNoNSSchemaLocation:
		return true
	}

	return false
}

// xsiProcessorAttrBuiltinType returns the built-in SCALAR type a declared xsi:
// processor-attribute reference is associated with, so its fixed/default value
// is validated against (and compared in) that type's value space (xsi:type→
// xs:QName, xsi:nil→xs:boolean, xsi:noNamespaceSchemaLocation→xs:anyURI). It
// returns ("", false) for xsi:schemaLocation, whose type is a LIST of xs:anyURI
// with no scalar built-in equivalent — its value/even-pair validity is handled
// directly by validateDeclaredXsiAttrValue instead.
func xsiProcessorAttrBuiltinType(local string) (schemaQName, bool) {
	switch local {
	case attrType:
		return schemaQName{Local: lexicon.TypeQName, NS: lexicon.NamespaceXSD}, true
	case attrNil:
		return schemaQName{Local: lexicon.TypeBoolean, NS: lexicon.NamespaceXSD}, true
	case attrNoNSSchemaLocation:
		return schemaQName{Local: lexicon.TypeAnyURI, NS: lexicon.NamespaceXSD}, true
	}

	return schemaQName{}, false
}

// xmlNamespaceAttrType returns the built-in *TypeDef that governs a declared
// XML-namespace attribute use (a ref to xml:base/xml:lang/xml:space/xml:id),
// per the standard xml: namespace schema (http://www.w3.org/2001/xml.xsd), or
// nil when local is not one of them. These attributes are implicitly available
// and never appear as user-declared global attributes, so a ref to one resolves
// to no global; associating the type lets a DECLARED xml: use validate its
// instance value (validateAttributes' declaredXML path) instead of skipping the
// value check. The mappings: xml:base→xs:anyURI, xml:id→xs:ID, xml:space→a
// restriction of xs:NCName enumerated {default, preserve}, xml:lang→a union of
// xs:language and the empty string.
func xmlNamespaceAttrType(local string, s *Schema) *typeDefinition {
	builtin := func(name string) *typeDefinition {
		td, _ := s.typeDeclaration(name, lexicon.NamespaceXSD)
		return td
	}

	if !isKnownXMLNamespaceAttr(local) {
		return nil
	}

	switch local {
	case lexicon.AttrBase:
		return builtin(lexicon.TypeAnyURI)
	case lexicon.AttrID:
		return builtin(lexicon.TypeID)
	case lexicon.AttrSpace:
		base := builtin(lexicon.TypeNCName)
		if base == nil {
			return nil
		}

		return &typeDefinition{
			Name:        schemaQName{Local: lexicon.AttrSpace, NS: lexicon.NamespaceXML},
			ContentType: contentTypeSimple,
			BaseType:    base,
			Facets:      &facetSet{Enumeration: []string{"default", "preserve"}},
		}
	case lexicon.AttrLang:
		lang := builtin(lexicon.TypeLanguage)

		str := builtin(lexicon.TypeString)
		if lang == nil || str == nil {
			return nil
		}
		// xml.xsd defines xml:lang as a union of xs:language and a one-value
		// enumeration of the empty string (an empty xml:lang is legal).
		emptyMember := &typeDefinition{
			Name:        schemaQName{Local: "langEmpty", NS: lexicon.NamespaceXML},
			ContentType: contentTypeSimple,
			BaseType:    str,
			Facets:      &facetSet{Enumeration: []string{""}},
		}

		return &typeDefinition{
			Name:        schemaQName{Local: lexicon.AttrLang, NS: lexicon.NamespaceXML},
			ContentType: contentTypeSimple,
			Variety:     typeVarietyUnion,
			MemberTypes: []*typeDefinition{lang, emptyMember},
		}
	}

	return nil
}

func isKnownXMLNamespaceAttr(local string) bool {
	switch local {
	case lexicon.AttrBase, lexicon.AttrID, lexicon.AttrLang, lexicon.AttrSpace:
		return true
	}

	return false
}

// xsiSchemaLocationTokens collapses a value in XSD whitespace and splits it on
// XSD list whitespace ONLY (space/tab/CR/LF via lexical.XSDFields — NBSP and
// other Unicode whitespace are NOT separators), yielding the
// xsi:schemaLocation token list (its value space is a list of xs:anyURI).
func xsiSchemaLocationTokens(val string) []string {
	return lexical.XSDFields(lexical.NormalizeWhiteSpace(val, lexical.WhiteSpaceCollapse))
}

// validateXsiSchemaLocationValue validates a value against xsi:schemaLocation's
// value space: a NON-empty, EVEN-length list of (namespace, location)
// xs:anyURI pairs. An odd count, an empty value, or a non-anyURI token is an
// error. Used for both a present instance value and a fixed/default LITERAL.
func validateXsiSchemaLocationValue(val string, version Version) error {
	toks := xsiSchemaLocationTokens(val)
	if len(toks) == 0 || len(toks)%2 != 0 {
		return errors.New("xsi:schemaLocation must be a non-empty list of anyURI pairs")
	}

	for _, t := range toks {
		if err := validateBuiltinValue(t, lexicon.TypeAnyURI, version); err != nil {
			return err
		}
	}

	return nil
}

// xsiSchemaLocationValueEqual reports whether two xsi:schemaLocation values are
// equal in VALUE space — equal token lists after XSD whitespace collapse and
// XSD-whitespace tokenization — so leading/trailing/internal run-length
// whitespace differences (e.g. " urn:a   loc.xsd " vs "urn:a loc.xsd") do not
// matter, while raw string equality would false-reject.
func xsiSchemaLocationValueEqual(a, b string) bool {
	return slices.Equal(xsiSchemaLocationTokens(a), xsiSchemaLocationTokens(b))
}

// isDeclaredXsiSchemaLocationUse reports whether au is a declared xsi:schemaLocation
// attribute use (the only one of the four xsi: processor attributes whose
// value space is a list with no scalar built-in type, so its fixed/default is
// handled by the list helpers above, and by no built-in TypeDef).
func isDeclaredXsiSchemaLocationUse(au *attributeUse, version Version) bool {
	return version == Version11 && au.Name.NS == lexicon.NamespaceXSI && au.Name.Local == attrSchemaLocation
}

// validateDeclaredXsiAttrValue validates a PRESENT xsi: processor attribute
// whose use is EXPLICITLY declared (XSD 1.1 `ref="xsi:*"`) against the fixed
// built-in type that attribute is defined with. `ref="xsi:type"` does not
// resolve to a typed global attribute use, so the ordinary attribute-use value
// check sees no type; this supplies each xsi attribute's built-in type so an
// empty/malformed value — xsi:type="" or a malformed/unbound QName, a
// non-boolean xsi:nil, a non-anyURI location — is a validation error rather
// than a silently-satisfied (present) use. Only the four real xsi: processor
// attributes are recognized (the caller gates on isKnownXsiProcessorAttr).
// Returns nil when the value is valid.
func (vc *validationContext) validateDeclaredXsiAttrValue(a *xdm.Attribute, elem *xdm.Element) error {
	val := a.Value()
	switch a.LocalName() {
	case attrType:
		// xs:QName (whiteSpace=collapse): lexically valid and, when prefixed, the
		// prefix must be bound in scope (a non-empty, namespace-resolvable QName).
		q := lexical.NormalizeWhiteSpace(val, lexical.WhiteSpaceCollapse)
		if err := validateQName(q); err != nil {
			return err
		}

		if prefix, _, ok := strings.Cut(q, ":"); ok && lookupNS(elem, prefix) == "" {
			return fmt.Errorf("unbound xsi:type QName prefix %q", prefix)
		}

		return nil
	case attrNil:
		return validateBuiltinValue(lexical.NormalizeWhiteSpace(val, lexical.WhiteSpaceCollapse), lexicon.TypeBoolean, vc.version)
	case attrSchemaLocation:
		return validateXsiSchemaLocationValue(val, vc.version)
	case attrNoNSSchemaLocation:
		return validateBuiltinValue(lexical.NormalizeWhiteSpace(val, lexical.WhiteSpaceCollapse), lexicon.TypeAnyURI, vc.version)
	}

	return nil
}

func (vc *validationContext) validateAttributes(ctx context.Context, elem *xdm.Element, td *typeDefinition) error {
	var hasErr bool

	if len(td.Attributes) == 0 && td.AnyAttribute == nil {
		// No attribute declarations — check that instance has no attributes
		// (except the xsi: processor attributes and xmlns, which are always allowed).
		for _, a := range elem.Attributes() {
			if vc.isSpecialAttr(a) {
				continue
			}

			ad := attrDisplayName(a)
			msg := fmt.Sprintf("The attribute '%s' is not allowed.", ad)
			vc.reportValidityErrorAttr(ctx, vc.filename, elem.Line(), vc.displayName(elem), ad, msg)

			hasErr = true
		}

		if hasErr {
			return errors.New("attribute not allowed")
		}

		return nil
	}

	// Resolve the declared attribute uses. A prohibited attribute use does not
	// contribute an allowed attribute; instead its QName is recorded so an
	// instance attribute carrying it is rejected before wildcard matching. A
	// non-prohibited use of the same QName always wins (it removes any
	// prohibition recorded for that QName).
	idx := vc.attrUseIndexFor(td)

	// present flags each declared QName carried by a (non-special) instance
	// attribute, by slot, for the required-check and default-insertion loops.
	// Both look up declared names only, so an undeclared attribute needs no flag.
	var (
		presentInline [attrPresentInline]bool
		present       []bool
	)
	if idx.nslots <= attrPresentInline {
		present = presentInline[:idx.nslots]
	} else {
		present = make([]bool, idx.nslots)
	}

	// The element's in-scope namespaces, built only if a value check reads them.
	nsc := elemNSContext{elem: elem}

	// Check for unknown attributes and fixed value constraints.
	for _, a := range elem.Attributes() {
		if vc.validatePresentAttribute(ctx, elem, a, td.AnyAttribute, idx, present, &nsc) {
			hasErr = true
		}
	}

	// Check for required attributes.
	for i, au := range td.Attributes {
		if !au.Required {
			continue
		}

		if !present[idx.slots[i]] {
			msg := fmt.Sprintf("The attribute '%s' is required but missing.", au.Name.Local)
			vc.reportValidityError(ctx, vc.filename, elem.Line(), vc.displayName(elem), msg)

			hasErr = true
		}
	}

	vc.insertAttributeDefaults(ctx, elem, td.Attributes, idx.slots, present)

	if hasErr {
		return errors.New("attribute validation failed")
	}

	return nil
}

func (vc *validationContext) validatePresentAttribute(ctx context.Context, elem *xdm.Element, a *xdm.Attribute, wc *wildcard, idx attrUseIndex, present []bool, nsc *elemNSContext) bool {
	var invalid bool

	aqn := schemaQName{Local: a.LocalName(), NS: a.URI()}

	decl, declared := idx.byName[aqn]
	if declared && a.URI() == lexicon.NamespaceXSI && !isKnownXsiProcessorAttr(a.LocalName()) {
		// A ref to a non-standard xsi: name (e.g. ref="xsi:foo") declares no
		// real attribute, so a present xsi:foo neither satisfies it nor is
		// allowed by it; only an attribute wildcard can admit it.
		decl, declared = attrUseEntry{}, false
	}
	// True for a present, non-prohibited DECLARED xsi: processor-attribute use
	// whose value was already validated by validateDeclaredXsiAttrValue below —
	// so the generic type-based value check is skipped (no double validation);
	// the fixed-value comparison still runs (against the built-in type).
	declaredXsiValueChecked := false

	if vc.isSpecialAttr(a) {
		// XSD 1.1: the xsi: processor attributes (xsi:type, xsi:nil,
		// xsi:schemaLocation, xsi:noNamespaceSchemaLocation) may be
		// referenced explicitly as attribute uses (e.g. to make xsi:type
		// mandatory, or to PROHIBIT it). When a type's declaration explicitly
		// declares such an xsi: attribute — with ANY use (optional/required/
		// prohibited) — the instance attribute participates in ordinary
		// attribute-use validation (so a required xsi: use is satisfied and a
		// prohibited one rejects a present xsi: attribute); otherwise xsi:
		// (and xmlns) attributes remain unconditionally special. A prohibited
		// use is excluded from `allowed`, so the declaration is detected via
		// both maps. 1.0 keeps the historical skip (byte-identical).
		allowedXSI := decl.use != nil
		declaredUse := allowedXSI || decl.prohibited
		// XSD 1.1: only the four real xsi: processor attributes participate; a
		// declared ref to any other xsi: local name (e.g. xsi:foo) is not
		// special and was dropped from the lookup above, so a required use of it
		// is never satisfied (the instance is rejected as missing).
		declaredXSI := vc.version == Version11 && a.URI() == lexicon.NamespaceXSI && declaredUse && isKnownXsiProcessorAttr(a.LocalName())
		// XSD 1.0: an XML-namespace attribute (xml:base/xml:lang/xml:space/xml:id)
		// is otherwise skipped as always-allowed, but when EXPLICITLY declared as
		// an attribute use it participates in ordinary validation instead — its
		// ref resolves to the real global XML-namespace attribute, so the normal
		// allowed-use path validates its value and satisfies a required use.
		// (XSD 1.1 does not treat xml: as special, so isSpecialAttr never returns
		// true for it there; this is a 1.0-only path, byte-identical otherwise.)
		declaredXML := vc.version != Version11 && a.URI() == lexicon.NamespaceXML && declaredUse && isKnownXMLNamespaceAttr(a.LocalName())
		if !declaredXSI && !declaredXML {
			return invalid
		}
		// A NON-prohibited declared xsi: use must validate its value against the
		// attribute's built-in type (ref="xsi:*" carries no resolvable type). An
		// invalid value (e.g. xsi:type="") is a validity error and does NOT
		// satisfy the use — it is not recorded as present, so a required use also
		// reports missing. A prohibited use needs no value check: its mere
		// presence is rejected below. A declared XML-namespace use (declaredXML)
		// skips this xsi-specific check and is validated by the normal
		// allowed-use path below against its real global-attribute type.
		if declaredXSI && allowedXSI {
			if err := vc.validateDeclaredXsiAttrValue(a, elem); err != nil {
				ad := attrDisplayName(a)
				msg := fmt.Sprintf("The value '%s' is not valid for the type of attribute '%s'.", a.Value(), ad)
				vc.reportValidityErrorAttr(ctx, vc.filename, elem.Line(), vc.displayName(elem), ad, msg)

				invalid = true

				return invalid
			}

			declaredXsiValueChecked = true
		}
	}

	if declared {
		present[decl.slot] = true
	}

	if au := decl.use; au != nil {
		return vc.validateDeclaredAttribute(ctx, elem, a, au, nsc, declaredXsiValueChecked)
	}
	// XSD 1.1: an explicitly prohibited attribute use is rejected outright and
	// must NOT be admitted by an attribute wildcard — a prohibited use is
	// retained in {attribute uses} precisely to forbid the name (§3.4.4.2). XSD
	// 1.0 has no such retention: a prohibited use is simply absent from
	// {attribute uses}, so the attribute matches no use and falls through to the
	// {attribute wildcard} (or the not-allowed report below when there is none),
	// per cvc-complex-type.3 (W3C addB034/addB136/attZ002).
	if decl.prohibited && vc.version == Version11 {
		ad := attrDisplayName(a)
		msg := fmt.Sprintf("The attribute '%s' is not allowed.", ad)
		vc.reportValidityErrorAttr(ctx, vc.filename, elem.Line(), vc.displayName(elem), ad, msg)

		invalid = true

		return invalid
	}
	// Not in explicit declarations — check anyAttribute wildcard.
	if wc != nil && wildcardAllowsExpandedName(wc, a.LocalName(), a.URI(), vc.schema, true) {
		if err := vc.validateWildcardAttr(ctx, a, elem, wc, nsc); err != nil {
			invalid = true
		}

		return invalid
	}

	ad := attrDisplayName(a)
	msg := fmt.Sprintf("The attribute '%s' is not allowed.", ad)
	vc.reportValidityErrorAttr(ctx, vc.filename, elem.Line(), vc.displayName(elem), ad, msg)

	invalid = true

	return invalid
}

func (vc *validationContext) validateDeclaredAttribute(ctx context.Context, elem *xdm.Element, a *xdm.Attribute, au *attributeUse, nsc *elemNSContext, declaredXsiValueChecked bool) bool {
	var invalid bool

	// Resolve the declared type up front so the fixed-value check can
	// compare in the type's value space (applying its whitespace
	// facet), and never by raw string equality.
	attrTD, tdOK := vc.attrUseType(au)
	if au.Fixed != nil {
		// xsi:schemaLocation has no scalar built-in type, so its fixed value
		// is compared in VALUE space as a list of xs:anyURI (collapse + XSD
		// tokenize + token-list equality); every other use compares via
		// fixedValueMatches against its (built-in or declared) type.
		fixedMatches := false

		switch {
		case isDeclaredXsiSchemaLocationUse(au, vc.version):
			fixedMatches = xsiSchemaLocationValueEqual(a.Value(), *au.Fixed)
		default:
			fixedMatches = fixedValueMatchesForInstance(ctx, a.Value(), *au.Fixed, attrTD, nsc.forType(vc, attrTD), au.FixedNS, vc.schema, vc.version, vc.allowXSD10LegacyGMonthInstance)
		}

		if !fixedMatches {
			ad := attrDisplayName(a)
			msg := fmt.Sprintf("The value '%s' does not match the fixed value constraint '%s'.", a.Value(), *au.Fixed)
			vc.reportValidityErrorAttr(ctx, vc.filename, elem.Line(), vc.displayName(elem), ad, msg)

			invalid = true
		}
	}
	// Validate the attribute value against its declared type
	// (inline anonymous simpleType takes precedence over a named type).
	// A declared xsi: use was already value-validated above (its built-in
	// type is associated only for the fixed-value comparison just done), so
	// skip the generic check to avoid validating the same value twice.
	if tdOK && attrTD.ContentType == contentTypeSimple && !declaredXsiValueChecked {
		if err := validateValue(ctx, a.Value(), nsc.forType(vc, attrTD), attrTD, vc.displayName(elem), vc.filename, elem.Line(), vc.silentContext()); err != nil {
			ad := attrDisplayName(a)
			msg := fmt.Sprintf("The value '%s' is not valid for the type of attribute '%s'.", a.Value(), ad)
			vc.reportValidityErrorAttr(ctx, vc.filename, elem.Line(), vc.displayName(elem), ad, msg)

			invalid = true
		}
	}
	// Annotate the attribute with its declared type.
	vc.annotateAttrUse(ctx, a, au)
	// XSD 1.1: record an inheritable attribute so descendants' conditional
	// type assignment / assertions can see it as an inherited attribute.
	if vc.version == Version11 && au.Inheritable {
		vc.attrInheritable[a] = struct{}{}
	}

	return invalid
}

func (vc *validationContext) insertAttributeDefaults(ctx context.Context, elem *xdm.Element, attrs []*attributeUse, slots []int, present []bool) {
	// Insert default/fixed attribute values for absent optional attributes.
	for i, au := range attrs {
		if au.Required {
			continue
		}
		// A prohibited attribute use must never materialize a default/fixed
		// value: the absent attribute is accepted as-is, and supplying one
		// would itself be rejected.
		if au.Prohibited {
			continue
		}

		defVal := ""
		if au.Default != nil {
			defVal = *au.Default
		} else if au.Fixed != nil {
			defVal = *au.Fixed
		} else {
			continue
		}

		if present[slots[i]] {
			continue
		}

		vc.materializeAttributeDefault(ctx, elem, au, defVal)
	}
}

func (vc *validationContext) materializeAttributeDefault(ctx context.Context, elem *xdm.Element, au *attributeUse, defVal string) {
	// XSD 1.1: a QName/NOTATION default/fixed value was authored in the schema, so
	// its lexical prefix denotes the schema's namespace. Once materialized on the
	// instance, an xs:assert / IDC that atomizes the attribute resolves the
	// prefix against the INSTANCE's in-scope namespaces — so ensure that prefix
	// is bound to the declaration's URI on the element (rewriting to a fresh
	// prefix if the instance already binds it to a different URI). Gated to 1.1
	// so XSD 1.0 inserts the value exactly as authored (byte-identical
	// serialization — no namespace-declaration rewrite).
	if vc.version == Version11 {
		declNS := au.FixedNS
		if au.Default != nil {
			declNS = au.DefaultNS
		}

		defVal = vc.materializeQNameAttrValue(ctx, elem, au, defVal, declNS)
	}
	// Insert the default/fixed value as an attribute on the element. A
	// qualified attribute (non-empty NS, e.g. under attributeFormDefault=
	// "qualified") must be inserted with its namespace so later consumers
	// such as an xs:key field "@t:a" can match it.
	if au.Name.NS != "" {
		ns, _ := xdm.LookupNSURI(elem, au.Name.NS)
		// XSD 1.1 §3.4.5.1 namespace fixup: a defaulted/fixed namespaced
		// attribute must carry a usable prefix bound to its namespace. When no
		// in-scope binding exists — or only the default namespace (prefix ""),
		// which an attribute cannot use — bind one, preferring the declaration's
		// own prefix and minting a fresh one if that prefix is taken by a
		// different URI. XSD 1.0 leaves the attribute exactly as before
		// (byte-identical): an unprefixed namespace declaration when unbound.
		if vc.version == Version11 && (ns == nil || ns.Prefix() == "") {
			ns = vc.fixupDefaultAttrNamespace(elem, au)
		} else if ns == nil {
			ns = xdm.NewNamespace("", au.Name.NS)
		}

		_ = elem.SetAttributeNS(au.Name.Local, defVal, ns)
	} else {
		_ = elem.SetAttribute(au.Name.Local, defVal)
	}
	// Annotate the newly inserted attribute and, for XSD 1.1, record it as
	// inheritable when its use is — a defaulted/fixed attribute is part of the
	// inherited-attribute set just like an explicitly-present one.
	for _, a := range elem.Attributes() {
		if a.LocalName() == au.Name.Local && a.URI() == au.Name.NS {
			vc.annotateAttrUse(ctx, a, au)

			if vc.version == Version11 && au.Inheritable {
				vc.attrInheritable[a] = struct{}{}
			}

			break
		}
	}
}

// materializeQNameAttrValue prepares a default/fixed attribute value for insertion
// so QName/NOTATION lexical values keep their SCHEMA-intended namespace once on the
// instance. The value is authored with the declaration's prefix bindings (declNS);
// an instance consumer (xs:assert, IDC) resolves prefixes against the element's
// in-scope namespaces instead, so this binds each QName/NOTATION token's prefix to
// the declaration URI on the element. If the instance already binds that prefix to
// a DIFFERENT URI, the token is rewritten to a fresh, non-colliding prefix. The
// type walk is value-dependent for unions and recursive through list item types.
func (vc *validationContext) materializeQNameAttrValue(ctx context.Context, elem *xdm.Element, au *attributeUse, value string, declNS map[string]string) string {
	if declNS == nil {
		return value
	}

	td, ok := vc.attrUseType(au)
	if !ok {
		return value
	}

	materialized, _ := vc.materializeQNameValue(ctx, elem, td, value, declNS)

	return materialized
}

func (vc *validationContext) materializeQNameValue(ctx context.Context, elem *xdm.Element, td *typeDefinition, value string, declNS map[string]string) (string, bool) {
	if td == nil || declNS == nil {
		return value, false
	}

	return vc.materializeQNameValueVisit(ctx, elem, td, value, declNS, map[*typeDefinition]struct{}{}, make(map[string]string))
}

func (vc *validationContext) materializeQNameValueVisit(ctx context.Context, elem *xdm.Element, td *typeDefinition, raw string, declNS map[string]string, seen map[*typeDefinition]struct{}, rewrites map[string]string) (string, bool) {
	if td == nil {
		return raw, false
	}

	if _, ok := seen[td]; ok {
		return raw, false
	}

	seen[td] = struct{}{}
	defer delete(seen, td)

	switch resolveVariety(td) {
	case typeVarietyUnion:
		collapsed := lexical.NormalizeWhiteSpace(raw, lexical.WhiteSpaceCollapse)

		activeTD := fixedUnionActiveMember(ctx, collapsed, declNS, resolveUnionMembers(td), vc.schema, vc.version, false)
		if activeTD == nil {
			return raw, false
		}

		return vc.materializeQNameValueVisit(ctx, elem, activeTD, raw, declNS, seen, rewrites)
	case typeVarietyList:
		itemType := resolveItemType(td)
		if itemType == nil {
			return raw, false
		}

		collapsed := lexical.NormalizeWhiteSpace(raw, lexical.WhiteSpaceCollapse)

		tokens := lexical.XSDFields(collapsed)
		if len(tokens) == 0 {
			return raw, false
		}

		out := make([]string, len(tokens))
		hasCarrier := false
		rewrote := false

		for i, token := range tokens {
			next, carrier := vc.materializeQNameValueVisit(ctx, elem, itemType, token, declNS, seen, rewrites)
			out[i] = next

			if carrier {
				hasCarrier = true
			}

			if next != token {
				rewrote = true
			}
		}

		if !hasCarrier {
			return raw, false
		}

		if rewrote {
			return strings.Join(out, " "), true
		}

		return raw, true
	default:
		switch builtinBaseLocal(td) {
		case lexicon.TypeQName, lexicon.TypeNotation:
			collapsed := lexical.NormalizeWhiteSpace(raw, resolveWhiteSpace(td))
			if rewritten, ok := materializeQNameToken(elem, collapsed, declNS, rewrites); ok {
				return rewritten, true
			}

			return raw, true
		default:
			return raw, false
		}
	}
}

func (vc *validationContext) valueHasQNameNotationCarrier(ctx context.Context, td *typeDefinition, value string, declNS map[string]string) bool {
	return vc.valueHasQNameNotationCarrierVisit(ctx, td, value, declNS, map[*typeDefinition]struct{}{})
}

func (vc *validationContext) valueHasQNameNotationCarrierVisit(ctx context.Context, td *typeDefinition, raw string, declNS map[string]string, seen map[*typeDefinition]struct{}) bool {
	if td == nil {
		return false
	}

	if _, ok := seen[td]; ok {
		return false
	}

	seen[td] = struct{}{}
	defer delete(seen, td)

	switch resolveVariety(td) {
	case typeVarietyUnion:
		collapsed := lexical.NormalizeWhiteSpace(raw, lexical.WhiteSpaceCollapse)
		activeTD := fixedUnionActiveMember(ctx, collapsed, declNS, resolveUnionMembers(td), vc.schema, vc.version, false)

		return vc.valueHasQNameNotationCarrierVisit(ctx, activeTD, collapsed, declNS, seen)
	case typeVarietyList:
		itemType := resolveItemType(td)
		if itemType == nil {
			return false
		}

		collapsed := lexical.NormalizeWhiteSpace(raw, lexical.WhiteSpaceCollapse)
		for _, token := range lexical.XSDFields(collapsed) {
			if vc.valueHasQNameNotationCarrierVisit(ctx, itemType, token, declNS, seen) {
				return true
			}
		}

		return false
	default:
		switch builtinBaseLocal(td) {
		case lexicon.TypeQName, lexicon.TypeNotation:
			return true
		default:
			return false
		}
	}
}

func materializeQNameToken(elem *xdm.Element, token string, declNS map[string]string, rewrites map[string]string) (string, bool) {
	prefix, local, found := strings.Cut(token, ":")
	if !found || prefix == "" {
		return token, false // no prefix → no-namespace QName; nothing to bind
	}

	uri, ok := declNS[prefix]
	if !ok || uri == "" {
		return token, false // prefix not bound in the declaration; leave as authored
	}

	if elem == nil {
		return token, false
	}

	inScope := xdm.LexicalNamespaceBindings(elem)

	cur, bound := inScope[prefix]
	if bound && cur == uri {
		return token, false // already resolves to the intended URI
	}

	if !bound {
		// prefix is not in scope here, so it cannot be in use by the element's name
		// or an attribute: AddNamespaceDecl's only error (a prefix conflict) is
		// unreachable, and NewNamespace never returns nil.
		_ = elem.AddNamespaceDecl(xdm.NewNamespace(prefix, uri))
		return token, false
	}

	key := prefix + "\x00" + uri
	if np, ok := rewrites[key]; ok {
		return np + ":" + local, true
	}

	np := freshNSPrefix(inScope, prefix)
	rewrites[key] = np
	// np is freshly minted (not in inScope), so it cannot be in use: the prefix
	// conflict is unreachable and NewNamespace never returns nil.
	_ = elem.AddNamespaceDecl(xdm.NewNamespace(np, uri))

	return np + ":" + local, true
}

// freshNSPrefix returns a prefix not present in inScope, derived from base.
func freshNSPrefix(inScope map[string]string, base string) string {
	for i := 0; ; i++ {
		candidate := fmt.Sprintf("%s_gen%d", base, i)
		if _, taken := inScope[candidate]; !taken {
			return candidate
		}
	}
}

// fixupDefaultAttrNamespace performs XSD 1.1 §3.4.5.1 namespace fixup for a
// defaulted/fixed namespaced attribute that has no usable in-scope prefix. It
// binds a prefix to the attribute's namespace on elem (declaring it there so the
// validated tree carries the namespace node) and returns the namespace to use.
// The prefix preferred is the one the declaration's own namespace context used
// for that URI (the schema author's prefix, e.g. "p" for ref="p:foo"); if that
// prefix is absent it is used directly, if taken by a different URI a fresh
// non-colliding prefix is minted.
func (vc *validationContext) fixupDefaultAttrNamespace(elem *xdm.Element, au *attributeUse) *xdm.Namespace {
	uri := au.Name.NS
	inScope := xdm.LexicalNamespaceBindings(elem)
	// Reuse an in-scope NON-EMPTY prefix already bound to the namespace, if any
	// (inScopeNamespace may have returned a default-namespace binding, unusable for
	// an attribute name, while a prefixed binding to the same URI also exists).
	if p := smallestPrefixFor(inScope, uri); p != "" {
		return xdm.NewNamespace(p, uri)
	}

	prefer := preferredDeclPrefix(au, uri)
	if prefer != "" {
		if cur, bound := inScope[prefer]; !bound || cur == uri {
			ns := xdm.NewNamespace(prefer, uri)
			// prefer is either unbound or already bound to uri, so AddNamespaceDecl
			// cannot hit a prefix conflict, and ns is never nil.
			_ = elem.AddNamespaceDecl(ns)

			return ns
		}
	}

	base := prefer
	if base == "" {
		base = "ns"
	}

	np := freshNSPrefix(inScope, base)
	ns := xdm.NewNamespace(np, uri)
	// np is freshly minted (not in inScope), so the prefix conflict is unreachable
	// and ns is never nil.
	_ = elem.AddNamespaceDecl(ns)

	return ns
}

// preferredDeclPrefix returns the prefix the attribute's declaration namespace
// context bound to uri (the schema author's prefix for the attribute name),
// preferring the value-constraint context in effect. When several prefixes map
// to uri the lexicographically smallest is chosen for determinism. The empty
// prefix (default namespace) is never returned — an attribute name cannot use it.
func preferredDeclPrefix(au *attributeUse, uri string) string {
	m := au.DefaultNS
	if au.Fixed != nil {
		m = au.FixedNS
	}

	return smallestPrefixFor(m, uri)
}

// smallestPrefixFor returns the lexicographically-smallest NON-EMPTY prefix in m
// mapping to uri (deterministic across nondeterministic map iteration), or "".
func smallestPrefixFor(m map[string]string, uri string) string {
	best := ""

	for p, u := range m {
		if p == "" || u != uri {
			continue
		}

		if best == "" || p < best {
			best = p
		}
	}

	return best
}

// validateWildcardAttr validates an attribute matched by a wildcard according
// to its processContents setting (strict, lax, or skip).
// nsc is the calling validateAttributes' namespace holder for elem.
func (vc *validationContext) validateWildcardAttr(ctx context.Context, a *xdm.Attribute, elem *xdm.Element, wc *wildcard, nsc *elemNSContext) error {
	if wc.ProcessContents == processSkip {
		return nil
	}

	// Look up global attribute declaration.
	aqn := schemaQName{Local: a.LocalName(), NS: a.URI()}
	globalAttr, found := vc.schema.globalAttrs[aqn]

	if !found {
		if wc.ProcessContents == processStrict {
			ad := attrDisplayName(a)
			msg := "No matching global attribute declaration available, but demanded by the strict wildcard."
			vc.reportValidityErrorAttr(ctx, vc.filename, elem.Line(), vc.displayName(elem), ad, msg)

			return errors.New("strict wildcard: no global attr")
		}
		// Lax: no global declaration found — skip validation.
		return nil
	}

	// This wildcard-admitted attribute IS genuinely schema-assessed (strict/lax
	// with a matching global; skip and lax-without-global returned above). Record
	// the assessment for the §3.11.4 identity-constraint field classification even
	// when the global is UNTYPED (xs:anySimpleType) — a governed simple-typed field
	// node — and even when its fixed-value check below fails.
	if vc.assessedAttrs != nil {
		vc.assessedAttrs[a] = struct{}{}
	}

	// Global attribute found — validate value against its effective type if
	// known (an inline anonymous simpleType takes precedence over a named type).
	// TypeDef.Validate handles facets, lists, and unions, not just the builtin
	// base lexical space.
	attrTD, ok := vc.attrUseType(globalAttr)

	// Record the resolved type for the XSD 1.1 ID/IDREF pass and IDC
	// canonicalization (an untyped global records no type but stays assessed above).
	if ok && vc.actualAttrType != nil {
		vc.actualAttrType[a] = attrTD
		vc.noteEntityType(attrTD)
	}

	// Enforce the global attribute's fixed-value constraint. A wildcard-matched
	// global fixed attribute must still satisfy its fixed value, in the declared
	// type's value space (mirroring the non-wildcard attribute path).
	if globalAttr.Fixed != nil && !fixedValueMatchesForInstance(ctx, a.Value(), *globalAttr.Fixed, attrTD, nsc.forType(vc, attrTD), globalAttr.FixedNS, vc.schema, vc.version, vc.allowXSD10LegacyGMonthInstance) {
		ad := attrDisplayName(a)
		msg := fmt.Sprintf("The value '%s' does not match the fixed value constraint '%s'.", a.Value(), *globalAttr.Fixed)
		vc.reportValidityErrorAttr(ctx, vc.filename, elem.Line(), vc.displayName(elem), ad, msg)

		return errors.New("fixed value constraint")
	}

	if ok && attrTD.ContentType == contentTypeSimple {
		value := a.Value()
		if err := validateValue(ctx, value, nsc.forType(vc, attrTD), attrTD, vc.displayName(elem), vc.filename, elem.Line(), vc.silentContext()); err != nil {
			ad := attrDisplayName(a)
			typeName := typeDisplayName(attrTD)
			msg := fmt.Sprintf("'%s' is not a valid value of the atomic type '%s'.", strings.TrimSpace(value), typeName)
			vc.reportValidityErrorAttr(ctx, vc.filename, elem.Line(), vc.displayName(elem), ad, msg)

			return err
		}
	}

	// A wildcard-matched global attribute participates in type annotation and (XSD
	// 1.1) inheritance exactly like an explicitly-declared attribute use, so a
	// descendant's conditional type assignment can see an inheritable ancestor
	// attribute admitted through xs:anyAttribute.
	vc.annotateAttrUse(ctx, a, globalAttr)

	if vc.version == Version11 && globalAttr.Inheritable {
		vc.attrInheritable[a] = struct{}{}
	}

	return nil
}

// lookupElemDecl finds the global element declaration for an instance element.
// Matching is on the element's full expanded name: a namespaced element does
// not fall back to an unqualified declaration sharing the local name.
func lookupElemDecl(elem *xdm.Element, schema *Schema) *elementDeclaration {
	edecl, ok := schema.elementDeclaration(elem.LocalName(), elem.URI())
	if ok {
		return edecl
	}

	return nil
}

// ownedNext never traverses a sibling from another parent.
func ownedNext(parent, child xdm.Node) xdm.Node {
	if child.Parent() != parent {
		return nil
	}

	return child.NextSibling()
}

// mixedInitialValue classifies the direct children of an element in the
// expanded XML tree. Buffer at most one byte past the fixed value.
func mixedInitialValue(elem *xdm.Element, fixed string) (string, bool, bool, bool) {
	if elem == nil {
		return "", false, false, false
	}

	budget := len(fixed) + 1
	initial := make([]byte, 0, budget)

	var (
		hasChar, hasElem bool
		guard            nodeCycleGuard
	)
	for child := elem.FirstChild(); child != nil; child = ownedNext(elem, child) {
		if guard.step(child) {
			return string(initial), hasChar, hasElem, true
		}

		switch child.Type() {
		case xdm.TextNode, xdm.CDATASectionNode:
			text := xdm.DirectCharacterData(child)
			initial = append(initial, text[:min(len(text), budget-len(initial))]...)
			hasChar = true
		case xdm.ElementNode:
			hasElem = true
		}
	}

	return string(initial), hasChar, hasElem, false
}

// checkXsiNil parses the element's xsi:nil attribute as an xs:boolean (after
// whitespace collapse). It returns whether the element is nilled ("true"/"1").
// "false"/"0" and an absent attribute mean not-nilled. Any other lexical form
// is an invalid xs:boolean value: a validity error is reported and a non-nil
// error is returned so the element is not silently validated as ordinary
// content.
//
// edecl is the governing element declaration (nil for an undeclared/laxly
// assessed element). Per cvc-elt.3.1 a non-nillable declaration must carry NO
// xsi:nil attribute AT ALL — including xsi:nil="false"/"0" — so a present
// xsi:nil="false"/"0" on a non-nillable declaration is a validity error even
// though it does not nil the element. (The xsi:nil="true"/"1" case reaches
// validateNilledElement, which reports the same non-nillable error.) An
// undeclared element (edecl nil) imposes no nillable constraint.
func (vc *validationContext) checkXsiNil(ctx context.Context, elem *xdm.Element, edecl *elementDeclaration) (bool, error) {
	for _, a := range elem.Attributes() {
		if a.URI() != lexicon.NamespaceXSI || a.LocalName() != attrNil {
			continue
		}

		v := lexical.NormalizeWhiteSpace(a.Value(), lexical.WhiteSpaceCollapse)
		switch v {
		case attrValTrue, "1":
			return true, nil
		case attrValFalse, "0":
			if edecl != nil && !edecl.Nillable {
				vc.reportValidityError(ctx, vc.filename, elem.Line(), elemDisplayName(elem),
					"Element is not nillable.")

				return false, errors.New("element not nillable")
			}

			return false, nil
		}

		msg := fmt.Sprintf("'%s' is not a valid value of the atomic type 'xs:boolean'.", v)
		vc.reportValidityErrorAttr(ctx, vc.filename, elem.Line(), elemDisplayName(elem), attrDisplayName(a), msg)

		return false, fmt.Errorf("invalid xsi:nil value %q", a.Value())
	}

	return false, nil
}

// validateNilledElement handles an element with xsi:nil="true".
// If the declaration is nillable, validates that the element has no character
// or element content (attributes are still checked).  If not nillable,
// reports a validity error.
func (vc *validationContext) validateNilledElement(ctx context.Context, elem *xdm.Element, edecl *elementDeclaration, td *typeDefinition) error {
	dn := elemDisplayName(elem)

	// XSD 1.1: a governing type of xs:error has an empty value space, so the element
	// is invalid regardless of xsi:nil — the nilled path must NOT let it through.
	if vc.version == Version11 && isErrorType(td) {
		vc.reportValidityError(ctx, vc.filename, elem.Line(), dn,
			"The element is not valid: the conditional type assignment selected the type xs:error.")

		return errors.New("xs:error type selected")
	}

	if !edecl.Nillable {
		vc.reportValidityError(ctx, vc.filename, elem.Line(), dn,
			"Element is not nillable.")

		return errors.New("element not nillable")
	}

	// cvc-elt.3.2.2 (version-independent): a nilled element must have no fixed
	// {value constraint} — a fixed value and xsi:nil are contradictory. The
	// declaration may still legally carry the fixed value (the schema is valid); it
	// is only the combination with an actual xsi:nil="true" instance that is
	// invalid.
	if edecl.Fixed != nil {
		vc.reportValidityError(ctx, vc.filename, elem.Line(), dn,
			"The element cannot be nilled because there is a fixed value constraint defined for it.")

		return errors.New("nilled element with fixed value constraint")
	}

	// Record the element as nilled for PSVI consumers (e.g. fn:nilled()).
	if vc.cfg != nil && vc.cfg.NilledElements != nil {
		(*vc.cfg.NilledElements)[elem] = struct{}{}
	}

	// Validate attributes even for nilled elements.
	if td != nil {
		if err := vc.validateAttributes(ctx, elem, td); err != nil {
			return err
		}
	}

	// xsi:nil="true" — the element must have no character or element children.
	for child := range xdm.Children(elem) {
		switch child.Type() {
		case xdm.ElementNode:
			ce, ok := xdm.AsNode[*xdm.Element](child)
			if !ok {
				continue
			}

			vc.reportValidityError(ctx, vc.filename, ce.Line(), elemDisplayName(ce),
				"This element is not expected, because the element '"+dn+"' is nilled.")

			return errors.New("content in nilled element")
		case xdm.TextNode, xdm.CDATASectionNode:
			// cvc-elt.3.2.1: a nilled element must have NO character content. XSD 1.0
			// tolerates insignificant whitespace (matching libxml2); XSD 1.1 rejects
			// any character content, including whitespace-only.
			if vc.version == Version11 || !xmlchar.IsAllSpace(xdm.DirectCharacterData(child)) {
				vc.reportValidityError(ctx, vc.filename, elem.Line(), dn,
					"Character content is not allowed, because the element is nilled.")

				return errors.New("content in nilled element")
			}
		}
	}

	return nil
}

// isDerivedFrom returns true if derived is the same type as base, or if any
// ancestor in derived's BaseType chain is base. Also returns true if base is
// xs:anyType (the ur-type from which everything derives).
func isDerivedFrom(derived, base *typeDefinition) bool {
	if derived == base {
		return true
	}

	if base.Name.Local == lexicon.TypeAnyType && base.Name.NS == lexicon.NamespaceXSD {
		return true
	}

	for cur := range baseChain(derived.BaseType) {
		if cur == base {
			return true
		}
	}

	return false
}

// resolveXsiType checks if the element has an xsi:type attribute and, if so,
// resolves it to a type definition in the schema. Returns the resolved type
// or the original declaredType if no xsi:type is present. Returns an error
// if the xsi:type value doesn't resolve or is not derived from the declared type.
// ctaActive must be true when conditional type assignment is in effect for elem
// (Version11 and the element declaration has a {type table}). It scopes the
// empty-xsi:type handling: only then does a present-but-empty xsi:type hard-error,
// so it cannot suppress a CTA-selected type (e.g. xs:error). Everywhere else an
// empty xsi:type falls back to the declared type, byte-identical to pre-CTA
// behavior (XSD 1.0 and no-alternative 1.1).
func (vc *validationContext) resolveXsiType(ctx context.Context, elem *xdm.Element, declaredType *typeDefinition, ctaActive bool) (*typeDefinition, error) {
	var (
		xsiTypeVal string
		present    bool
	)

	for _, a := range elem.Attributes() {
		if a.URI() == lexicon.NamespaceXSI && a.LocalName() == attrType {
			xsiTypeVal = a.Value()
			present = true

			break
		}
	}
	// An ABSENT xsi:type always falls back to the declared type (under CTA this is
	// the already-selected type, so it must not error).
	if !present {
		return declaredType, nil
	}
	// A present-but-empty xsi:type historically also falls back to the declared
	// type. Preserve that EXCEPT when CTA is active, where it must instead report the
	// invalid-QName validity error so it cannot bypass a CTA-selected type (e.g.
	// xs:error). A non-empty value always proceeds to QName resolution below.
	if xsiTypeVal == "" && !ctaActive {
		return declaredType, nil
	}

	// xsi:type is an xs:QName, whose whiteSpace facet is "collapse": normalize
	// the raw attribute value before parsing so leading/trailing/internal
	// whitespace (e.g. " t:foo ") does not defeat QName resolution.
	xsiTypeVal = lexical.NormalizeWhiteSpace(xsiTypeVal, lexical.WhiteSpaceCollapse)
	if err := validateQName(xsiTypeVal); err != nil {
		msg := fmt.Sprintf("The value '%s' of the xsi:type attribute does not resolve to a type definition.", xsiTypeVal)
		vc.reportValidityError(ctx, vc.filename, elem.Line(), elemDisplayName(elem), msg)

		return nil, errors.New("xsi:type not a valid QName")
	}

	// Parse QName value: may be "prefix:local" or just "local".
	local := xsiTypeVal

	var ns string

	if prefix, rest, ok := strings.Cut(xsiTypeVal, ":"); ok {
		local = rest

		ns = lookupNS(elem, prefix)
		if ns == "" {
			msg := fmt.Sprintf("The value '%s' of the xsi:type attribute does not resolve to a type definition.", xsiTypeVal)
			vc.reportValidityError(ctx, vc.filename, elem.Line(), elemDisplayName(elem), msg)

			return nil, errors.New("xsi:type prefix not bound")
		}
	} else {
		// No prefix — use the default namespace (empty prefix) or schema target namespace.
		ns = lookupNS(elem, "")
	}

	td, ok := vc.schema.typeDeclaration(local, ns)
	if !ok {
		msg := fmt.Sprintf("The value '%s' of the xsi:type attribute does not resolve to a type definition.", xsiTypeVal)
		vc.reportValidityError(ctx, vc.filename, elem.Line(), elemDisplayName(elem), msg)

		return nil, errors.New("xsi:type not found")
	}

	// Check derivation: xsi:type must be the same as or validly substitutable for
	// the declared type. Use the built-in-aware predicate plus the union-member
	// rule so a narrowing to a built-in subtype (e.g. xsi:type="xs:int" over a
	// declared xs:integer) and a member of a declared union are accepted. The
	// predicate is STRICT (no permissive simple-vs-simple fallback), so an unrelated
	// xsi:type (e.g. xs:string over xs:integer) is still rejected.
	if declaredType != nil && !isXsiTypeDerivedFromDeclared(td, declaredType) {
		msg := fmt.Sprintf("The type definition '%s' is not validly derived from the type definition '%s'.",
			typeDisplayName(td), typeDisplayName(declaredType))
		vc.reportValidityError(ctx, vc.filename, elem.Line(), elemDisplayName(elem), msg)

		return nil, errors.New("xsi:type not derived")
	}

	return td, nil
}

// resolveXsiTypeQuiet resolves an element's xsi:type to a schema type WITHOUT
// reporting any validity error. It is used for skipped (`processContents="skip"`)
// content, which is not schema-assessed: a missing or non-derived xsi:type must
// not raise an error, it just means no actual type override is available. Returns
// (type, true) only when the xsi:type value resolves to a known type.
func (vc *validationContext) resolveXsiTypeQuiet(elem *xdm.Element) (*typeDefinition, bool) {
	var xsiTypeVal string

	for _, a := range elem.Attributes() {
		if a.URI() == lexicon.NamespaceXSI && a.LocalName() == attrType {
			xsiTypeVal = a.Value()
			break
		}
	}

	if xsiTypeVal == "" {
		return nil, false
	}

	// xsi:type is an xs:QName (whiteSpace=collapse): normalize before parsing so
	// surrounding whitespace does not defeat resolution. Errors are not reported
	// here (skipped content is not assessed); an invalid QName simply yields no
	// actual type override.
	xsiTypeVal = lexical.NormalizeWhiteSpace(xsiTypeVal, lexical.WhiteSpaceCollapse)
	if err := validateQName(xsiTypeVal); err != nil {
		return nil, false
	}

	local := xsiTypeVal

	var ns string

	if prefix, rest, ok := strings.Cut(xsiTypeVal, ":"); ok {
		local = rest

		ns = lookupNS(elem, prefix)
		if ns == "" {
			return nil, false
		}
	} else {
		ns = lookupNS(elem, "")
	}

	td, ok := vc.schema.typeDeclaration(local, ns)
	if !ok {
		return nil, false
	}

	return td, true
}

// xsdTypeName converts a TypeDef to a type name string suitable for annotations.
// For anonymous types (no name), it walks up the base type chain to find the
// nearest named ancestor type, since XPath type checks need a concrete type name.
func xsdTypeName(td *typeDefinition) string {
	if td == nil {
		return "xs:untyped"
	}

	if td.Name.NS == lexicon.NamespaceXSD {
		return "xs:" + td.Name.Local
	}

	if td.Name.NS != "" {
		return "Q{" + td.Name.NS + "}" + td.Name.Local
	}

	if td.Name.Local != "" {
		return "Q{}" + td.Name.Local
	}
	// Anonymous type: walk up the base type chain to find a named type.
	for cur := range baseChain(td.BaseType) {
		if cur.Name.NS == lexicon.NamespaceXSD {
			return "xs:" + cur.Name.Local
		}

		if cur.Name.NS != "" {
			return "Q{" + cur.Name.NS + "}" + cur.Name.Local
		}

		if cur.Name.Local != "" {
			// No-namespace named ancestor: emit the canonical Q{}local EQName form
			// (matching the td-itself branch above), not a bare local name. This
			// changes the emitted annotation / $value type-identity string for the
			// rare anonymous-type-over-a-no-namespace-named-base case from "local"
			// to "Q{}local". xsd's own type lookups resolve via annotationParts,
			// which accepts either form, and the parser-resolved paths already
			// produced "Q{}local", so xsd11/xsd10 W3C conformance is unchanged
			// (verified). The canonical form is the correct EQName and matches the
			// spelling xslt3 SequenceType matching compares against.
			return "Q{}" + cur.Name.Local
		}
	}
	// Anonymous type with no named ancestor in the base chain: the type
	// was successfully validated, so it implicitly derives from xs:anyType.
	// Returning xs:untyped here would be wrong — xs:untyped means the
	// element was never validated, while xs:anyType means "validated but
	// the type is anonymous."
	return "xs:anyType"
}

// annotationTypeName returns xsdTypeName(td), memoized per *TypeDef for this
// run, so annotating every node of one type builds its name string once.
func (vc *validationContext) annotationTypeName(td *typeDefinition) string {
	if td == nil {
		return xsdTypeName(td)
	}

	if name, ok := vc.typeNames[td]; ok {
		return name
	}

	name := xsdTypeName(td)

	if vc.typeNames == nil {
		vc.typeNames = make(map[*typeDefinition]string)
	}

	vc.typeNames[td] = name

	return name
}

// assertAnnotationName returns the PSVI annotation name recorded for a NODE in the
// xs:assert evaluation tree. For an INLINE ANONYMOUS list/union simple type (whose
// list-item / union-member metadata would be lost once xsdTypeName collapses it to a
// named ancestor) it mints a stable synthetic name and registers the actual
// *TypeDef so schemaDecls can recover the metadata; otherwise it is xsdTypeName. In
// either case the anonymous list-item / union-member types reachable from a list/
// union are registered too (assertRegisterAnonChildren) — INCLUDING anonymous ATOMIC
// (faceted) members — so active-member selection validates the actual faceted member,
// and never a collapsed builtin ancestor. Used ONLY for the assert annotations map;
// the user-facing annotations map keeps xsdTypeName, byte-identical. A standalone
// anonymous ATOMIC node type keeps xsdTypeName so node annotations are not broadly
// changed.
func (vc *validationContext) assertAnnotationName(td *typeDefinition) string {
	if td == nil || vc.assertAnonNames == nil {
		return vc.annotationTypeName(td)
	}

	if name, ok := vc.assertAnonNames[td]; ok {
		return name
	}

	switch resolveVariety(td) {
	case typeVarietyList, typeVarietyUnion:
		// Register anonymous members/items (recursively) regardless of whether the
		// list/union itself is named, so a NAMED union with inline anonymous members
		// still resolves each member's facets.
		vc.assertRegisterAnonChildren(td)

		if td.Name.Local == "" && td.Name.NS == "" {
			return vc.assertRegisterAnon(td)
		}
	}

	return vc.annotationTypeName(td)
}

// assertRegisterAnon registers an ANONYMOUS TypeDef of ANY variety (atomic
// restriction, list, or union) under a stable synthetic annotation name and returns
// it, recursing into its anonymous item/member types; a NAMED type is left unchanged
// (returns xsdTypeName) but its anonymous descendants are still registered. This lets
// an inline anonymous union member — even a plain faceted atomic restriction (e.g.
// xs:int with maxInclusive) — round-trip to its actual *TypeDef so ValidateCastWithNS
// validates its facets during active-member selection.
func (vc *validationContext) assertRegisterAnon(td *typeDefinition) string {
	if td == nil || vc.assertAnonNames == nil {
		return xsdTypeName(td)
	}

	if name, ok := vc.assertAnonNames[td]; ok {
		return name
	}

	name := xsdTypeName(td)
	if td.Name.Local == "" && td.Name.NS == "" {
		name = fmt.Sprintf("Q{%s}%d", assertAnonNS, len(vc.assertAnonTypes)+1)
		vc.assertAnonTypes[name] = td
		vc.assertAnonNames[td] = name
	}

	vc.assertRegisterAnonChildren(td)

	return name
}

// assertRegisterAnonChildren registers the anonymous list-item / union-member
// types reachable from td and its bases. A restriction wrapper can inherit its
// effective list/union variety from an anonymous base type, so the child
// metadata must be registered across the full base chain.
func (vc *validationContext) assertRegisterAnonChildren(td *typeDefinition) {
	for cur := range baseChain(td) {
		if cur.ItemType != nil {
			vc.assertRegisterAnon(cur.ItemType)
		}

		for _, m := range cur.MemberTypes {
			vc.assertRegisterAnon(m)
		}
	}
}

// annotateElement records a type annotation for an element node. assessed reports
// whether the element was actually SCHEMA-ASSESSED (vs annotated purely for pass-2
// IDC canonicalization, as for skip/lax-no-declaration content): only an assessed
// element is recorded in assessedElemType, which the XSD 1.1 ID/IDREF pass
// consults. actualElemType is always recorded (post-xsi:type) for pass-2 IDC field
// canonicalization, independent of assessment. The assert annotations map (1.1)
// is populated only for assessed elements so xs:assert/xs:assertion tests atomize
// the PSVI-typed tree without typing processContents="skip" subtrees.
func (vc *validationContext) annotateElement(_ context.Context, elem *xdm.Element, td *typeDefinition, assessed bool) {
	if td != nil {
		if vc.actualElemType != nil {
			vc.actualElemType[elem] = td
		}

		if assessed && vc.assessedElemType != nil {
			vc.assessedElemType[elem] = td
			if td.ContentType == contentTypeSimple {
				vc.noteEntityType(td)
			}
		}
	}

	if assessed && vc.assertAnnotations != nil {
		vc.assertAnnotations[elem] = vc.assertAnnotationName(td)
	}

	if vc.cfg == nil || vc.cfg.Annotations == nil {
		return
	}

	(*vc.cfg.Annotations)[elem] = vc.annotationTypeName(td)
}

// recordElemDecl records the resolved *ElementDecl matched for an element
// instance during pass-1 content validation, so pass-2 identity-constraint
// evaluation can recover declarations — including LOCAL ones — that
// lookupElemDecl (global-only) cannot. Called at the content-model match sites
// where the matched declaration is known.
func (vc *validationContext) recordElemDecl(elem *xdm.Element, decl *elementDeclaration) {
	if vc.actualElemDecl != nil && decl != nil {
		vc.actualElemDecl[elem] = decl
	}
}

// attrUseType resolves the effective simple type for an attribute use. An inline
// anonymous <xs:simpleType> (au.Type) takes precedence over a named type
// reference (au.TypeName).
func (vc *validationContext) attrUseType(au *attributeUse) (*typeDefinition, bool) {
	if au.Type != nil {
		return au.Type, true
	}

	if au.TypeName.Local == "" {
		return nil, false
	}

	return vc.schema.typeDeclaration(au.TypeName.Local, au.TypeName.NS)
}

// annotateAttrUse records a type annotation for an attribute node based on its AttrUse declaration.
func (vc *validationContext) annotateAttrUse(_ context.Context, a *xdm.Attribute, au *attributeUse) {
	// Mark the attribute as genuinely SCHEMA-ASSESSED, independent of whether a
	// *TypeDef resolves: an untyped attribute use (no <xs:simpleType>, no @type) has
	// {type definition} = xs:anySimpleType, itself a simple type, so it is a GOVERNED
	// identity-constraint field node even though it records no type below.
	if vc.assessedAttrs != nil {
		vc.assessedAttrs[a] = struct{}{}
	}

	td, ok := vc.attrUseType(au)
	if !ok {
		return
	}
	// Record the assessed attribute's type for the XSD 1.1 ID/IDREF pass,
	// independent of the optional user-facing annotations map.
	if vc.actualAttrType != nil {
		vc.actualAttrType[a] = td
		vc.noteEntityType(td)
	}
	// Record the assert annotation (1.1) so an xs:assert/xs:assertion atomizes this
	// attribute in its schema value space.
	if vc.assertAnnotations != nil {
		vc.assertAnnotations[a] = vc.assertAnnotationName(td)
	}

	if vc.cfg == nil || vc.cfg.Annotations == nil {
		return
	}

	(*vc.cfg.Annotations)[a] = vc.annotationTypeName(td)
}
