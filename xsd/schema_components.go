// Derived from github.com/lestrrat-go/helium v0.12.0. Copyright (c) 2015 lestrrat.
// MIT License; see licenses/MIT-helium.txt at the repository root.

package xsd

import (
	"slices"

	"github.com/skarm/xmlsec/internal/transform/pattern"
	"github.com/skarm/xmlsec/internal/transform/xpath"
)

// QName represents a namespace-qualified name.
type schemaQName struct {
	Local string
	NS    string
}

// BlockFlags is a bitmask for the block attribute on element declarations.
type blockFlags uint8

// BlockFlags values.
const (
	blockExtension blockFlags = 1 << iota
	blockRestriction
	blockSubstitution
)

// FinalFlags is a bitmask for the final attribute on element/type declarations.
type finalFlags uint8

// FinalFlags values.
const (
	finalExtension finalFlags = 1 << iota
	finalRestriction
	finalList  // simpleType only
	finalUnion // simpleType only
)

// elementDeclaration returns the global declaration for the given element name.
func (s *Schema) elementDeclaration(local, ns string) (*elementDeclaration, bool) {
	e, ok := s.elements[schemaQName{Local: local, NS: ns}]
	return e, ok
}

// typeDeclaration returns the type definition for the given name.
func (s *Schema) typeDeclaration(local, ns string) (*typeDefinition, bool) {
	t, ok := s.types[schemaQName{Local: local, NS: ns}]
	return t, ok
}

// substitutionMembers returns the read-only set of eligible substitution-group
// members for the given head, including transitive members.
func (s *Schema) substitutionMembers(head schemaQName) []*elementDeclaration {
	headDecl, ok := s.elementDeclaration(head.Local, head.NS)
	if !ok {
		return nil
	}

	return substitutableMembersFor(headDecl, s)
}

// attributeDeclaration returns the global declaration for the given attribute name.
func (s *Schema) attributeDeclaration(local, ns string) (*attributeUse, bool) {
	a, ok := s.globalAttrs[schemaQName{Local: local, NS: ns}]
	return a, ok
}

// ContentTypeKind describes the content type of a complex type.
type contentTypeKind int

// ContentTypeKind values.
const (
	contentTypeEmpty       contentTypeKind = iota // element has no content
	contentTypeSimple                             // text-only content
	contentTypeElementOnly                        // child elements only (no mixed text)
	contentTypeMixed                              // elements + text interleaved
)

// ModelGroupKind describes the compositor of a model group.
type modelGroupKind int

// ModelGroupKind values.
const (
	compositorSequence modelGroupKind = iota // xs:sequence
	compositorChoice                         // xs:choice
	compositorAll                            // xs:all
)

// Unbounded is the sentinel for maxOccurs="unbounded".
const unbounded = -1

// ElementDecl is a schema element declaration.
type elementDeclaration struct {
	Name               schemaQName
	Type               *typeDefinition
	MinOccurs          int
	MaxOccurs          int // -1 = unbounded
	Abstract           bool
	Nillable           bool          // true if the element may carry xsi:nil="true"
	SubstitutionGroup  schemaQName   // first substitution-group head QName (zero value if none)
	SubstitutionGroups []schemaQName // all substitution-group head QNames (XSD 1.1 permits a list)
	IsRef              bool          // true if this was created from a ref="..." attribute
	IDCs               []*idConstraint
	Default            *string // nil = not set
	Fixed              *string // nil = not set
	// FixedNS holds the in-scope namespace bindings (prefix → URI) at the point
	// the Fixed value was declared in the schema document. It is used to resolve
	// a QName/NOTATION fixed value's prefix when comparing in value space.
	FixedNS map[string]string
	// DefaultNS mirrors FixedNS for the Default value: a QName/NOTATION default
	// substituted into an empty element resolves its prefix against the
	// DECLARATION's namespace context, not the instance's.
	DefaultNS map[string]string
	Block     blockFlags
	BlockSet  bool // true if block was explicitly set (even to empty)
	Final     finalFlags
	FinalSet  bool // true if final was explicitly set (even to empty)
	// Alternatives is the XSD 1.1 conditional-type-assignment {type table}: the
	// ordered xs:alternative children. At validation (when no xsi:type is present)
	// the governing type is the one selected by the first alternative whose @test
	// is true, or a testless default; empty when the declaration has none.
	Alternatives []*typeAlternative
}

func (e *elementDeclaration) substitutionGroupHeads() []schemaQName {
	if e == nil {
		return nil
	}

	if len(e.SubstitutionGroups) > 0 {
		return e.SubstitutionGroups
	}

	if e.SubstitutionGroup == (schemaQName{}) {
		return nil
	}

	return []schemaQName{e.SubstitutionGroup}
}

func (e *elementDeclaration) setSubstitutionGroupHeads(heads []schemaQName) {
	e.SubstitutionGroups = slices.Clone(heads)
	if len(e.SubstitutionGroups) == 0 {
		e.SubstitutionGroup = schemaQName{}
		return
	}

	e.SubstitutionGroup = e.SubstitutionGroups[0]
}

// TypeAlternative is one XSD 1.1 <xs:alternative> in an element declaration's
// conditional type assignment. Test is the XPath 3.1 condition (empty for the
// final, testless default alternative); Type is the governing type selected when
// the test holds. It mirrors Assertion's capture pattern.
type typeAlternative struct {
	Test       string
	Namespaces map[string]string // prefix → URI from the schema document
	Line       int               // source line of the xs:alternative element
	Source     string            // source filename of the declaring schema document
	BaseURI    string            // schema document URI, exposed as the XPath static base URI
	TypeName   schemaQName       // the @type reference (resolved into Type during resolveRefs)
	Type       *typeDefinition   // resolved governing type
	compiled   *xpath.Expression // pre-compiled @test; nil for a testless default (or compile failure)
}

// IDCKind describes the kind of identity constraint.
type idcKind int

// IDCKind values.
const (
	idcUnique idcKind = iota // xs:unique
	idcKey                   // xs:key
	idcKeyRef                // xs:keyref
)

// IDConstraint represents an xs:unique, xs:key, or xs:keyref identity constraint.
type idConstraint struct {
	Name       string
	QName      schemaQName // namespace-qualified constraint name ({targetNamespace}Name)
	Kind       idcKind
	Selector   string            // XPath selector expression
	Fields     []string          // XPath field expressions
	Refer      string            // for keyref: the lexical refer QName as written
	ReferQName schemaQName       // for keyref: the resolved {ns}local of the referenced key/unique
	Namespaces map[string]string // prefix → URI from the schema document (for XPath evaluation)
	Line       int               // source line of the constraint element (for error reporting)
	Source     string            // source filename of the declaring schema document (for error reporting); paired with Line so a deferred @refer error on an IMPORTED constraint cites the imported file, not the importing compiler's filename

	SelectorExpr *xpath.Expression   // pre-compiled selector XPath
	FieldExprs   []*xpath.Expression // pre-compiled field XPaths (parallel to Fields)

	// SelectorDefaultNS / FieldDefaultNS hold the resolved default element
	// namespace URI (XSD 1.1 @xpathDefaultNamespace) for the selector and each
	// field XPath. Empty means no default (XPath 1.0 unprefixed = no-namespace).
	// FieldDefaultNS is parallel to Fields.
	SelectorDefaultNS string
	FieldDefaultNS    []string

	// IsConstraintRef marks an XSD 1.1 identity-constraint that uses @ref to point
	// at another constraint instead of declaring its own name/selector/field. At
	// compile time the referenced constraint's selector/fields (and, for keyref,
	// its refer) are copied in, so validation treats it like any other constraint.
	IsConstraintRef    bool
	ConstraintRef      string      // lexical @ref QName as written
	ConstraintRefQName schemaQName // resolved {ns}local of the referenced constraint

	referUnbound         bool // for keyref: @refer used a prefix not bound in scope (already reported)
	constraintRefUnbound bool // for @ref: the ref prefix was not bound in scope (already reported)
}

// Assertion is an XSD 1.1 xs:assert constraint on a complex type: an XPath 3.1
// expression (the @test) evaluated against the element being validated. The
// element is valid against the assertion only if the test's effective boolean
// value is true. It mirrors IDConstraint's capture pattern: the lexical test,
// the in-scope namespace bindings from the schema document, source line/file for
// diagnostics, and the pre-compiled expression.
type assertion struct {
	Test       string
	Namespaces map[string]string // prefix → URI from the schema document
	Line       int               // source line of the xs:assert element
	Source     string            // source filename of the declaring schema document
	compiled   *xpath.Expression // pre-compiled @test; nil if the expression failed to compile
}

// DerivationKind describes how a type is derived from its base.
type derivationKind int

// DerivationKind values.
const (
	derivationNone        derivationKind = iota // no derivation
	derivationExtension                         // derived by extension
	derivationRestriction                       // derived by restriction
)

// TypeVariety describes the variety of a simple type definition.
type typeVariety int

// TypeVariety values.
const (
	typeVarietyAtomic typeVariety = iota // atomic simple type
	typeVarietyList                      // list of atomic values
	typeVarietyUnion                     // union of simple types
)

// TypeDef is a schema type definition.
type typeDefinition struct {
	Name schemaQName
	// IsComplex distinguishes a complex type DEFINITION from a simple one. It is a
	// reliable discriminator independent of ContentType, because a complex type with
	// <xs:simpleContent> also carries ContentType == ContentTypeSimple. Set true by
	// parseComplexType (and for the built-in xs:anyType); a simple type definition
	// (parseSimpleType, simple built-ins, recovery placeholders) leaves it false.
	IsComplex    bool
	ContentType  contentTypeKind
	ContentModel *modelGroup
	BaseType     *typeDefinition
	Attributes   []*attributeUse
	AnyAttribute *wildcard
	Derivation   derivationKind
	Facets       *facetSet
	Variety      typeVariety
	ItemType     *typeDefinition   // for list types: the item type definition
	MemberTypes  []*typeDefinition // for union types: the member type definitions
	Abstract     bool
	Final        finalFlags
	FinalSet     bool // true if final was explicitly set (even to empty)
	// Block is the complex type's {prohibited substitutions} — the @block value
	// (blockDefault-folded) masked to {extension, restriction}. Consulted by
	// cvc-elt.4.3 (isDerivationBlocked): an xsi:type-selected local type must be
	// validly derived from the declared type given the UNION of the element
	// declaration's {disallowed substitutions} and this type's {prohibited
	// substitutions}. Version-independent.
	Block       blockFlags
	BlockSet    bool         // true if block was explicitly set (even to empty)
	Assertions  []*assertion // XSD 1.1 xs:assert constraints declared directly on this type
	OpenContent *openContent // XSD 1.1 xs:openContent (nil = none)
	// ContentSimpleType is the effective simple type that constrains the text
	// content of a complexType with simpleContent derived by RESTRICTION (XSD 1.1):
	// either the nested <xs:simpleType> or a synthesized restriction of the base
	// content type carrying the restriction's direct facets. nil means the content
	// is validated against this type's own base chain (extensions, and restrictions
	// with no content-narrowing facets). Used by validateSimpleContent so a
	// restricted simpleContent value is actually checked against its narrowed type.
	ContentSimpleType *typeDefinition
	// IsSimpleContent marks a COMPLEX type whose content is simple content (an
	// <xs:simpleContent> extension/restriction), distinguishing it from a plain
	// <xs:simpleType> (both carry ContentType == ContentTypeSimple). The effective
	// content-type walk (effectiveContentSimpleType) recurses through simpleContent
	// complex types and stops at the underlying simpleType/builtin, so a base
	// type's facets/assertions are not skipped and a narrowed content type is
	// inherited through derived simpleContent types.
	IsSimpleContent bool

	// scHasSimpleTypeChild records that a <xs:simpleContent> RESTRICTION carried a
	// nested <xs:simpleType> child. It is consulted by checkSimpleContentBase for
	// src-ct.2 clause 2.3: a restriction of a complex type whose content is mixed
	// with an emptiable particle is valid ONLY when such a simpleType is present.
	scHasSimpleTypeChild bool

	// openContentExplicit records that an <xs:openContent> child (of ANY mode,
	// including mode="none") was present on this complex type's definition. It
	// distinguishes an explicit mode="none" (OpenContent nil, default suppressed)
	// from an absent <xs:openContent> (OpenContent nil, schema-level
	// <xs:defaultOpenContent> may still apply). Set at parse time (read_types).
	openContentExplicit bool
	// syntheticComplexBase marks a compiler-synthesized content simple type
	// (parseSimpleContentRestrictionType) that deliberately bases on its owning
	// simpleContent COMPLEX type to compose the restriction's direct facets over
	// the base content type. It is not a source-level simpleType restriction, so
	// checkSimpleTypeResolution skips it — the complex base is intentional here.
	syntheticComplexBase bool
	// missingTypeRef marks a recovery placeholder for a QName that did not
	// resolve to a type definition. Some declarations are allowed to carry such a
	// placeholder until validation selects them; fatal contexts still reject it at
	// compile time.
	missingTypeRef schemaQName

	// pendingDefaultOpenContent is the schema-level <xs:defaultOpenContent> active
	// in THIS type's own schema document at parse time, captured only when the type
	// has no explicit <xs:openContent>. Default open content is per-document
	// (§3.4.2.1) and does not cross include/import boundaries, so it is captured at
	// parse time, and never read globally in resolveRefs. resolveOpenContent
	// applies it (subject to appliesToEmpty and the effective content type).
	pendingDefaultOpenContent *openContent
}

// OpenContentMode is the XSD 1.1 xs:openContent mode.
type openContentMode int

// OpenContentMode values.
const (
	openContentInterleave openContentMode = iota // open wildcard elements may be interleaved with the declared content (default)
	openContentSuffix                            // open wildcard elements may appear only after the declared content
)

// OpenContent is an XSD 1.1 xs:openContent: an element wildcard that admits extra
// child elements beyond the declared content model, either interleaved among it
// or as a suffix. mode="none" is represented by a nil *OpenContent on the type.
type openContent struct {
	Mode     openContentMode
	Wildcard *wildcard // the xs:any wildcard governing the open content
	// AppliesToEmpty is meaningful only for a schema-level
	// <xs:defaultOpenContent>: when false (the default), the default open content
	// is NOT applied to a complex type whose effective content type is empty.
	AppliesToEmpty bool
}

// FacetSet holds facet constraints for a simple type restriction.
type facetSet struct {
	MinInclusive *string
	MaxInclusive *string
	MinExclusive *string
	MaxExclusive *string
	// MinInclusiveNS/MaxInclusiveNS/MinExclusiveNS/MaxExclusiveNS hold the
	// in-scope namespace bindings (prefix → URI) captured at the point each
	// individual range-facet bound was declared in the schema document. Each
	// facet element gets its own map because sibling facets in the same
	// <xs:restriction> may declare different prefixes (e.g. minInclusive binds
	// p: while maxInclusive binds q:). They mirror EnumerationNS for the range
	// facets: a namespace-sensitive base type (e.g. xs:QName reached through a
	// union) needs this context to resolve a prefixed bound value like
	// <xs:minInclusive value="p:a"/>. A nil map means no extra bindings were in
	// scope at that facet (the facet was absent or carried no namespace context).
	MinInclusiveNS   map[string]string
	MaxInclusiveNS   map[string]string
	MinExclusiveNS   map[string]string
	MaxExclusiveNS   map[string]string
	TotalDigits      *int
	FractionDigits   *int
	Length           *int
	MinLength        *int
	MaxLength        *int
	ExplicitTimezone *string
	WhiteSpace       *string
	Enumeration      []string
	EnumerationNS    []map[string]string
	// Patterns holds the <xs:pattern> facets from a single restriction step.
	// Per XSD, patterns in the same step are ORed (a value is valid if it
	// matches any of them); patterns from different derivation steps are ANDed,
	// which is handled by validating each step's FacetSet along the type chain.
	Patterns []string
	// compiledPatterns holds the regexes for Patterns, compiled once at schema
	// compile time and index-aligned with Patterns. A nil entry means the
	// pattern failed to compile and is skipped during validation.
	compiledPatterns []*pattern.Program
	// Assertions holds the XSD 1.1 <xs:assertion> facets from a single
	// simpleType restriction step. Each is evaluated against the value being
	// validated with $value bound to its typed atomic value (a sequence for a
	// list type). Assertions from different derivation steps are all enforced
	// (ANDed), handled by validateValue walking the base-type chain.
	Assertions            []*assertion
	MinInclusiveFixed     bool
	MaxInclusiveFixed     bool
	MinExclusiveFixed     bool
	MaxExclusiveFixed     bool
	ExplicitTimezoneFixed bool
}

// AttrUse represents an attribute use in a complex type definition.
// (libxml2: xmlSchemaAttributeUsePtr).
type attributeUse struct {
	Name       schemaQName
	TypeName   schemaQName
	Type       *typeDefinition // anonymous inline <xs:simpleType>, if any
	Required   bool
	Prohibited bool
	// Inheritable is the XSD 1.1 {inheritable} property: when true, an instance of
	// this attribute is contributed to the inherited-attribute set of every
	// descendant element (consulted by conditional type assignment / assertions).
	// InheritableSet records whether inheritable was given explicitly on the use,
	// so a ref use's explicit value wins over the referenced declaration's.
	Inheritable    bool
	InheritableSet bool
	Default        *string // nil = not set
	Fixed          *string // nil = not set
	// FixedNS holds the in-scope namespace bindings (prefix → URI) at the point
	// the Fixed value was declared in the schema document, used to resolve a
	// QName/NOTATION fixed value's prefix when comparing in value space.
	FixedNS map[string]string
	// DefaultNS mirrors FixedNS for the Default value: a QName/NOTATION default
	// materialized onto an absent attribute resolves its prefix against the
	// DECLARATION's namespace context, not the instance's.
	DefaultNS map[string]string
}

// ModelGroup is a content model compositor (sequence, choice, all).
type modelGroup struct {
	Compositor modelGroupKind
	Particles  []*particle
	MinOccurs  int
	MaxOccurs  int
}

// ParticleTerm is an interface satisfied by *ElementDecl, *ModelGroup, and *Wildcard.
type particleTerm interface {
	particleTerm()
}

func (*elementDeclaration) particleTerm() {}
func (*modelGroup) particleTerm()         {}
func (*wildcard) particleTerm()           {}

// Particle is a particle in a content model.
type particle struct {
	MinOccurs int
	MaxOccurs int // -1 = unbounded
	Term      particleTerm
}

// ProcessContentsKind describes how matching elements are validated.
type processContentsKind int

// ProcessContentsKind values.
const (
	processStrict processContentsKind = iota // validate against schema
	processLax                               // validate if declaration found, skip otherwise
	processSkip                              // skip validation entirely
)

// Wildcard namespace constraint tokens used in xs:any/@namespace.
const (
	wildcardNSAny             = "##any"
	wildcardNSOther           = "##other"
	wildcardNSLocal           = "##local"
	wildcardNSTargetNamespace = "##targetNamespace"
	wildcardNSNotAbsent       = "##not-absent"
)

// XSD 1.1 wildcard notQName keyword tokens (xs:any/@notQName, xs:anyAttribute/@notQName).
const (
	wildcardQNameDefined        = "##defined"
	wildcardQNameDefinedSibling = "##definedSibling"
)

// Wildcard represents an xs:any or xs:anyAttribute wildcard.
type wildcard struct {
	// Namespace constraint: "##any", "##other", "##local",
	// "##targetNamespace", or a space-separated list of URIs.
	Namespace       string
	ProcessContents processContentsKind
	TargetNS        string // schema's target namespace, for resolving ##other/##targetNamespace

	// XSD 1.1 additions (xsd.Version11 only; nil/false in 1.0).
	//
	// NotNamespace is the resolved set of namespace URIs the wildcard EXCLUDES
	// (from @notNamespace). "" represents the absent namespace (##local). When
	// non-nil the wildcard's positive namespace variety is "not these" — it
	// matches any namespace not in the list. @namespace and @notNamespace are
	// mutually exclusive, so when this is set Namespace defaults to ##any.
	NotNamespace []string
	// NotQName is the resolved set of element/attribute QNames the wildcard
	// EXCLUDES (the QName members of @notQName).
	NotQName []schemaQName
	// NotQNameDefined is true when @notQName contains ##defined: the wildcard
	// excludes any name with a global element (xs:any) or attribute
	// (xs:anyAttribute) declaration.
	NotQNameDefined bool
	// NotQNameDefinedSibling is true when @notQName contains ##definedSibling
	// (xs:any only): the wildcard excludes the names of element declarations
	// that are siblings in the same content model. SiblingNames holds those
	// names, resolved after the content model is built.
	NotQNameDefinedSibling bool
	SiblingNames           []schemaQName
}
