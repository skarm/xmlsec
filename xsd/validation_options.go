// Derived from github.com/lestrrat-go/helium v0.12.0. Copyright (c) 2015 lestrrat.
// MIT License; see licenses/MIT-helium.txt at the repository root.

package xsd

import (
	"errors"

	"github.com/skarm/xmlsec/internal/transform/xdm"
)

// errValidationFailed indicates rejection by the document validator.
var errValidationFailed = errors.New("xsd: validation failed")

// errCompilationFailed indicates rejection by the schema compiler.
var errCompilationFailed = errors.New("xsd: schema compilation failed")

// instanceValidationOptions selects the observations and integrity checks for a validation.
type instanceValidationOptions struct {
	Annotations    *typeAnnotations
	NilledElements *nilledElements
	// IDNodes, when non-nil, collects the nodes (attributes and elements) whose
	// PSVI is-id property is true, following the XDM 3.1 definition: an atomic
	// value of type xs:ID (or a type derived from it), a SINGLETON list whose
	// item type is xs:ID-derived, or a union whose SELECTED member is xs:ID-derived.
	// It is a validation OBSERVATION, independent of skipDatatypeIntegrity and of
	// XSD version, consumed by xpath3 fn:id / fn:element-with-id.
	IDNodes *idNodes
	// SkipDatatypeIntegrity, when true, suppresses the document-wide
	// value-space integrity walks: the xs:ID / xs:IDREF / xs:IDREFS
	// uniqueness+referential-integrity walk (version-independent — runs in both
	// XSD 1.0 and 1.1) and the xs:ENTITY / xs:ENTITIES walk (XSD 1.1-only).
	// Content-model, type, and identity-constraint (xs:key/unique/keyref)
	// validation are unaffected. It exists for callers that validate an
	// element/subtree as a fragment and apply document-scope ID/IDREF integrity
	// themselves at the correct scope (e.g. xslt3).
	SkipDatatypeIntegrity bool
}

// typeAnnotations maps document nodes to their XSD type names.
// Type names use the "xs:localName" format for built-in types and
// "Q{ns}localName" for user-defined types.
type typeAnnotations map[xdm.Node]string

// nilledElements tracks elements whose xsi:nil="true" was confirmed valid
// during schema validation (i.e. the element declaration is nillable).
type nilledElements map[*xdm.Element]struct{}

// idNodes tracks nodes (ID attributes and ID-typed elements) whose PSVI is-id
// property is true, as determined during schema validation. A node is an is-id
// node when its actual validated content is a single value of type xs:ID or a
// type derived from xs:ID by restriction: an atomic xs:ID, a SINGLETON list
// whose item type is xs:ID-derived, or a union whose SELECTED member is
// xs:ID-derived. A multi-item list, or a union that selects a non-ID member, is
// NOT is-id. Consumed by xpath3 fn:id / fn:element-with-id.
type idNodes map[xdm.Node]struct{}
