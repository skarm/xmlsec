package xsd

import (
	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/lexicon"
)

// StreamDocumentModel describes an element-only document envelope consisting
// of one particle of independently assessable global simple elements.
type StreamDocumentModel struct {
	Root, Child          document.Name
	MinOccurs, MaxOccurs int // Negative MaxOccurs is unbounded.
}

// PlanStreamDocument extracts a model whose complete validation can be split
// into an envelope check and bounded validation of each child. Assertions,
// identity constraints, alternate governing types and schema-defined
// attributes on the envelope are outside this model.
func (s *Schema) PlanStreamDocument(root, namedType document.Name) (StreamDocumentModel, bool) {
	var model StreamDocumentModel
	// Location consistency requires shared state across records.
	if s == nil || s.elements == nil || s.requireConsistentLocations || s.allowRepeatedLocations {
		return model, false
	}

	typ := s.streamRootType(root, namedType)
	if !streamEnvelopeType(typ) {
		return model, false
	}

	group := typ.ContentModel
	if group == nil || group.Compositor != compositorSequence || group.MinOccurs != 1 || group.MaxOccurs != 1 || len(group.Particles) != 1 {
		return model, false
	}

	particle := group.Particles[0]

	ref, ok := particle.Term.(*elementDeclaration)
	if !ok || !ref.IsRef || len(s.substitutionMembers(ref.Name)) != 0 {
		return model, false
	}

	child, ok := s.elementDeclaration(ref.Name.Local, ref.Name.NS)
	if !ok || !streamElementDeclaration(child) || !streamSimpleType(s.effectiveElementType(child)) {
		return model, false
	}

	return StreamDocumentModel{
		Root: root, Child: document.Name{Space: child.Name.NS, Local: child.Name.Local},
		MinOccurs: particle.MinOccurs, MaxOccurs: particle.MaxOccurs,
	}, true
}

func (s *Schema) streamRootType(root, namedType document.Name) *typeDefinition {
	if namedType.Local != "" {
		typ, _ := s.typeDef(namedType)

		return typ
	}

	decl, known := s.elementDeclaration(root.Local, root.Space)
	if !known || !streamElementDeclaration(decl) || decl.Nillable || decl.Default != nil || decl.Fixed != nil {
		return nil
	}

	return s.effectiveElementType(decl)
}

func streamElementDeclaration(decl *elementDeclaration) bool {
	return !decl.Abstract && len(decl.Alternatives) == 0 && len(decl.IDCs) == 0
}

func streamEnvelopeType(typ *typeDefinition) bool {
	if typ == nil || typ.Abstract || typ.ContentType != contentTypeElementOnly || len(typ.Attributes) != 0 || typ.AnyAttribute != nil || typ.OpenContent != nil {
		return false
	}

	for base := typ; base != nil; base = base.BaseType {
		if len(base.Assertions) != 0 {
			return false
		}
	}

	return true
}

func streamSimpleType(typ *typeDefinition) bool {
	if typ == nil || typ.IsComplex || typ.Name.NS != Namespace {
		return false
	}
	// These types have no document-wide datatype integrity constraints.
	switch typ.Name.Local {
	case lexicon.TypeString, lexicon.TypeBoolean, lexicon.TypeDecimal,
		lexicon.TypeFloat, lexicon.TypeDouble, lexicon.TypeDate, lexicon.TypeDateTime,
		lexicon.TypeDuration, lexicon.TypeInteger, lexicon.TypeLong, lexicon.TypeInt,
		lexicon.TypeShort, lexicon.TypeByte, lexicon.TypeNonNegativeInteger, lexicon.TypePositiveInteger:
		return true
	default:
		return false
	}
}
