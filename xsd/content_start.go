package xsd

import "github.com/skarm/xmlsec/document"

// CanStartElementContent reports whether child might be the first element in
// the declared content of the global element parent, absent an xsi:type override.
// False proves an impossible prefix. True includes unknown declarations, type
// alternatives and open content; callers must still validate the complete tree.
func (s *Schema) CanStartElementContent(parent, child document.Name) bool {
	if s == nil || s.elements == nil {
		return true
	}

	decl, known := s.elementDeclaration(parent.Local, parent.Space)
	if !known || len(decl.Alternatives) != 0 {
		return true
	}

	typ := s.effectiveElementType(decl)
	if typ == nil || typ.OpenContent != nil || typ.ContentModel == nil {
		return true
	}

	first := childElem{name: child.Local, ns: child.Space}

	return groupFirstConsumerKind(typ.ContentModel, first, s) != consumerNone
}
