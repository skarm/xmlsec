package xsd

import (
	"slices"
	"strings"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/transform/xdm"
	"github.com/skarm/xmlsec/internal/tree"
)

type elementModel struct {
	declared map[document.Name]*elementDeclaration
	wild     []*wildcard
	content  *typeDefinition
	hasSkip  bool
}

func (c *annotationCollector) recordChildren(elem *xdm.Element, original document.Element, typ *typeDefinition) error {
	model := c.elementModelFor(typ)
	children := xdm.ChildElements(elem)

	var terms []particleTerm

	if model.content != nil {
		owned := slices.Collect(children)

		var err error

		terms, err = c.matchParticles(elem, original, owned, model.content)
		if err != nil {
			return err
		}

		children = slices.Values(owned)
	}

	// Validation may insert attributes but preserves the element children and
	// their order. Follow their original handles without a document-wide map.
	source, originalNode := tree.Unwrap(original)
	originalChildren := originalNode.Children
	i := 0

	for child := range children {
		if err := c.ctx.Err(); err != nil {
			return err
		}

		for len(originalChildren) != 0 && originalChildren[0].Kind != tree.ElementNode {
			originalChildren = originalChildren[1:]
		}

		name := elementName(child)
		if len(originalChildren) == 0 || originalChildren[0].Name != name {
			return document.ErrMalformed
		}

		originalChild := tree.Wrap(source, originalChildren[0])
		originalChildren = originalChildren[1:]

		var term particleTerm
		if model.content != nil {
			term = terms[i]
		}

		i++

		if decl, assess := c.assessmentForTerm(model, term, child, name); assess {
			if err := c.recordAssessedChild(child, originalChild, decl); err != nil {
				return err
			}
		} else if c.skippedChild(model, term, name) {
			if c.result.skipped == nil {
				c.result.skipped = make(map[document.Element]bool)
			}

			c.result.skipped[originalChild] = true
		}
	}

	return nil
}

func (c *annotationCollector) skippedChild(model elementModel, term particleTerm, name document.Name) bool {
	if wild, ok := term.(*wildcard); ok {
		return isSkipWildcard(wild)
	}

	if !model.hasSkip || model.content != nil {
		return false
	}

	// This model has only skip wildcards and no declared element particles.
	_, declared := c.schema.elementDeclaration(name.Local, name.Space)

	return slices.ContainsFunc(model.wild, func(wild *wildcard) bool {
		return wildcardAllows(wild, name, declared)
	})
}

func (c *annotationCollector) assessmentForTerm(model elementModel, term particleTerm, child *xdm.Element, name document.Name) (*elementDeclaration, bool) {
	switch term := term.(type) {
	case *elementDeclaration:
		if !term.IsRef && term.Name == (schemaQName{Local: name.Local, NS: name.Space}) {
			return term, true
		}
	case *wildcard:
		if isSkipWildcard(term) {
			return nil, false
		}
	default:
		return c.assessedChild(model, child, name)
	}

	decl, _ := c.schema.elementDeclaration(name.Local, name.Space)

	return decl, true
}

func (c *annotationCollector) assessedChild(model elementModel, child *xdm.Element, name document.Name) (*elementDeclaration, bool) {
	if decl := model.declared[name]; decl != nil {
		return decl, !c.matchesInferredTypeUnderSkip(model, child, name)
	}

	decl, declared := c.schema.elementDeclaration(name.Local, name.Space)

	var assess, skip bool

	for _, wild := range model.wild {
		if wildcardAllows(wild, name, declared) {
			if wild.ProcessContents == processSkip {
				skip = true
			} else {
				assess = true
			}
		}
	}
	// Raw xsi:type metadata alone cannot identify assessment by a wildcard
	// when an overlapping skip wildcard can have consumed the node.
	_, explicit := child.GetAttributeNS("type", InstanceNamespace)

	return decl, assess && (!skip || declared && !explicit)
}

func (c *annotationCollector) matchesInferredTypeUnderSkip(model elementModel, child *xdm.Element, name document.Name) bool {
	if !model.hasSkip {
		return false
	}

	if _, explicit := child.GetAttributeNS("type", InstanceNamespace); !explicit {
		return false
	}

	_, declared := c.schema.elementDeclaration(name.Local, name.Space)

	return slices.ContainsFunc(model.wild, func(wild *wildcard) bool {
		return isSkipWildcard(wild) && wildcardAllows(wild, name, declared)
	})
}

func (c *annotationCollector) recordAssessedChild(child *xdm.Element, original document.Element, decl *elementDeclaration) error {
	if decl == nil {
		annotation := decodeName(c.raw[child])
		if annotation.Local == "" || annotation == xsdName(lexicon.TypeUntyped) {
			// A lax wildcard can assess known descendants even when it
			// cannot determine a type for the wrapper itself.
			if typ, ok := c.schema.typeDef(xsdName(lexicon.TypeAnyType)); ok {
				return c.recordChildren(child, original, typ)
			}
		}
	}

	return c.collect(child, original, decl, nil)
}

func (c *annotationCollector) elementModelFor(typ *typeDefinition) elementModel {
	if model, ok := c.models[typ]; ok {
		return model
	}

	model := elementModel{declared: make(map[document.Name]*elementDeclaration)}
	c.indexGroup(&model, typ.ContentModel, make(map[*modelGroup]bool))

	if typ.OpenContent != nil && typ.OpenContent.Wildcard != nil {
		model.wild = append(model.wild, typ.OpenContent.Wildcard)
	}

	if typeName(typ) == xsdName(lexicon.TypeAnyType) && typ.Name.Local == lexicon.TypeAnyType {
		model.wild = append(model.wild, &wildcard{Namespace: wildcardNSAny, ProcessContents: processLax})
	}

	model.hasSkip = slices.ContainsFunc(model.wild, isSkipWildcard)
	if model.hasSkip &&
		(len(model.declared) != 0 || slices.ContainsFunc(model.wild, func(w *wildcard) bool { return !isSkipWildcard(w) })) {
		model.content = typ
	}

	c.models[typ] = model

	return model
}

func isSkipWildcard(w *wildcard) bool { return w.ProcessContents == processSkip }

func (c *annotationCollector) indexGroup(model *elementModel, group *modelGroup, visited map[*modelGroup]bool) {
	if group == nil || group.MaxOccurs == 0 || visited[group] {
		return
	}

	visited[group] = true

	for _, particle := range group.Particles {
		if particle.MaxOccurs == 0 {
			continue
		}

		switch term := particle.Term.(type) {
		case *elementDeclaration:
			name := document.Name{Space: term.Name.NS, Local: term.Name.Local}
			if term.IsRef {
				if global, ok := c.schema.elementDeclaration(term.Name.Local, term.Name.NS); ok {
					term = global
				}
			}

			model.declared[name] = term
			for _, substitute := range c.schema.substitutionMembers(term.Name) {
				name := document.Name{Space: substitute.Name.NS, Local: substitute.Name.Local}
				model.declared[name] = substitute
			}
		case *modelGroup:
			c.indexGroup(model, term, visited)
		case *wildcard:
			model.wild = append(model.wild, term)
		}
	}
}

func wildcardAllows(w *wildcard, name document.Name, global bool) bool {
	qn := schemaQName{NS: name.Space, Local: name.Local}
	if w.NotQNameDefined && global || slices.Contains(w.NotQName, qn) ||
		w.NotQNameDefinedSibling && slices.Contains(w.SiblingNames, qn) {
		return false
	}

	if w.NotNamespace != nil {
		return !slices.Contains(w.NotNamespace, name.Space)
	}

	if w.Namespace == "" {
		return true
	}

	for item := range strings.FieldsSeq(w.Namespace) {
		switch item {
		case wildcardNSAny:
			return true
		case wildcardNSOther:
			return name.Space != "" && name.Space != w.TargetNS
		case wildcardNSLocal:
			if name.Space == "" {
				return true
			}
		case wildcardNSTargetNamespace:
			if name.Space == w.TargetNS {
				return true
			}
		case wildcardNSNotAbsent:
			return name.Space != ""
		default:
			if item == name.Space {
				return true
			}
		}
	}

	return false
}
