package xsd

import (
	"slices"
	"strings"

	helium "github.com/lestrrat-go/helium"
	backend "github.com/lestrrat-go/helium/xsd"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/lexicon"
)

type elementModel struct {
	declared map[document.Name]*backend.ElementDecl
	wild     []*backend.Wildcard
	content  *backend.TypeDef
	hasSkip  bool
}

func (c *annotationCollector) recordChildren(elem *helium.Element, typ *backend.TypeDef) error {
	model := c.elementModelFor(typ)

	if model.content != nil {
		return c.recordMixedWildcardChildren(elem, model)
	}

	for child := range helium.ChildElements(elem) {
		if err := c.ctx.Err(); err != nil {
			return err
		}

		decl, assess := c.assessedChild(model, child, elementName(child))

		if !assess {
			continue
		}

		if err := c.recordAssessedChild(child, decl); err != nil {
			return err
		}
	}

	return nil
}

func (c *annotationCollector) recordMixedWildcardChildren(elem *helium.Element, model elementModel) error {
	children := slices.Collect(helium.ChildElements(elem))

	terms, err := c.matchParticles(elem, children, model.content)
	if err != nil {
		return err
	}

	for i, child := range children {
		decl, assess := c.assessmentForTerm(model, terms[i], child, elementName(child))
		if assess {
			if err := c.recordAssessedChild(child, decl); err != nil {
				return err
			}
		}
	}

	return nil
}

func (c *annotationCollector) assessmentForTerm(model elementModel, term backend.ParticleTerm, child *helium.Element, name document.Name) (*backend.ElementDecl, bool) {
	switch term := term.(type) {
	case *backend.ElementDecl:
		if !term.IsRef && term.Name == (backend.QName{Local: name.Local, NS: name.Space}) {
			return term, true
		}
	case *backend.Wildcard:
		if isSkipWildcard(term) {
			return nil, false
		}
	default:
		return c.assessedChild(model, child, name)
	}

	decl, _ := c.schema.schema.LookupElement(name.Local, name.Space)

	return decl, true
}

func (c *annotationCollector) assessedChild(model elementModel, child *helium.Element, name document.Name) (*backend.ElementDecl, bool) {
	if decl := model.declared[name]; decl != nil {
		return decl, !c.matchesInferredTypeUnderSkip(model, child, name)
	}

	decl, declared := c.schema.schema.LookupElement(name.Local, name.Space)

	var assess, skip bool

	for _, wild := range model.wild {
		if wildcardAllows(wild, name, declared) {
			if wild.ProcessContents == backend.ProcessSkip {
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

func (c *annotationCollector) matchesInferredTypeUnderSkip(model elementModel, child *helium.Element, name document.Name) bool {
	if !model.hasSkip {
		return false
	}

	if _, explicit := child.GetAttributeNS("type", InstanceNamespace); !explicit {
		return false
	}

	_, declared := c.schema.schema.LookupElement(name.Local, name.Space)

	return slices.ContainsFunc(model.wild, func(wild *backend.Wildcard) bool {
		return isSkipWildcard(wild) && wildcardAllows(wild, name, declared)
	})
}

func (c *annotationCollector) recordAssessedChild(child *helium.Element, decl *backend.ElementDecl) error {
	if decl == nil {
		annotation := decodeName(c.raw[child])
		if annotation.Local == "" || annotation == xsdName("untyped") {
			// A lax wildcard can assess known descendants even when it
			// cannot determine a type for the wrapper itself.
			if typ, ok := c.schema.typeDef(xsdName(lexicon.TypeAnyType)); ok {
				return c.recordChildren(child, typ)
			}
		}
	}

	return c.collect(child, decl, nil)
}

func (c *annotationCollector) elementModelFor(typ *backend.TypeDef) elementModel {
	if model, ok := c.models[typ]; ok {
		return model
	}

	model := elementModel{declared: make(map[document.Name]*backend.ElementDecl)}
	c.indexGroup(&model, typ.ContentModel, make(map[*backend.ModelGroup]bool))

	if typ.OpenContent != nil && typ.OpenContent.Wildcard != nil {
		model.wild = append(model.wild, typ.OpenContent.Wildcard)
	}

	if typeName(typ) == xsdName(lexicon.TypeAnyType) && typ.Name.Local == lexicon.TypeAnyType {
		model.wild = append(model.wild, &backend.Wildcard{Namespace: backend.WildcardNSAny, ProcessContents: backend.ProcessLax})
	}

	model.hasSkip = slices.ContainsFunc(model.wild, isSkipWildcard)
	if model.hasSkip &&
		(len(model.declared) != 0 || slices.ContainsFunc(model.wild, func(w *backend.Wildcard) bool { return !isSkipWildcard(w) })) {
		model.content = typ
	}

	c.models[typ] = model

	return model
}

func isSkipWildcard(w *backend.Wildcard) bool { return w.ProcessContents == backend.ProcessSkip }

func (c *annotationCollector) indexGroup(model *elementModel, group *backend.ModelGroup, visited map[*backend.ModelGroup]bool) {
	if group == nil || group.MaxOccurs == 0 || visited[group] {
		return
	}

	visited[group] = true

	for _, particle := range group.Particles {
		if particle.MaxOccurs == 0 {
			continue
		}

		switch term := particle.Term.(type) {
		case *backend.ElementDecl:
			name := document.Name{Space: term.Name.NS, Local: term.Name.Local}
			if term.IsRef {
				if global, ok := c.schema.schema.LookupElement(term.Name.Local, term.Name.NS); ok {
					term = global
				}
			}

			model.declared[name] = term
			for _, substitute := range c.schema.schema.SubstGroupMembers(term.Name) {
				name := document.Name{Space: substitute.Name.NS, Local: substitute.Name.Local}
				model.declared[name] = substitute
			}
		case *backend.ModelGroup:
			c.indexGroup(model, term, visited)
		case *backend.Wildcard:
			model.wild = append(model.wild, term)
		}
	}
}

func wildcardAllows(w *backend.Wildcard, name document.Name, global bool) bool {
	qn := backend.QName{NS: name.Space, Local: name.Local}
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

	for _, item := range strings.Fields(w.Namespace) {
		switch item {
		case backend.WildcardNSAny:
			return true
		case backend.WildcardNSOther:
			return name.Space != "" && name.Space != w.TargetNS
		case backend.WildcardNSLocal:
			if name.Space == "" {
				return true
			}
		case backend.WildcardNSTargetNamespace:
			if name.Space == w.TargetNS {
				return true
			}
		case backend.WildcardNSNotAbsent:
			return name.Space != ""
		default:
			if item == name.Space {
				return true
			}
		}
	}

	return false
}
