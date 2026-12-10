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
}

func (c *annotationCollector) recordChildren(elem *helium.Element, typ *backend.TypeDef) error {
	model := c.elementModelFor(typ)

	for node := range helium.Children(elem) {
		child, ok := node.(*helium.Element)
		if !ok {
			continue
		}

		name := elementName(child)
		decl := model.declared[name]

		if decl == nil {
			global, declared := c.schema.schema.LookupElement(name.Local, name.Space)
			for _, wild := range model.wild {
				if wild.ProcessContents != backend.ProcessSkip && wildcardAllows(wild, name, declared) {
					decl = global

					break
				}
			}
			// A wildcard with skip (and a lax wildcard without a declaration)
			// proves no type. The backend may report an xsi:type from skipped
			// content only to assist its internal identity-constraint processing.
			if decl == nil {
				continue
			}
		}

		if err := c.collect(child, decl, nil); err != nil {
			return err
		}
	}

	return nil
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

	c.models[typ] = model

	return model
}

func (c *annotationCollector) indexGroup(model *elementModel, group *backend.ModelGroup, visited map[*backend.ModelGroup]bool) {
	if group == nil || visited[group] {
		return
	}

	visited[group] = true

	for _, particle := range group.Particles {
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
