package xsd

import (
	"math"
	"slices"
	"sort"
	"strings"

	helium "github.com/lestrrat-go/helium"
	backend "github.com/lestrrat-go/helium/xsd"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/lexicon"
)

type elementModel struct {
	declared map[document.Name]*backend.ElementDecl
	wild     []*backend.Wildcard
	fixed    *fixedSequence
	hasSkip  bool
}

func (c *annotationCollector) recordChildren(elem *helium.Element, typ *backend.TypeDef) error {
	model := c.elementModelFor(typ)

	fixed := model.fixed
	if fixed != nil && !fixed.matchesCount(elem) {
		fixed = nil
	}

	position := 0

	for child := range helium.ChildElements(elem) {
		if err := c.ctx.Err(); err != nil {
			return err
		}

		name := elementName(child)
		decl, assess := c.assessedChild(model, fixed, position, child, name)
		position++

		if !assess {
			continue
		}

		if err := c.recordAssessedChild(child, decl); err != nil {
			return err
		}
	}

	return nil
}

func (c *annotationCollector) assessedChild(model elementModel, fixed *fixedSequence, position int, child *helium.Element, name document.Name) (*backend.ElementDecl, bool) {
	if fixed != nil {
		switch term := fixed.termAt(position).(type) {
		case *backend.ElementDecl:
			if !term.IsRef && term.Name.Local == name.Local && term.Name.NS == name.Space {
				return term, true
			}
			// A reference or an applicable substitution uses the actual
			// global declaration of the assessed child.
			decl, _ := c.schema.schema.LookupElement(name.Local, name.Space)

			return decl, true
		case *backend.Wildcard:
			if term.ProcessContents == backend.ProcessSkip {
				return nil, false
			}

			decl, _ := c.schema.schema.LookupElement(name.Local, name.Space)

			return decl, true
		}
	}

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
	if typ.OpenContent == nil && model.hasSkip &&
		(len(model.declared) != 0 || slices.ContainsFunc(model.wild, func(w *backend.Wildcard) bool { return !isSkipWildcard(w) })) {
		model.fixed = analyzeFixedSequence(typ.ContentModel, c.schema.limits.MaxDepth, make(map[*backend.ModelGroup]*fixedSequence))
	}

	c.models[typ] = model

	return model
}

func isSkipWildcard(w *backend.Wildcard) bool { return w.ProcessContents == backend.ProcessSkip }

type fixedSequence struct {
	particles []fixedParticle
	width     int // children consumed by one repetition
	length    int // children consumed across all repetitions
}

type fixedParticle struct {
	term   backend.ParticleTerm
	nested *fixedSequence
	end    int // exclusive element offset within one repetition
}

// Analyze only sequences with a fixed number of repetitions at every level.
// Store one range per particle, regardless of its occurrence count. Cycles,
// size overflow and variable-width models fall back to conservative matching.
func analyzeFixedSequence(group *backend.ModelGroup, depth int, cache map[*backend.ModelGroup]*fixedSequence) *fixedSequence {
	if group == nil || depth == 0 || group.Compositor != backend.CompositorSequence || group.MinOccurs != group.MaxOccurs || group.MinOccurs < 0 {
		return nil
	}

	if fixed, ok := cache[group]; ok {
		return fixed
	}

	cache[group] = nil
	fixed := &fixedSequence{}

	for _, particle := range group.Particles {
		entry, width := fixedParticleWidth(particle, depth-1, cache)
		if width < 0 || fixed.width > math.MaxInt-width {
			return nil
		}

		if width != 0 {
			fixed.width += width
			entry.end = fixed.width
			fixed.particles = append(fixed.particles, entry)
		}
	}

	if group.MaxOccurs != 0 && fixed.width > math.MaxInt/group.MaxOccurs {
		return nil
	}

	fixed.length = fixed.width * group.MaxOccurs
	cache[group] = fixed

	return fixed
}

func fixedParticleWidth(particle *backend.Particle, depth int, cache map[*backend.ModelGroup]*fixedSequence) (fixedParticle, int) {
	if nested, ok := particle.Term.(*backend.ModelGroup); ok {
		group := analyzeFixedSequence(nested, depth, cache)
		if group == nil {
			return fixedParticle{}, -1
		}

		return fixedParticle{nested: group}, group.length
	}

	if particle.MinOccurs != particle.MaxOccurs || particle.MinOccurs < 0 {
		return fixedParticle{}, -1
	}

	return fixedParticle{term: particle.Term}, particle.MaxOccurs
}

func (s *fixedSequence) matchesCount(parent *helium.Element) bool {
	count := 0

	for child := range helium.Children(parent) {
		switch child.Type() {
		case helium.ElementNode:
			count++
		case helium.EntityRefNode:
			return false
		}
	}

	return count == s.length
}

func (s *fixedSequence) termAt(index int) backend.ParticleTerm {
	for s != nil {
		index %= s.width
		position := sort.Search(len(s.particles), func(i int) bool { return index < s.particles[i].end })

		entry := s.particles[position]
		if entry.nested == nil {
			return entry.term
		}

		if position > 0 {
			index -= s.particles[position-1].end
		}

		s = entry.nested
	}

	return nil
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
