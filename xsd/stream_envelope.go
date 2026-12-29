package xsd

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/tree"
)

// StreamEnvelope represents an ordered XSD content model whose children can
// be validated in independent records or with a nested envelope.
type StreamEnvelope struct {
	Type           document.Name
	Children       []StreamParticle
	Attributes     []StreamAttribute
	Mixed          bool
	SharedIDOwners bool // XSD 1.1 permits repeated IDs that identify the same element.
}

// StreamParticle records one unambiguous element repeat within a sequence.
// A nil Envelope denotes an element assessable against its global declaration.
type StreamParticle struct {
	Name                 document.Name
	Envelope             *StreamEnvelope
	MinOccurs, MaxOccurs int
}

// StreamAttribute describes a supported built-in type and constraints on an
// envelope attribute.
type StreamAttribute struct {
	Name       document.Name
	Type       document.Name
	Fixed      *string
	Required   bool
	HasDefault bool // An absent optional attribute has a default or fixed value.
}

// PlanStreamEnvelope returns a model (when possible) composed of ordered,
// distinct particles and independently assessable record parts.
func (s *Schema) PlanStreamEnvelope(root, namedType document.Name) (*StreamEnvelope, bool) {
	// Location consistency requires shared state across records.
	if s == nil || s.elements == nil || s.requireConsistentLocations || s.allowRepeatedLocations {
		return nil, false
	}

	planner := envelopePlanner{
		schema: s, active: make(map[*typeDefinition]bool),
		standalone: make(map[*typeDefinition]bool), records: make(map[*typeDefinition]bool), models: make(map[*typeDefinition]*StreamEnvelope),
	}

	return planner.envelope(s.streamRootType(root, namedType))
}

type envelopePlanner struct {
	schema     *Schema
	active     map[*typeDefinition]bool
	standalone map[*typeDefinition]bool
	records    map[*typeDefinition]bool
	models     map[*typeDefinition]*StreamEnvelope
}

func (p envelopePlanner) envelope(typ *typeDefinition) (*StreamEnvelope, bool) {
	if typ == nil || typ.Abstract || p.active[typ] || typ.AnyAttribute != nil || typ.OpenContent != nil || !independentStreamType(typ, false) {
		return nil, false
	}

	if existing, known := p.models[typ]; known {
		return existing, existing != nil
	}

	p.models[typ] = nil

	group := typ.ContentModel
	if group == nil || group.Compositor != compositorSequence || len(group.Particles) == 0 {
		return nil, false
	}

	if typ.ContentType != contentTypeElementOnly && typ.ContentType != contentTypeMixed {
		return nil, false
	}

	attributes, ok := streamEnvelopeAttributes(typ.Attributes)
	if !ok {
		return nil, false
	}

	p.active[typ] = true
	defer delete(p.active, typ)

	children, ok := p.sequence(group)
	if !ok || !applyStreamCountAssertions(typ, children) {
		return nil, false
	}

	model := &StreamEnvelope{Type: typeName(typ), Children: children, Attributes: attributes, Mixed: typ.ContentType == contentTypeMixed, SharedIDOwners: p.schema.version == Version11}
	p.models[typ] = model

	return model, true
}

func (p envelopePlanner) sequence(group *modelGroup) ([]StreamParticle, bool) {
	groupRepeats := group.MinOccurs != 1 || group.MaxOccurs != 1
	particles := make([]StreamParticle, 0, len(group.Particles))
	seen := make(map[document.Name]bool, len(group.Particles))

	for _, particle := range group.Particles {
		term, ok := particle.Term.(*elementDeclaration)
		if !ok || len(p.schema.substitutionMembers(term.Name)) != 0 {
			return nil, false
		}

		decl, known := p.schema.elementDeclaration(term.Name.Local, term.Name.NS)
		if !known || !streamElementDeclaration(decl) || !term.IsRef && !p.equivalentRecordDeclaration(term, decl) {
			return nil, false
		}

		name := document.Name{Space: decl.Name.NS, Local: decl.Name.Local}
		if seen[name] {
			return nil, false
		}

		seen[name] = true

		minimum, maximum := particle.MinOccurs, particle.MaxOccurs
		if groupRepeats {
			if len(group.Particles) != 1 || minimum != 1 || maximum != 1 {
				return nil, false
			}

			minimum, maximum = group.MinOccurs, group.MaxOccurs
		}

		child := p.schema.effectiveElementType(decl)

		var below *StreamEnvelope
		if term.IsRef && !decl.Nillable && decl.Default == nil && decl.Fixed == nil {
			below, _ = p.envelope(child)
		}

		if below == nil && !p.independentRecord(child) {
			return nil, false
		}

		particles = append(particles, StreamParticle{Name: name, Envelope: below, MinOccurs: minimum, MaxOccurs: maximum})
	}

	return particles, true
}

// A local term can be detached only when validation through the global
// declaration of the same name applies the same element constraints.
func (p envelopePlanner) equivalentRecordDeclaration(local, global *elementDeclaration) bool {
	return streamElementDeclaration(local) && local.Nillable == global.Nillable &&
		local.Block == global.Block && local.Final == global.Final &&
		local.Default == nil && local.Fixed == nil && global.Default == nil && global.Fixed == nil &&
		len(local.substitutionGroupHeads()) == 0 && len(global.substitutionGroupHeads()) == 0 &&
		p.schema.effectiveElementType(local) == p.schema.effectiveElementType(global)
}

func streamEnvelopeAttributes(uses []*attributeUse) ([]StreamAttribute, bool) {
	allowed := make([]StreamAttribute, 0, len(uses))
	for _, use := range uses {
		if use.Prohibited {
			continue
		}

		if use.Inheritable || use.Type != nil || use.TypeName.NS != Namespace {
			return nil, false
		}

		switch use.TypeName.Local {
		case lexicon.TypeString:
		case lexicon.TypeInteger:
			if use.Default != nil || use.Fixed != nil {
				return nil, false
			}
		default:
			return nil, false
		}

		var fixed *string
		if use.Fixed != nil {
			fixed = new(*use.Fixed)
		}

		allowed = append(allowed, StreamAttribute{
			Name:       document.Name{Space: use.Name.NS, Local: use.Name.Local},
			Type:       document.Name{Space: use.TypeName.NS, Local: use.TypeName.Local},
			Fixed:      fixed,
			Required:   use.Required,
			HasDefault: !use.Required && (use.Default != nil || use.Fixed != nil),
		})
	}

	return allowed, true
}

func independentStreamType(typ *typeDefinition, rejectAssertions bool) bool {
	for base := typ; base != nil; base = base.BaseType {
		if rejectAssertions && len(base.Assertions) != 0 ||
			base.Name.NS == Namespace && (base.Name.Local == lexicon.TypeENTITY || base.Name.Local == lexicon.TypeENTITIES) {
			return false
		}

		for _, attribute := range base.Attributes {
			if attribute.Inheritable {
				return false
			}
		}
	}

	return true
}

// A count upper bound over a single immediate child name can be enforced
// by the same counter as maxOccurs. Other XPath assertions stay in the
// general validator.
var streamCountAssertion = regexp.MustCompile(`^[\t\n\r ]*count[\t\n\r ]*\([\t\n\r ]*([^\s()]+)[\t\n\r ]*\)[\t\n\r ]*(le|<=)[\t\n\r ]*([0-9]+)[\t\n\r ]*$`)

func applyStreamCountAssertions(typ *typeDefinition, children []StreamParticle) bool {
	for base := typ; base != nil; base = base.BaseType {
		for _, assertion := range base.Assertions {
			match := streamCountAssertion.FindStringSubmatch(assertion.Test)
			if match == nil {
				return false
			}

			name, ok := streamAssertionName(match[1], assertion.Namespaces)
			if !ok {
				return false
			}

			maximum, err := strconv.Atoi(match[3])
			if err != nil {
				return false
			}

			for i := range children {
				particle := &children[i]
				if particle.Name == name && (particle.MaxOccurs < 0 || maximum < particle.MaxOccurs) {
					particle.MaxOccurs = maximum
				}
			}
		}
	}

	return true
}

func streamAssertionName(input string, namespaces map[string]string) (document.Name, bool) {
	input = strings.TrimPrefix(input, "child::")
	if prefix, local, found := strings.Cut(input, ":"); found {
		space, known := namespaces[prefix]
		return document.Name{Space: space, Local: local}, known && tree.NCName(prefix) && tree.NCName(local)
	}

	return document.Name{Space: namespaces[""], Local: input}, tree.NCName(input)
}

func (p envelopePlanner) independentRecord(typ *typeDefinition) bool {
	if typ == nil {
		return false
	}

	if known, visited := p.standalone[typ]; visited {
		return known
	}

	if p.records[typ] {
		return false
	}

	p.records[typ] = true
	defer delete(p.records, typ)

	safe := typ.AnyAttribute == nil && typ.OpenContent == nil && independentStreamType(typ, true) && p.independentGroup(typ.ContentModel)
	p.standalone[typ] = safe

	return safe
}

func (p envelopePlanner) independentGroup(group *modelGroup) bool {
	if group == nil {
		return true
	}

	for _, particle := range group.Particles {
		switch term := particle.Term.(type) {
		case *modelGroup:
			if !p.independentGroup(term) {
				return false
			}
		case *elementDeclaration:
			decl := term
			if term.IsRef {
				var found bool

				decl, found = p.schema.elementDeclaration(term.Name.Local, term.Name.NS)
				if !found || len(p.schema.substitutionMembers(term.Name)) != 0 {
					return false
				}
			}

			if !streamElementDeclaration(decl) || !p.independentRecord(p.schema.effectiveElementType(decl)) {
				return false
			}
		case *wildcard:
			if !isSkipWildcard(term) {
				return false
			}
		default:
			return false
		}
	}

	return true
}
