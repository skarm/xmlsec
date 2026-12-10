package xsd

import (
	"regexp"
	"strconv"
	"strings"

	backend "github.com/lestrrat-go/helium/xsd"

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
// A nil Envelope denotes an independently assessable global element.
type StreamParticle struct {
	Name                 document.Name
	Envelope             *StreamEnvelope
	MinOccurs, MaxOccurs int
}

// StreamAttribute is an envelope attribute with the unconstrained xs:string type.
type StreamAttribute struct {
	Name     document.Name
	Fixed    *string
	Required bool
}

// PlanStreamEnvelope returns a model (when possible) composed of ordered,
// distinct global particles and independently assessable record parts.
func (s *Schema) PlanStreamEnvelope(root, namedType document.Name) (*StreamEnvelope, bool) {
	if s == nil || s.schema == nil {
		return nil, false
	}

	planner := envelopePlanner{
		schema: s, active: make(map[*backend.TypeDef]bool),
		standalone: make(map[*backend.TypeDef]bool), records: make(map[*backend.TypeDef]bool), models: make(map[*backend.TypeDef]*StreamEnvelope),
	}

	return planner.envelope(s.streamRootType(root, namedType))
}

type envelopePlanner struct {
	schema     *Schema
	active     map[*backend.TypeDef]bool
	standalone map[*backend.TypeDef]bool
	records    map[*backend.TypeDef]bool
	models     map[*backend.TypeDef]*StreamEnvelope
}

func (p envelopePlanner) envelope(typ *backend.TypeDef) (*StreamEnvelope, bool) {
	if typ == nil || typ.Abstract || p.active[typ] || typ.AnyAttribute != nil || typ.OpenContent != nil || !independentStreamType(typ, false) {
		return nil, false
	}

	if existing, known := p.models[typ]; known {
		return existing, existing != nil
	}

	p.models[typ] = nil

	group := typ.ContentModel
	if group == nil || group.Compositor != backend.CompositorSequence || len(group.Particles) == 0 {
		return nil, false
	}

	if typ.ContentType != backend.ContentTypeElementOnly && typ.ContentType != backend.ContentTypeMixed {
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

	model := &StreamEnvelope{Type: typeName(typ), Children: children, Attributes: attributes, Mixed: typ.ContentType == backend.ContentTypeMixed, SharedIDOwners: p.schema.version == Version11}
	p.models[typ] = model

	return model, true
}

func (p envelopePlanner) sequence(group *backend.ModelGroup) ([]StreamParticle, bool) {
	groupRepeats := group.MinOccurs != 1 || group.MaxOccurs != 1
	particles := make([]StreamParticle, 0, len(group.Particles))
	seen := make(map[document.Name]bool, len(group.Particles))

	for _, particle := range group.Particles {
		ref, ok := particle.Term.(*backend.ElementDecl)
		if !ok || !ref.IsRef || len(p.schema.schema.SubstGroupMembers(ref.Name)) != 0 {
			return nil, false
		}

		decl, known := p.schema.schema.LookupElement(ref.Name.Local, ref.Name.NS)
		if !known || !streamElementDeclaration(decl) {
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
		if !decl.Nillable && decl.Default == nil && decl.Fixed == nil {
			below, _ = p.envelope(child)
		}

		if below == nil && !p.independentRecord(child) {
			return nil, false
		}

		particles = append(particles, StreamParticle{Name: name, Envelope: below, MinOccurs: minimum, MaxOccurs: maximum})
	}

	return particles, true
}

func streamEnvelopeAttributes(uses []*backend.AttrUse) ([]StreamAttribute, bool) {
	allowed := make([]StreamAttribute, 0, len(uses))
	for _, use := range uses {
		if use.Prohibited {
			continue
		}

		if use.Inheritable || use.Type != nil || use.TypeName.NS != Namespace || use.TypeName.Local != lexicon.TypeString {
			return nil, false
		}

		var fixed *string
		if use.Fixed != nil {
			fixed = new(*use.Fixed)
		}

		allowed = append(allowed, StreamAttribute{
			Name:     document.Name{Space: use.Name.NS, Local: use.Name.Local},
			Required: use.Required, Fixed: fixed,
		})
	}

	return allowed, true
}

func independentStreamType(typ *backend.TypeDef, rejectAssertions bool) bool {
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

func applyStreamCountAssertions(typ *backend.TypeDef, children []StreamParticle) bool {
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

func (p envelopePlanner) independentRecord(typ *backend.TypeDef) bool {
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

func (p envelopePlanner) independentGroup(group *backend.ModelGroup) bool {
	if group == nil {
		return true
	}

	for _, particle := range group.Particles {
		switch term := particle.Term.(type) {
		case *backend.ModelGroup:
			if !p.independentGroup(term) {
				return false
			}
		case *backend.ElementDecl:
			decl := term
			if term.IsRef {
				var found bool

				decl, found = p.schema.schema.LookupElement(term.Name.Local, term.Name.NS)
				if !found || len(p.schema.schema.SubstGroupMembers(term.Name)) != 0 {
					return false
				}
			}

			if !streamElementDeclaration(decl) || !p.independentRecord(p.schema.effectiveElementType(decl)) {
				return false
			}
		default:
			return false
		}
	}

	return true
}
