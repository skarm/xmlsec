package xsd

import (
	"slices"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/transform/xdm"
	"github.com/skarm/xmlsec/internal/tree"
)

// Open-content interleaving may move a child after declared-wildcard
// assessment fails, even when the child fits the content model structurally.
// The validator retains trial annotations in the per-run map. Ask the same
// validator about those wildcard claims on a private copy before using them.
type openContentProbe struct {
	parent   *xdm.Element
	children []*xdm.Element
	probes   []map[particleTerm]bool
	typ      typeDefinition
	particle particle
	changed  bool
}

type particleClaim struct {
	index int
	term  particleTerm
}

func (m *particleMatch) interleaveSpill(parent *xdm.Element, typ *typeDefinition, complete bool, probe **openContentProbe) int {
	end := len(m.nodes)

	if !complete || m.err != nil {
		m.clear(0, end)

		return end
	}

	last := m.lastOpenCandidate(typ)
	if last < 0 || m.firstInvalidClaim(parent, typ, end, probe, false) == end {
		return end
	}

	return last
}

func (m *particleMatch) firstInvalidClaim(parent *xdm.Element, typ *typeDefinition, end int, probe **openContentProbe, wildcardsOnly bool) int {
	invalid := end
	for pos, node := range m.nodes[:end] {
		if !m.step() {
			return end
		}

		term := m.terms[node.index]

		wild, wildcard := term.(*wildcard)
		if term == nil || (wildcardsOnly && !wildcard) || (wildcard && isSkipWildcard(wild)) {
			continue
		}

		if *probe == nil {
			*probe, m.err = m.newOpenContentProbe(parent, typ)
		}

		if m.err != nil {
			return end
		}

		if !m.checkClaim(*probe, particleClaim{index: node.index, term: term}) {
			invalid = min(invalid, pos)

			if wildcardsOnly {
				break
			}
		}
	}

	return invalid
}

func (m *particleMatch) lastOpenCandidate(typ *typeDefinition) int {
	declared := m.collector.elementModelFor(typ).declared
	for i, node := range slices.Backward(m.nodes) {
		if declared[node.name] == nil && m.matches(typ.OpenContent.Wildcard, node) {
			return i
		}
	}

	return -1
}

func (m *particleMatch) newOpenContentProbe(parent *xdm.Element, typ *typeDefinition) (*openContentProbe, error) {
	if _, ok := m.inspectSubtree(parent); !ok {
		return nil, m.err
	}

	source, original := tree.Unwrap(m.original)
	d := xdm.NewDocumentWithLexicalXMLID(source.Version(), lexicon.EncodingUTF8U, xdm.StandaloneImplicitNo)

	if err := transferDTD(m.collector.ctx, d, source); err != nil {
		return nil, err
	}

	// Start at the original XML snapshot: validation trials may have added
	// defaults to the live bridge before abandoning a wildcard claim.
	// The scratch parent represents the inherited-attribute environment of
	// the child. Its own assertions and attribute constraints have already
	// been handled by the real validator.
	parentSource := *original
	uses, attrs := m.inheritedAttributes(parent)
	parentSource.Attrs = attrs
	scratch := draftCopy{input: source, doc: d}

	root, err := scratch.copyElement(m.collector.ctx, &parentSource, true)
	if err != nil {
		return nil, err
	}

	if err := d.SetDocumentElement(root); err != nil {
		return nil, err
	}

	p := &openContentProbe{
		parent:   root,
		children: slices.Collect(xdm.ChildElements(root)),
		probes:   make([]map[particleTerm]bool, len(m.terms)),
		typ:      *typ,
		particle: particle{MinOccurs: 1, MaxOccurs: 1},
	}
	for _, child := range p.children {
		xdm.UnlinkNode(child)
	}

	p.typ.OpenContent = nil
	p.typ.Assertions = nil
	p.typ.Attributes = uses
	p.typ.AnyAttribute = nil
	p.typ.ContentType = contentTypeMixed
	p.typ.BaseType = elementConsistencyScope(typ, make(map[*typeDefinition]bool))
	p.typ.ContentModel = &modelGroup{
		Compositor: compositorSequence, Particles: []*particle{&p.particle},
		MinOccurs: 1, MaxOccurs: 1,
	}

	return p, nil
}

func (m *particleMatch) inheritedAttributes(parent *xdm.Element) ([]*attributeUse, []tree.Attribute) {
	var (
		uses  []*attributeUse
		attrs []tree.Attribute
	)

	seen := make(map[document.Name]bool)

	for node := xdm.Node(parent); node != nil; node = node.Parent() {
		elem, ok := xdm.AsNode[*xdm.Element](node)
		if !ok || m.collector.scopes[elem] == nil {
			continue
		}

		for _, attr := range elem.Attributes() {
			if !m.step() {
				return uses, attrs
			}

			name := document.Name{Space: attr.URI(), Local: attr.LocalName()}
			if seen[name] || !m.inherits(elem, attr, name) {
				continue
			}

			seen[name] = true
			uses = append(uses, &attributeUse{
				Name:     schemaQName{NS: name.Space, Local: name.Local},
				TypeName: schemaQName{NS: Namespace, Local: lexicon.TypeString}, Inheritable: true,
			})
			attrs = append(attrs, tree.Attribute{Name: name, Prefix: attr.Prefix(), Value: attr.Value()})
		}
	}

	return uses, attrs
}

func (m *particleMatch) inherits(elem *xdm.Element, attr *xdm.Attribute, name document.Name) bool {
	decl := localAttributeUse(m.collector.scopes[elem], name)
	if decl == nil && m.collector.raw[attr] != "" {
		decl, _ = m.collector.schema.attributeDeclaration(name.Local, name.Space)
	}

	return decl != nil && decl.Inheritable
}

// Retain the declaration scopes that dynamic wildcard consistency checks look
// through. Parent assertions apply after open-content partitioning.
func elementConsistencyScope(typ *typeDefinition, seen map[*typeDefinition]bool) *typeDefinition {
	if typ == nil || seen[typ] {
		return nil
	}

	seen[typ] = true

	return &typeDefinition{ContentModel: typ.ContentModel, BaseType: elementConsistencyScope(typ.BaseType, seen)}
}

func (m *particleMatch) checkClaim(p *openContentProbe, claim particleClaim) bool {
	cache := p.probes[claim.index]
	if valid, exists := cache[claim.term]; exists {
		return valid
	}

	child := p.children[claim.index]

	attrs, ok := m.inspectSubtree(child)
	if !ok {
		return false
	}

	if err := p.parent.AddChild(child); err != nil {
		m.err = err

		return false
	}

	defer xdm.UnlinkNode(child)

	p.particle.Term = claim.term
	err := p.typ.validateElement(m.collector.ctx, p.parent, m.collector.schema)
	m.err = m.collector.ctx.Err()

	// Helium materializes default attributes during its speculative passes.
	// Keep them on the private child for later trials, but do not cache a
	// verdict on the pre-default tree.
	if after, ok := m.inspectSubtree(child); ok && attrs == after {
		if cache == nil {
			cache = make(map[particleTerm]bool)
			p.probes[claim.index] = cache
		}

		cache[claim.term] = err == nil
	} else {
		clear(cache)

		p.changed = true
	}

	return err == nil
}

func (m *particleMatch) inspectSubtree(root *xdm.Element) (int, bool) {
	if !m.step() {
		return 0, false
	}

	count := 0
	for range root.Attributes() {
		count++
	}

	for child := range xdm.ChildElements(root) {
		attrs, ok := m.inspectSubtree(child)
		if !ok {
			return 0, false
		}

		count += attrs
	}

	return count, true
}
