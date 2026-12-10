package xsd

import (
	"slices"
	"sort"
	"strings"

	helium "github.com/lestrrat-go/helium"
	backend "github.com/lestrrat-go/helium/xsd"

	"github.com/skarm/xmlsec/document"
)

// particleMatch recovers the consuming leaf for already validated elements.
// Helium's public annotations include xsi:type hints from skipped content as
// well as actual assessment results. Only the consuming leaf distinguishes
// those cases. This pass matches names and occurrences, without validating
// values, evaluating assertions, or interpreting xsi:type.
type particleMatch struct {
	collector         *annotationCollector
	nodes             []particleNode
	terms             []backend.ParticleTerm
	emptiable         map[*backend.ModelGroup]bool
	members           map[*backend.ElementDecl]map[document.Name]bool
	leaders           map[*backend.Particle][]document.Name
	choices           map[*backend.ModelGroup]*directChoice
	names             map[document.Name]bool
	positions         map[document.Name][]int
	reservedPositions map[sequencePosition][]int
	steps             int
	err               error
}

type particleNode struct {
	name   document.Name
	index  int
	global *backend.ElementDecl
}

func (c *annotationCollector) matchParticles(parent *helium.Element, children []*helium.Element, typ *backend.TypeDef) ([]backend.ParticleTerm, error) {
	m := particleMatch{
		collector: c,
		nodes:     make([]particleNode, len(children)),
		terms:     make([]backend.ParticleTerm, len(children)),
		emptiable: make(map[*backend.ModelGroup]bool),
		members:   make(map[*backend.ElementDecl]map[document.Name]bool),
		leaders:   make(map[*backend.Particle][]document.Name),
		choices:   make(map[*backend.ModelGroup]*directChoice),
		names:     make(map[document.Name]bool),
		steps:     max(1<<16, 32*min(len(children), 1<<19)),
	}
	for i, child := range children {
		name := elementName(child)
		global, _ := c.schema.schema.LookupElement(name.Local, name.Space)
		m.nodes[i] = particleNode{name: name, index: i, global: global}
		m.names[name] = true
	}

	if typ.OpenContent != nil {
		m.open(parent, typ)
	} else {
		end, ok := m.group(typ.ContentModel, 0, len(children))
		if !ok || end != len(children) {
			clear(m.terms)
		}
	}

	return m.terms, m.err
}

func (m *particleMatch) step() bool {
	if m.err != nil {
		return false
	}

	if m.steps == 0 {
		m.err = ErrLimit

		return false
	}

	m.steps--
	if m.steps%256 == 0 {
		m.err = m.collector.ctx.Err()
	}

	return m.err == nil
}

func (m *particleMatch) group(group *backend.ModelGroup, from, end int) (int, bool) {
	if group == nil || group.MaxOccurs == 0 {
		return from, true
	}

	pos := from

	for count := 0; group.MaxOccurs == backend.Unbounded || count < group.MaxOccurs; count++ {
		if !m.step() {
			return pos, false
		}

		next, ok := m.groupOnce(group, pos, end)
		if !ok {
			if count < group.MinOccurs {
				return next, false
			}

			m.clear(pos, next)

			return pos, true
		}

		if next == pos {
			return pos, true // A nullable repetition cannot consume another node.
		}

		pos = next
	}

	return pos, true
}

func (m *particleMatch) groupOnce(group *backend.ModelGroup, pos, end int) (int, bool) {
	switch group.Compositor {
	case backend.CompositorSequence:
		return m.sequence(group, pos, end)
	case backend.CompositorChoice:
		return m.choice(group, pos, end)
	case backend.CompositorAll:
		return m.all(group, pos, end)
	default:
		return pos, false
	}
}

func (m *particleMatch) sequence(group *backend.ModelGroup, pos, end int) (int, bool) {
	for i, p := range group.Particles {
		limit := end
		if m.collector.schema.version == Version11 && firstMayBeWildcard(p) {
			limit = m.reserveForElements(sequencePosition{group: group, index: i}, pos, end)
		}

		next, ok := m.particle(p, pos, limit)

		pos = next
		if !ok {
			return pos, false
		}
	}

	return pos, true
}

func (m *particleMatch) choice(group *backend.ModelGroup, pos, end int) (int, bool) {
	if len(group.Particles) > 16 {
		return m.matchIndexedChoice(m.indexChoice(group), pos, end)
	}

	particles := group.Particles
	preferElement := m.collector.schema.version == Version11 && pos < end &&
		slices.ContainsFunc(particles, func(p *backend.Particle) bool {
			return m.first(p, m.nodes[pos]) == firstElement
		})
	empty := false

	for _, p := range particles {
		if preferElement && m.first(p, m.nodes[pos]) != firstElement {
			continue
		}

		next, ok := m.particle(p, pos, end)
		if ok && next > pos {
			return next, true
		}

		m.clear(pos, next)

		empty = empty || ok
	}

	return pos, empty
}

func (m *particleMatch) particle(p *backend.Particle, pos, end int) (int, bool) {
	if !m.step() {
		return pos, false
	}

	if group, ok := p.Term.(*backend.ModelGroup); ok {
		return m.group(group, pos, end)
	}

	from := pos
	for pos < end && (p.MaxOccurs == backend.Unbounded || pos-from < p.MaxOccurs) && m.matches(p.Term, m.nodes[pos]) {
		m.terms[m.nodes[pos].index] = p.Term
		pos++
	}

	return pos, pos-from >= p.MinOccurs
}

func (m *particleMatch) clear(from, end int) {
	for _, node := range m.nodes[from:end] {
		m.terms[node.index] = nil
	}
}

func (m *particleMatch) matches(term backend.ParticleTerm, node particleNode) bool {
	if !m.step() {
		return false
	}

	switch term := term.(type) {
	case *backend.ElementDecl:
		if term.Name == (backend.QName{Local: node.name.Local, NS: node.name.Space}) {
			return !term.Abstract
		}

		return node.global != nil && !node.global.Abstract && term.IsRef && m.substitutes(term)[node.name]
	case *backend.Wildcard:
		return wildcardAllows(term, node.name, node.global != nil)
	default:
		return false
	}
}

func (m *particleMatch) substitutes(decl *backend.ElementDecl) map[document.Name]bool {
	if names, ok := m.members[decl]; ok {
		return names
	}

	names := make(map[document.Name]bool)

	for _, member := range m.collector.schema.schema.SubstGroupMembers(decl.Name) {
		if !m.step() {
			break
		}

		if !member.Abstract {
			names[document.Name{Space: member.Name.NS, Local: member.Name.Local}] = true
		}
	}

	m.members[decl] = names

	return names
}

type firstConsumer uint8

const (
	firstNone firstConsumer = iota
	firstWildcard
	firstElement
)

func (m *particleMatch) first(p *backend.Particle, child particleNode) firstConsumer {
	if p.MaxOccurs == 0 || !m.step() {
		return firstNone
	}

	switch term := p.Term.(type) {
	case *backend.ElementDecl:
		if m.matches(term, child) {
			return firstElement
		}
	case *backend.Wildcard:
		if m.matches(term, child) {
			return firstWildcard
		}
	case *backend.ModelGroup:
		return m.groupFirst(term, child)
	}

	return firstNone
}

func (m *particleMatch) groupFirst(group *backend.ModelGroup, child particleNode) firstConsumer {
	if group.MaxOccurs == 0 {
		return firstNone
	}

	if group.Compositor == backend.CompositorChoice && len(group.Particles) > 16 {
		choice := m.indexChoice(group)

		var best firstConsumer
		if i := m.allMember(choice.index, choice.members, choice.counts, child); i >= 0 {
			best = m.first(choice.members[i], child)
		}

		for _, i := range choice.nested {
			if best == firstElement {
				break
			}

			best = max(best, m.first(choice.members[i], child))
		}

		return best
	}

	var best firstConsumer

	for _, member := range group.Particles {
		found := m.first(member, child)
		if group.Compositor == backend.CompositorSequence {
			if found != firstNone || !m.nullable(member) {
				return found
			}
		} else if found == firstElement {
			return firstElement
		} else {
			best = max(best, found)
		}
	}

	return best
}

func firstMayBeWildcard(p *backend.Particle) bool {
	switch p.Term.(type) {
	case *backend.Wildcard, *backend.ModelGroup:
		return true
	default:
		return false
	}
}

func (m *particleMatch) nullable(p *backend.Particle) bool {
	if p.MinOccurs == 0 || p.MaxOccurs == 0 {
		return true
	}

	group, ok := p.Term.(*backend.ModelGroup)
	if !ok {
		return false
	}

	if value, found := m.emptiable[group]; found {
		return value
	}

	m.emptiable[group] = false // A cycle does not provide an empty derivation.

	empty := group.Compositor != backend.CompositorChoice
	for _, member := range group.Particles {
		if m.nullable(member) != empty {
			empty = !empty
			break
		}
	}

	m.emptiable[group] = empty

	return empty
}

type sequencePosition struct {
	group *backend.ModelGroup
	index int
}

func (m *particleMatch) reserveForElements(key sequencePosition, from, end int) int {
	p, later := key.group.Particles[key.index], key.group.Particles[key.index+1:]
	if len(later) == 0 {
		return end
	}

	limit := end

	wildcard, direct := p.Term.(*backend.Wildcard)
	if direct && p.MaxOccurs != backend.Unbounded {
		limit = from + min(end-from, p.MaxOccurs)
	}

	if limit-from > 16 {
		positions := m.reservations(key, p, later)

		i := sort.SearchInts(positions, from)
		if i < len(positions) && positions[i] < limit {
			return positions[i]
		}

		return end
	}

	for i := from; i < limit && m.step(); i++ {
		node := m.nodes[i]
		if direct && !m.matches(wildcard, node) {
			break
		}

		if m.reserved(p, later, node) {
			return i
		}
	}

	return end
}

func (m *particleMatch) reservations(key sequencePosition, p *backend.Particle, later []*backend.Particle) []int {
	if m.positions == nil {
		m.positions = make(map[document.Name][]int)
		m.reservedPositions = make(map[sequencePosition][]int)

		for i, node := range m.nodes {
			m.positions[node.name] = append(m.positions[node.name], i)
		}
	}

	if reserved, exists := m.reservedPositions[key]; exists {
		return reserved
	}

	var reserved []int

	seen := make(map[document.Name]bool)

	for _, next := range later {
		for _, name := range m.leadingElementNames(next) {
			positions := m.positions[name]
			if seen[name] || len(positions) == 0 || !m.step() {
				continue
			}

			seen[name] = true

			if m.reserved(p, later, m.nodes[positions[0]]) {
				reserved = append(reserved, positions...)
			}
		}

		if !m.nullable(next) {
			break
		}
	}

	slices.Sort(reserved)
	m.reservedPositions[key] = reserved

	return reserved
}

func (m *particleMatch) reserved(p *backend.Particle, later []*backend.Particle, node particleNode) bool {
	for _, next := range later {
		if m.first(next, node) == firstElement {
			return m.first(p, node) != firstElement
		}

		if !m.nullable(next) {
			break
		}
	}

	return false
}

// Only an explicit element name (or permitted substitution) can reserve a
// position. Cache its possible names without scanning the remaining children.
func (m *particleMatch) leadingElementNames(p *backend.Particle) []document.Name {
	if names, ok := m.leaders[p]; ok {
		return names
	}

	m.leaders[p] = nil
	if p.MaxOccurs == 0 || !m.step() {
		return nil
	}

	var names []document.Name

	switch term := p.Term.(type) {
	case *backend.ElementDecl:
		if !term.Abstract {
			name := document.Name{Space: term.Name.NS, Local: term.Name.Local}
			if m.names[name] {
				names = append(names, name)
			}
		}

		if term.IsRef {
			for name := range m.substitutes(term) {
				if m.names[name] {
					names = append(names, name)
				}
			}
		}
	case *backend.ModelGroup:
		for _, member := range term.Particles {
			names = append(names, m.leadingElementNames(member)...)
			if term.Compositor == backend.CompositorSequence && !m.nullable(member) {
				break
			}
		}
	}

	m.leaders[p] = names

	return names
}

func (m *particleMatch) all(group *backend.ModelGroup, from, end int) (int, bool) {
	members := allMembers(group, nil)
	index := m.allMemberIndex(members)
	counts := make([]int, len(members))
	pos := from

	for pos < end && m.step() {
		i := m.allMember(index, members, counts, m.nodes[pos])
		if i < 0 {
			break
		}

		m.terms[m.nodes[pos].index] = members[i].Term
		counts[i]++
		pos++
	}

	if pos == from && group.MinOccurs == 0 {
		return pos, true
	}

	for i, member := range members {
		if counts[i] < member.MinOccurs {
			return pos, false
		}
	}

	return pos, true
}

func allMembers(group *backend.ModelGroup, members []*backend.Particle) []*backend.Particle {
	for _, p := range group.Particles {
		if p.MaxOccurs == 0 {
			continue
		}

		switch part := p.Term.(type) {
		case *backend.ModelGroup:
			if part.Compositor == backend.CompositorAll && p.MinOccurs == 1 && p.MaxOccurs == 1 {
				members = allMembers(part, members)
			}
		default:
			members = append(members, p)
		}
	}

	return members
}

type allParticleIndex struct {
	elements  map[document.Name]int
	wildcards map[string][]int
	any       []int
}

type directChoice struct {
	index   allParticleIndex
	members []*backend.Particle
	counts  []int // A choice starts a new branch at each repetition.
	nested  []int
	empty   bool
}

func (m *particleMatch) indexChoice(group *backend.ModelGroup) *directChoice {
	if choice, exists := m.choices[group]; exists {
		return choice
	}

	choice := &directChoice{members: group.Particles}
	for i, member := range choice.members {
		choice.empty = choice.empty || m.nullable(member)
		if _, nested := member.Term.(*backend.ModelGroup); nested && member.MaxOccurs != 0 {
			choice.nested = append(choice.nested, i)
		}
	}

	choice.index = m.allMemberIndex(choice.members)
	choice.counts = make([]int, len(choice.members))
	m.choices[group] = choice

	return choice
}

func (m *particleMatch) matchIndexedChoice(choice *directChoice, pos, end int) (int, bool) {
	if pos == end {
		return pos, choice.empty
	}

	var candidates []int

	child := m.nodes[pos]

	direct := m.allMember(choice.index, choice.members, choice.counts, child)
	if direct >= 0 {
		candidates = append(candidates, direct)
	}

	for _, i := range choice.nested {
		if m.first(choice.members[i], child) != firstNone {
			candidates = append(candidates, i)
		}
	}

	slices.Sort(candidates)

	if m.collector.schema.version == Version11 {
		hasElement := slices.ContainsFunc(candidates, func(i int) bool {
			return m.first(choice.members[i], child) == firstElement
		})
		if hasElement {
			candidates = slices.DeleteFunc(candidates, func(i int) bool {
				return m.first(choice.members[i], child) != firstElement
			})
		}
	}

	for _, i := range candidates {
		next, ok := m.particle(choice.members[i], pos, end)
		if ok && next > pos {
			return next, true
		}

		m.clear(pos, next)
	}

	return pos, choice.empty
}

func (m *particleMatch) allMemberIndex(members []*backend.Particle) allParticleIndex {
	index := allParticleIndex{
		elements:  make(map[document.Name]int),
		wildcards: make(map[string][]int),
	}

	for i, member := range members {
		if member.MaxOccurs == 0 {
			continue
		}

		switch term := member.Term.(type) {
		case *backend.ElementDecl:
			if !term.Abstract {
				index.addElement(document.Name{Space: term.Name.NS, Local: term.Name.Local}, i)
			}

			if term.IsRef {
				for name := range m.substitutes(term) {
					index.addElement(name, i)
				}
			}
		case *backend.Wildcard:
			if namespaces := finiteWildcardNamespaces(term); len(namespaces) != 0 {
				for _, ns := range namespaces {
					index.wildcards[ns] = append(index.wildcards[ns], i)
				}
			} else {
				index.any = append(index.any, i)
			}
		}
	}

	return index
}

func (index allParticleIndex) addElement(name document.Name, i int) {
	if _, exists := index.elements[name]; !exists {
		index.elements[name] = i
	}
}

func finiteWildcardNamespaces(wildcard *backend.Wildcard) []string {
	if wildcard.NotNamespace != nil {
		return nil
	}

	namespaces := strings.Fields(wildcard.Namespace)
	for i, ns := range namespaces {
		switch ns {
		case backend.WildcardNSAny, backend.WildcardNSOther, backend.WildcardNSNotAbsent:
			return nil
		case backend.WildcardNSLocal:
			namespaces[i] = ""
		case backend.WildcardNSTargetNamespace:
			namespaces[i] = wildcard.TargetNS
		}
	}

	return namespaces
}

func (m *particleMatch) allMember(index allParticleIndex, members []*backend.Particle, counts []int, node particleNode) int {
	if i, ok := index.elements[node.name]; ok && (members[i].MaxOccurs == backend.Unbounded || counts[i] < members[i].MaxOccurs) {
		return i
	}

	best := m.availableWildcard(index.wildcards[node.name.Space], members, counts, node, len(members))

	best = m.availableWildcard(index.any, members, counts, node, best)
	if best == len(members) {
		return -1
	}

	return best
}

func (m *particleMatch) availableWildcard(indices []int, members []*backend.Particle, counts []int, node particleNode, best int) int {
	for _, i := range indices {
		if i >= best {
			break
		}

		if (members[i].MaxOccurs == backend.Unbounded || counts[i] < members[i].MaxOccurs) && m.matches(members[i].Term, node) {
			return i
		}
	}

	return best
}

func (m *particleMatch) open(parent *helium.Element, typ *backend.TypeDef) {
	group, open := typ.ContentModel, typ.OpenContent
	if open.Mode != backend.OpenContentSuffix {
		m.interleave(parent, typ)

		return
	}

	end, ok := m.group(group, 0, len(m.nodes))
	if !ok {
		// The backend can repartition repetitions of a wildcard-free prefix.
		// A name admitted by that prefix cannot be assigned to suffix content.
		clear(m.terms)

		for _, node := range m.nodes {
			if term := m.findTerm(group, node, false); term != nil {
				m.terms[node.index] = term
			} else if m.findTerm(group, node, true) == nil {
				m.terms[node.index] = open.Wildcard
			}
		}

		return
	}

	for _, node := range m.nodes[end:] {
		m.terms[node.index] = open.Wildcard
	}
}

func (m *particleMatch) interleave(parent *helium.Element, typ *backend.TypeDef) {
	group, wildcard := typ.ContentModel, typ.OpenContent.Wildcard
	m.nodes = slices.DeleteFunc(m.nodes, func(node particleNode) bool {
		if m.findTerm(group, node, true) != nil || !m.matches(wildcard, node) {
			return false
		}

		m.terms[node.index] = wildcard

		return true
	})
	m.positions = nil

	var probe *openContentProbe

	for len(m.nodes) > 0 && m.step() {
		m.clear(0, len(m.nodes))

		if probe != nil {
			probe.changed = false
		}

		end, ok := m.group(group, 0, len(m.nodes))
		structuralSpill := end != len(m.nodes)

		if group != nil && group.Compositor == backend.CompositorAll {
			if failure := m.firstInvalidClaim(parent, typ, end, &probe, true); failure < end {
				end, structuralSpill = failure, false
			} else if !structuralSpill {
				end = m.interleaveSpill(parent, typ, ok, &probe)
			}
		} else if !structuralSpill {
			end = m.interleaveSpill(parent, typ, ok, &probe)
		} else {
			// The backend already assessed the prefix before it moved
			// the structural blocker to open content.
			m.firstInvalidClaim(parent, typ, end, &probe, false)
		}

		if end == len(m.nodes) || !m.matches(wildcard, m.nodes[end]) {
			if !ok || end != len(m.nodes) {
				m.clear(0, len(m.nodes))
			}

			return
		}

		m.markOpen(end, wildcard, structuralSpill && (probe == nil || !probe.changed))
	}
}

func (m *particleMatch) markOpen(from int, wildcard *backend.Wildcard, includeEqualNames bool) {
	end := from + 1
	if includeEqualNames {
		// Equal-name siblings do not change the structural blocker.
		for end < len(m.nodes) && m.nodes[end].name == m.nodes[from].name {
			end++
		}
	}

	for _, node := range m.nodes[from:end] {
		m.terms[node.index] = wildcard
	}

	m.nodes = slices.Delete(m.nodes, from, end)
	m.positions = nil
}

func (m *particleMatch) findTerm(group *backend.ModelGroup, node particleNode, wildcards bool) backend.ParticleTerm {
	if group == nil || group.MaxOccurs == 0 || !m.step() {
		return nil
	}

	for _, member := range group.Particles {
		if member.MaxOccurs == 0 {
			continue
		}

		if sub, ok := member.Term.(*backend.ModelGroup); ok {
			if term := m.findTerm(sub, node, wildcards); term != nil {
				return term
			}
		} else if _, wildcard := member.Term.(*backend.Wildcard); (!wildcard || wildcards) && m.matches(member.Term, node) {
			return member.Term
		}
	}

	return nil
}
