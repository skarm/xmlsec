package pki

import (
	"context"
	"crypto/x509"
	"slices"
)

// PathPolicy supplies the initial RFC 5280 path validation inputs.
// An empty InitialSet means anyPolicy. RequireExplicitPolicy requires
// a surviving policy even when the path has no explicit-policy constraint.
type PathPolicy struct {
	// CheckQualifier may veto a candidate path based on a signed certificate
	// policy qualifier. It must be concurrency-safe. Nil leaves qualifiers advisory.
	CheckQualifier        func(context.Context, PolicyQualifier) error
	InitialSet            []x509.OID
	RequireExplicitPolicy bool
	InhibitPolicyMapping  bool
	InhibitAnyPolicy      bool
}

const anyPolicyKey = "\x55\x1d\x20\x00"

func policyKey(id x509.OID) string {
	raw, _ := id.MarshalBinary()
	return string(raw)
}

func (p PathPolicy) snapshot() (PathPolicy, error) {
	if len(p.InitialSet) > 256 {
		return PathPolicy{}, ErrPolicy
	}

	for _, id := range p.InitialSet {
		if n := len(policyKey(id)); n == 0 || n > 1024 {
			return PathPolicy{}, ErrPolicy
		}
	}

	p.InitialSet = slices.Clone(p.InitialSet)

	return p, nil
}

// WithRequiredPolicies adds an independent explicit-policy constraint to a
// verifier. Every constraint must pass on the same candidate path. Up to
// two additional sets are supported, one for each ESS attribute version.
func (v *Verifier) WithRequiredPolicies(ids []x509.OID) (*Verifier, error) {
	if v == nil || len(ids) == 0 || len(v.pathPolicies) == 0 || len(v.pathPolicies) >= 3 {
		return nil, ErrPolicy
	}

	base := v.pathPolicies[0]
	base.InitialSet = ids
	base.RequireExplicitPolicy = true

	p, err := base.snapshot()
	if err != nil {
		return nil, err
	}

	out := *v
	out.pathPolicies = append(slices.Clone(v.pathPolicies), p)

	return &out, nil
}

func policyCounter(inhibit bool, n int) int {
	if inhibit {
		return 0
	}

	return n
}

func advancePolicy(n int, self bool, limit int, zero bool) int {
	if !self && n > 0 {
		n--
	}

	if zero {
		return 0
	}

	if limit > 0 {
		return min(n, limit)
	}

	return n
}

// CertificatePolicies returns the user-constrained policy set for the selected
// path and Config.PathPolicy. Qualifier checks can veto a candidate path.
// Additional constraints, e.g. ESS, are checked independently on this path.
func (r *Result) CertificatePolicies() []x509.OID {
	if r == nil {
		return nil
	}

	return slices.Clone(r.policies)
}

// RFC 9618 shares parents instead of enumerating paths through mappings.
// Only nodes reachable from the final level can contribute to the output.
type policyNode struct {
	key     string
	parents []*policyNode
}

type policyExpectations map[string][]*policyNode

func (p PathPolicy) accepts(chain []*x509.Certificate) bool {
	_, ok := p.evaluate(chain)
	return ok
}

func (p PathPolicy) evaluate(chain []*x509.Certificate) ([]x509.OID, bool) {
	n := len(chain)
	if n < 2 {
		return nil, !p.RequireExplicitPolicy
	}

	explicit := policyCounter(p.RequireExplicitPolicy, n)
	mapping := policyCounter(p.InhibitPolicyMapping, n)
	anyLeft := policyCounter(p.InhibitAnyPolicy, n)
	expected := policyExpectations{anyPolicyKey: {{key: anyPolicyKey}}}

	for i := n - 2; i >= 0; i-- {
		c := chain[i]
		self := selfIssued(c)

		current := expected.advance(c.Policies, anyLeft > 0 || self && i > 0)
		if i == 0 {
			explicit = advancePolicy(explicit, false, 0, c.RequireExplicitPolicyZero)
			result := p.constrained(current)

			return result, explicit > 0 || len(result) > 0
		}

		expected = nextExpectations(current, c.PolicyMappings, mapping > 0)
		explicit = advancePolicy(explicit, self, c.RequireExplicitPolicy, c.RequireExplicitPolicyZero)
		mapping = advancePolicy(mapping, self, c.InhibitPolicyMapping, c.InhibitPolicyMappingZero)
		anyLeft = advancePolicy(anyLeft, self, c.InhibitAnyPolicy, c.InhibitAnyPolicyZero)
	}

	return nil, false
}

func (e policyExpectations) advance(ids []x509.OID, allowAny bool) map[string]*policyNode {
	current := make(map[string]*policyNode)

	for _, id := range ids {
		k := policyKey(id)
		if k == anyPolicyKey {
			if allowAny {
				for key, parents := range e {
					current[key] = &policyNode{key, parents}
				}
			}

			continue
		}

		parents := e[k]
		if len(parents) == 0 {
			parents = e[anyPolicyKey]
		}

		if len(parents) > 0 {
			current[k] = &policyNode{k, parents}
		}
	}

	return current
}

func nextExpectations(level map[string]*policyNode, mappings []x509.PolicyMapping, allowed bool) policyExpectations {
	next := policyExpectations{}
	mapped := map[string]bool{}

	for _, m := range mappings {
		from := policyKey(m.IssuerDomainPolicy)
		mapped[from] = true

		if !allowed {
			continue
		}

		parent := level[from]
		if parent == nil && level[anyPolicyKey] != nil {
			parent = &policyNode{from, level[anyPolicyKey].parents}
			level[from] = parent
		}

		if parent != nil {
			to := policyKey(m.SubjectDomainPolicy)
			next[to] = append(next[to], parent)
		}
	}

	for k, n := range level {
		if !mapped[k] {
			next[k] = append(next[k], n)
		}
	}

	return next
}

func (p PathPolicy) constrained(level map[string]*policyNode) []x509.OID {
	initial := map[string]bool{}
	for _, id := range p.InitialSet {
		initial[policyKey(id)] = true
	}

	keys := map[string]bool{}

	if level[anyPolicyKey] != nil {
		if len(initial) > 0 && !initial[anyPolicyKey] {
			return sortedPolicyIDs(initial)
		}

		keys[anyPolicyKey] = true
	}

	seen := map[*policyNode]bool{}

	var visit func(*policyNode)

	visit = func(n *policyNode) {
		if seen[n] || n.key == anyPolicyKey {
			return
		}

		seen[n] = true
		if len(n.parents) == 1 && n.parents[0].key == anyPolicyKey {
			if len(initial) == 0 || initial[anyPolicyKey] || initial[n.key] {
				keys[n.key] = true
			}

			return
		}

		for _, parent := range n.parents {
			visit(parent)
		}
	}
	for _, n := range level {
		visit(n)
	}

	return sortedPolicyIDs(keys)
}

func sortedPolicyIDs(set map[string]bool) []x509.OID {
	keys := make([]string, 0, len(set))
	for k := range set {
		keys = append(keys, k)
	}

	slices.Sort(keys)

	out := make([]x509.OID, len(keys))
	for i, k := range keys {
		_ = out[i].UnmarshalBinary([]byte(k))
	}

	return out
}
