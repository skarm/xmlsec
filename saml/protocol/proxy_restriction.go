package protocol

import (
	"slices"
	"strconv"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/saml/internal/profile"
	"github.com/skarm/xmlsec/saml/internal/xmlutil"
)

const (
	nameWebProxyRestriction   = "ProxyRestriction"
	nameProxyRestrictionCount = "Count"
)

// ProxyRestriction contains constraints on assertions derived from this one.
// A nil Count imposes no hop ceiling. An empty audience list allows any audience.
type ProxyRestriction struct {
	Count     *uint16
	Audiences []string
}

// ProxyRestriction returns the authenticated restrictions on further issuance.
func (r *VerifiedAssertion) ProxyRestriction() *ProxyRestriction {
	if r == nil || r.proxyRestriction == nil {
		return nil
	}

	cloned := *r.proxyRestriction

	cloned.Audiences = slices.Clone(cloned.Audiences)
	if cloned.Count != nil {
		cloned.Count = new(*cloned.Count)
	}

	return &cloned
}

// AuthenticatingAuthorities returns the ordered, authenticated AuthnContext list.
func (r *VerifiedAssertion) AuthenticatingAuthorities() []string {
	if r == nil {
		return nil
	}

	return slices.Clone(r.authenticatingAuthorities)
}

func appendProxyRestriction(parent *tree.Node, restriction *ProxyRestriction) error {
	if restriction == nil {
		return nil
	}

	if len(restriction.Audiences) > maximumProxyPeers {
		return ErrProfile
	}

	if _, err := profile.CloneEntityAllowlist(restriction.Audiences); err != nil {
		return ErrProfile
	}

	n := xmlutil.Node(prefixAssertion, AssertionNamespace, nameWebProxyRestriction)
	if restriction.Count != nil {
		xmlutil.Set(n, nameProxyRestrictionCount, strconv.FormatUint(uint64(*restriction.Count), 10))
	}

	for _, audience := range restriction.Audiences {
		appendProxyText(n, prefixAssertion, AssertionNamespace, xmlNameAudience, audience)
	}

	xmlutil.Add(parent, n)

	return nil
}

func readProxyRestriction(e document.Element) (*ProxyRestriction, error) {
	children, err := xmlutil.Children(e)
	if err != nil || len(children) > maximumProxyPeers || xmlutil.Attrs(e, nil, []string{nameProxyRestrictionCount}) != nil {
		return nil, ErrProfile
	}

	restriction := &ProxyRestriction{Audiences: make([]string, 0, len(children))}

	if raw, present := e.Attribute(document.Name{Local: nameProxyRestrictionCount}); present {
		count, err := profile.Index(raw)
		if err != nil {
			return nil, ErrProfile
		}

		restriction.Count = &count
	}

	for _, child := range children {
		if child.Name() != xmlutil.Name(AssertionNamespace, xmlNameAudience) {
			return nil, ErrProfile
		}

		audience, err := xmlutil.Simple(child, maximumURITextBytes)
		if err != nil {
			return nil, err
		}

		restriction.Audiences = append(restriction.Audiences, audience)
	}

	if _, err := profile.CloneEntityAllowlist(restriction.Audiences); err != nil {
		return nil, ErrProfile
	}

	return restriction, nil
}
