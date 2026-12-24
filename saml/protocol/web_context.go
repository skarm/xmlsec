package protocol

import (
	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/saml/internal/profile"
	"github.com/skarm/xmlsec/saml/internal/xmlutil"
)

const (
	localityName    = "SubjectLocality"
	localityDNS     = "DNSName"
	declarationName = "AuthnContextDecl"
)

// SubjectLocality describes the issuer's advisory observation. Neither field
// is a recipient address check or a trusted channel binding.
type SubjectLocality struct {
	Address string
	DNSName string
}

// ContextDeclaration supplies an inline saml:AuthnContextDecl or an opaque
// reference to a declaration. Neither form triggers external retrieval.
type ContextDeclaration struct {
	Inline    document.Element
	Reference string
}

// SubjectLocality returns a copy of the optional signed observation.
func (r *VerifiedAssertion) SubjectLocality() *SubjectLocality {
	if r == nil || r.locality == nil {
		return nil
	}

	local := *r.locality

	return &local
}

// ContextDeclaration returns the optional declaration as signed XML or a URI.
// The application decides which authentication methods it recognizes.
func (r *VerifiedAssertion) ContextDeclaration() ContextDeclaration { return r.declaration }

func appendWebContext(auth *tree.Node, a AssertionData) error {
	if a.Locality != nil {
		local := xmlutil.Node(prefixAssertion, AssertionNamespace, localityName)
		if a.Locality.Address != "" {
			xmlutil.Set(local, nameAddress, a.Locality.Address)
		}

		if a.Locality.DNSName != "" {
			xmlutil.Set(local, localityDNS, a.Locality.DNSName)
		}

		xmlutil.Add(auth, local)
	}

	ac := xmlutil.Node(prefixAssertion, AssertionNamespace, xmlNameAuthnContext)
	if a.AuthnContext != "" {
		appendProxyText(ac, prefixAssertion, AssertionNamespace, xmlNameAuthnContextClassRef, a.AuthnContext)
	}

	decl := a.Declaration
	if decl.Inline.Valid() {
		if decl.Reference != "" || decl.Inline.Name() != xmlutil.Name(AssertionNamespace, declarationName) {
			return ErrProfile
		}

		_, node := tree.Unwrap(decl.Inline)
		xmlutil.Add(ac, tree.ImportSubtree(node))
	} else if decl.Reference != "" {
		if !profile.URI(decl.Reference) {
			return ErrProfile
		}

		appendProxyText(ac, prefixAssertion, AssertionNamespace, xmlNameAuthnContextDeclRef, decl.Reference)
	} else if a.AuthnContext == "" {
		return ErrProfile
	}

	for _, authority := range a.AuthenticatingAuthorities {
		if !profile.URI(authority) {
			return ErrProfile
		}

		appendProxyText(ac, prefixAssertion, AssertionNamespace, xmlNameAuthenticatingAuthority, authority)
	}

	xmlutil.Add(auth, ac)

	return nil
}

func parseWebContext(a document.Element, o ResponseOptions, r *VerifiedAssertion) error {
	cs, err := xmlutil.Children(a)
	if err != nil {
		return ErrProfile
	}

	if len(cs) > 0 && cs[0].Name() == xmlutil.Name(AssertionNamespace, localityName) {
		local := cs[0]
		if xmlutil.Attrs(local, nil, []string{nameAddress, localityDNS}) != nil || !xmlutil.EmptyContent(local) {
			return ErrProfile
		}

		r.locality = &SubjectLocality{Address: xmlutil.Attr(local, nameAddress), DNSName: xmlutil.Attr(local, localityDNS)}
		cs = cs[1:]
	}

	if len(cs) != 1 || cs[0].Name() != xmlutil.Name(AssertionNamespace, xmlNameAuthnContext) || xmlutil.Attrs(cs[0], nil, nil) != nil || validateAuthenticationContext(cs[0]) != nil {
		return ErrProfile
	}

	elems := cs[0].Children()
	if elems[0].Name() == xmlutil.Name(AssertionNamespace, xmlNameAuthnContextClassRef) {
		r.contextClass = elems[0].Text()
		elems = elems[1:]
	}

	if len(o.ExpectedAuthnContexts) > 0 && (r.contextClass == "" || !allowed(r.contextClass, o.ExpectedAuthnContexts)) {
		return ErrConditions
	}

	if len(elems) > 0 && elems[0].Name() != xmlutil.Name(AssertionNamespace, xmlNameAuthenticatingAuthority) {
		if !o.AllowContextDeclaration {
			return ErrProfile
		}

		if elems[0].Name().Local == declarationName {
			r.declaration.Inline = elems[0]
		} else {
			r.declaration.Reference = elems[0].Text()
		}

		elems = elems[1:]
	}

	const maximumAuthorities = 8
	if len(elems) > maximumAuthorities {
		return ErrProfile
	}

	for _, elem := range elems {
		r.authenticatingAuthorities = append(r.authenticatingAuthorities, elem.Text())
	}

	return nil
}
