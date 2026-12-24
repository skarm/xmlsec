package protocol

import (
	"slices"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/saml/internal/profile"
	"github.com/skarm/xmlsec/saml/internal/xmlutil"
)

// Extensions returns the authenticated, application-specific request extensions.
// ECP channel bindings are available separately through ChannelBindings.
func (r *VerifiedRequest) Extensions() document.Element {
	if r == nil {
		return document.Element{}
	}

	return r.extensions
}

// ResponseExtensions returns application extensions from the signed response.
// Values are plain text. They do not identify a principal or grant access.
func (r *VerifiedAssertion) ResponseExtensions() document.Element {
	if r == nil {
		return document.Element{}
	}

	return r.extensions
}

// Restrict application extensions to unambiguous text. In particular these
// values are not interpreted as QNames, XML, references or channel bindings.
func extensionNames(e document.Element) ([]document.Name, error) {
	const maxValue = 4096

	if err := validateExtensions(e); err != nil {
		return nil, err
	}

	children := e.Children()

	names := make([]document.Name, 0, len(children))
	for _, child := range children {
		n := child.Name()
		switch n.Space {
		case AssertionNamespace, ChannelBindingNamespace, xmlutil.DS, tree.XMLNamespace, tree.XMLNSNamespace:
			return nil, ErrProfile
		}

		if !profile.URI(n.Space) || slices.Contains(names, n) || len(child.Attributes()) != 0 {
			return nil, ErrProfile
		}

		if _, err := xmlutil.SimpleText(child, maxValue); err != nil {
			return nil, ErrProfile
		}

		names = append(names, n)
	}

	return names, nil
}

func checkWebExtensions(e document.Element, allowed []document.Name) error {
	if len(allowed) == 0 {
		return ErrProfile
	}

	names, err := extensionNames(e)
	if err != nil {
		return err
	}

	for _, name := range names {
		if !slices.Contains(allowed, name) {
			return ErrProfile
		}
	}

	return nil
}
