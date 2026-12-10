package idp

import (
	"github.com/skarm/xmlsec/saml/metadata"
	"github.com/skarm/xmlsec/saml/protocol"
)

func (i *IdentityProvider) issueIdentifierAllowed(authentication *Authentication, requested string, own, other *metadata.Role) bool {
	if authentication.BaseID.Valid() {
		return i.c.BaseIDs != nil && (requested == "" || requested == protocol.NameIDUnspecified || requested == protocol.NameIDEncrypted)
	}

	if authentication.NameIDFormat == "" {
		authentication.NameIDFormat = protocol.NameIDUnspecified
	}

	format := authentication.NameIDFormat

	return nameIDPolicyAllows(requested, format) &&
		(len(own.NameIDFormats()) == 0 || contains(own.NameIDFormats(), format)) &&
		(len(other.NameIDFormats()) == 0 || contains(other.NameIDFormats(), format))
}
