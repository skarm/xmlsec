package protocol

import (
	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/saml/internal/profile"
	"github.com/skarm/xmlsec/saml/internal/xmlutil"
)

// Consent is the message issuer's statement under SAML Core §8.4.
// It conveys no authorization. Other absolute identifiers are preserved.
type Consent string

const (
	consentPrefix = "urn:oasis:names:tc:SAML:2.0:consent:"
	// ConsentUnspecified gives no information and is the default when omitted.
	ConsentUnspecified Consent = consentPrefix + "unspecified"
	// ConsentObtained reports consent without specifying the circumstances.
	ConsentObtained Consent = consentPrefix + "obtained"
	// ConsentPrior reports consent given before the initiating action.
	ConsentPrior Consent = consentPrefix + "prior"
	// ConsentImplicit reports consent as part of a broader current action.
	ConsentImplicit Consent = consentPrefix + "current-implicit"
	// ConsentExplicit reports express consent during the current action.
	ConsentExplicit Consent = consentPrefix + "current-explicit"
	// ConsentUnavailable reports that the issuer did not obtain consent.
	ConsentUnavailable Consent = consentPrefix + "unavailable"
	// ConsentInapplicable means the issuer considers consent or reporting unnecessary.
	ConsentInapplicable Consent = consentPrefix + "inapplicable"
)

// Obtained reports whether the issuer claims to have obtained consent.
// A false result can also mean unknown or inapplicable.
func (c Consent) Obtained() bool {
	switch c {
	case ConsentObtained, ConsentPrior, ConsentImplicit, ConsentExplicit:
		return true
	}

	return false
}

func setConsent(n *tree.Node, c Consent) error {
	if c == "" {
		return nil
	}

	if !profile.URI(string(c)) {
		return ErrProfile
	}

	xmlutil.Set(n, xmlNameConsent, string(c))

	return nil
}

func readConsent(root document.Element) (Consent, error) {
	v, ok := root.Attribute(document.Name{Local: xmlNameConsent})
	if !ok {
		return ConsentUnspecified, nil
	}

	if !profile.URI(v) {
		return "", ErrProfile
	}

	return Consent(v), nil
}

// Consent returns the authenticated request issuer's statement.
func (r *VerifiedRequest) Consent() Consent { return r.consent }

// Consent returns the response issuer's statement. An unsigned envelope
// cannot supply a statement, even when its assertion was signed.
func (r *VerifiedAssertion) Consent() Consent { return r.consent }
