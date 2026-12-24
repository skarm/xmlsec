package protocol

import (
	"context"
	"crypto"
	"slices"
	"time"

	"github.com/skarm/xmlsec/saml/schema"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/saml/binding"
	"github.com/skarm/xmlsec/saml/internal/profile"
	"github.com/skarm/xmlsec/saml/internal/xmlsig"
	"github.com/skarm/xmlsec/saml/internal/xmlutil"
)

// AssertionData supplies identity claims for an assertion. The application must
// establish these claims through its authentication and authorization decisions;
// constructing this value does not authenticate a user.
type AssertionData struct {
	// Attester optionally identifies a presenter acting for the subject.
	// It is distinct from the login identifier and is omitted when nil.
	Attester *NameIdentifier
	// Locality is advisory and does not replace the recipient address.
	Locality *SubjectLocality
	// Declaration carries authentication context details.
	Declaration ContextDeclaration
	// OneTimeUse asks the relying party to consume the assertion once.
	OneTimeUse bool
	// Advice supplies an optional saml:Advice container. Supply channel
	// bindings separately. References are never dereferenced.
	Advice *document.Document
	// ID is the required assertion XML ID. It must differ from the response ID.
	ID string
	// NameID is the nonempty subject identifier established by the application.
	NameID string
	// NameIDFormat is the identifier format URI. Empty selects NameIDUnspecified.
	NameIDFormat string
	// BaseID selects an application-provided XML identifier with a registered
	// concrete schema type. It is mutually exclusive with NameID and its fields.
	BaseID document.Element
	// NameQualifier, SPNameQualifier and SPProvidedID retain the identifier
	// established by name identifier management, including the SP's current alias.
	NameQualifier, SPNameQualifier, SPProvidedID string
	// NotBefore is the required inclusive start of assertion validity.
	NotBefore time.Time
	// NotOnOrAfter is the required exclusive end of assertion validity.
	NotOnOrAfter time.Time
	// AuthnInstant is the required time at which the subject was authenticated.
	AuthnInstant time.Time
	// AuthnContext is the required authentication context class URI.
	AuthnContext string
	// AuthenticatingAuthorities retains the ordered authenticating IdP chain.
	AuthenticatingAuthorities []string
	// ProxyRestriction limits the use of this assertion to issue another one.
	ProxyRestriction *ProxyRestriction
	// SessionIndex is an optional identifier for the authenticated session.
	SessionIndex string
	// SessionNotOnOrAfter is the optional exclusive end of session validity. Zero omits it.
	SessionNotOnOrAfter time.Time
	// Attributes contains application-authorized string attributes for the subject.
	Attributes []Attribute
	// ChannelBindings signals IdP verification of the matching signed request's
	// transport bindings. Only set this after the ECP comparison succeeded.
	ChannelBindings []ChannelBinding
	// HolderOfKeyCertificate selects HoK instead of bearer confirmation. The
	// application must establish possession and its association with the subject.
	HolderOfKeyCertificate []byte
}

// Response supplies the envelope and assertion for a successful SAML response.
type Response struct {
	// Extensions optionally supplies unique, foreign-namespace text elements
	// in a samlp:Extensions container before Status.
	Extensions *document.Document
	// Schemas optionally checks Web SSO XML against the pinned OASIS schemas.
	Schemas *schema.Set
	// Status optionally supplies successful diagnostics. Errors require SignStatusResponse.
	Status Status
	// Consent is the issuer’s own statement. Empty omits the attribute.
	Consent Consent
	// ID is the required response XML ID.
	ID string
	// Issuer is the issuing identity provider's entity identifier URI.
	Issuer string
	// Audience is the intended service provider's entity identifier URI.
	Audience string
	// Destination is the trusted assertion consumer endpoint URL.
	Destination string
	// InResponseTo is the XML ID of the soliciting authentication request.
	InResponseTo string
	// IssueInstant is the required issuance time for the response and assertion.
	IssueInstant time.Time
	// Assertion supplies the authenticated identity claims to sign.
	Assertion AssertionData
	// BaseIDs selects the exact custom BaseID types permitted for issuance.
	BaseIDs *BaseIDPolicy
	// Limits bounds assertion times and attributes during creation and self-verification.
	Limits Limits
	// Encryption selects encrypted assertion, identifier and/or attributes.
	// Nil produces the existing signed plaintext response.
	Encryption *EncryptionOptions
	// SOAPContext signs the assertion in the SOAP envelope namespace context.
	// Set this before signing when the response will be carried by SOAP/PAOS,
	// especially for Inclusive C14N. It does not itself wrap the response.
	SOAPContext bool
	unsolicited bool
}

// SignResponse signs the Assertion, then the enclosing Response, and verifies
// both again. No envelope-only POST assertion is generated.
func SignResponse(ctx context.Context, s Response, key SigningKey) (*document.Document, error) {
	k, e := signing(key)
	if e != nil {
		return nil, e
	}

	if ctx == nil {
		return nil, ErrProfile
	}

	root, e := responseHeader(s)
	if e != nil {
		return nil, e
	}

	extensions, e := appendResponseExtensions(root, s.Extensions)
	if e != nil {
		return nil, e
	}

	status, e := statusNode(s.Status)
	if e != nil {
		return nil, e
	}

	xmlutil.Add(root, status)

	a, e := assertionNode(ctx, s)
	if e != nil {
		return nil, e
	}

	xmlutil.Add(root, a)

	d, e := xmlutil.Document(ctx, root)
	if e != nil {
		return nil, e
	}

	encryption, e := CloneEncryption(s.Encryption)
	if e != nil || encryption != nil && encryption.Recipient == nil {
		return nil, ErrEncryption
	}
	// Check the same semantic rules before encryption makes fields opaque to
	// the producer. Signature generation independently self-verifies its bytes.
	if e := validateProducedAssertion(ctx, d, s); e != nil {
		return nil, e
	}

	if encryption != nil {
		d, e = encryptAssertionContents(ctx, d, encryption)
		if e != nil {
			return nil, e
		}
	}

	protectNamespaces := s.Assertion.BaseID.Valid() || slices.ContainsFunc(s.Assertion.Attributes, typedAttribute)

	d, e = signResponseAssertion(ctx, d, k, key, protectNamespaces, encryption)
	if e != nil {
		return nil, e
	}

	if protectNamespaces {
		k.InclusivePrefixes = namespaceSigningKey(d.Root(), key).InclusivePrefixes
	}

	d, e = xmlsig.Sign(ctx, d, d.Root(), k, true)
	if e != nil {
		return nil, e
	}

	if s.Schemas != nil {
		if _, err := s.Schemas.Validate(ctx, d); err != nil {
			return nil, err
		}
	}

	if encryption == nil {
		_, e = VerifyResponse(ctx, d, []crypto.PublicKey{verificationKey(key)}, ResponseOptions{ExpectedAttester: s.Assertion.Attester, AllowedExtensions: extensions, AdviceKeys: key.PreserveKeys, AllowContextDeclaration: true, AllowUUIDXML: true, Issuer: s.Issuer, Audience: s.Audience, Destination: s.Destination, ExpectedRequestID: s.InResponseTo, At: s.IssueInstant, Limits: s.Limits, Policy: key.Policy, producedCertificate: s.Assertion.HolderOfKeyCertificate, unsolicited: s.unsolicited, AllowProxyRestriction: s.Assertion.ProxyRestriction != nil, BaseIDs: s.BaseIDs})
		if e != nil {
			return nil, e
		}
	}

	return d, nil
}

func responseHeader(s Response) (*tree.Node, error) {
	if !profile.ID(s.ID) || !profile.ID(s.Assertion.ID) || s.ID == s.Assertion.ID || !validResponseCorrelation(s.InResponseTo, s.unsolicited) || !profile.URI(s.Issuer) || !profile.URI(s.Audience) || !profile.Endpoint(s.Destination, true) || s.IssueInstant.IsZero() {
		return nil, ErrProfile
	}

	root := xmlutil.Node(prefixProtocol, ProtocolNamespace, lexicon.SAMLElementResponse)

	root.NS = []tree.Namespace{{Prefix: prefixProtocol, URI: ProtocolNamespace}, {Prefix: prefixAssertion, URI: AssertionNamespace}, {Prefix: lexicon.PrefixDSig, URI: xmlutil.DS}}
	if s.SOAPContext {
		root.NS = append(root.NS, tree.Namespace{Prefix: prefixSOAP, URI: binding.SOAPNamespace})
	}

	for _, v := range [][2]string{{lexicon.SAMLAttrID, s.ID}, {nameVersion, version20}, {nameIssueInstant, profile.Time(s.IssueInstant)}, {nameDestination, s.Destination}} {
		xmlutil.Set(root, v[0], v[1])
	}

	if err := setConsent(root, s.Consent); err != nil {
		return nil, err
	}

	if !s.unsolicited {
		xmlutil.Set(root, nameInResponseTo, s.InResponseTo)
	}

	issue := xmlutil.Node(prefixAssertion, AssertionNamespace, xmlNameIssuer)
	xmlutil.Text(issue, s.Issuer)
	xmlutil.Add(root, issue)

	if s.Status.Code != "" && s.Status.Code != Success {
		return nil, ErrProfile
	}

	return root, nil
}

func appendResponseExtensions(root *tree.Node, extensions *document.Document) ([]document.Name, error) {
	if extensions == nil {
		return nil, nil
	}

	names, err := extensionNames(extensions.Root())
	if err != nil {
		return nil, err
	}

	appendDocument(root, extensions)

	return names, nil
}

func signResponseAssertion(ctx context.Context, d *document.Document, k xmlsig.SigningKey, key SigningKey, protectNamespaces bool, encryption *EncryptionOptions) (*document.Document, error) {
	target, e := xmlutil.Direct(d.Root(), xmlutil.Name(AssertionNamespace, nameAssertion))
	if e != nil {
		return nil, e
	}

	if protectNamespaces {
		k.InclusivePrefixes = namespaceSigningKey(target, key).InclusivePrefixes
	}

	d, e = xmlsig.Sign(ctx, d, target, k, true)
	if e != nil {
		return nil, e
	}

	if encryption != nil && encryption.Targets&EncryptAssertion != 0 {
		target, e = xmlutil.Direct(d.Root(), xmlutil.Name(AssertionNamespace, nameAssertion))
		if e != nil {
			return nil, e
		}

		d, e = encryptSAML(ctx, d, target, xmlNameEncryptedAssertion, encryption)
		if e != nil {
			return nil, e
		}
	}

	return d, nil
}

func assertionNode(ctx context.Context, s Response) (*tree.Node, error) {
	a := s.Assertion

	l, err := normalize(s.Limits)
	if err != nil {
		return nil, err
	}

	if a.NotBefore.IsZero() || a.NotOnOrAfter.IsZero() || a.AuthnInstant.IsZero() || (a.AuthnContext != "" && !profile.URI(a.AuthnContext) || a.AuthnContext == "" && !a.Declaration.Inline.Valid() && a.Declaration.Reference == "") || timeWindow(a.NotBefore, a.NotOnOrAfter, s.IssueInstant, l) != nil || len(a.Attributes) > l.MaxAttributes {
		return nil, ErrProfile
	}

	id, err := assertionIdentifierNode(ctx, s, l.MaxValueBytes)
	if err != nil {
		return nil, err
	}

	node := xmlutil.Node(prefixAssertion, AssertionNamespace, nameAssertion)
	xmlutil.Set(node, lexicon.SAMLAttrID, a.ID)
	xmlutil.Set(node, nameVersion, version20)
	xmlutil.Set(node, nameIssueInstant, profile.Time(s.IssueInstant))

	issuer := xmlutil.Node(prefixAssertion, AssertionNamespace, xmlNameIssuer)
	xmlutil.Text(issuer, s.Issuer)
	xmlutil.Add(node, issuer)

	subject := xmlutil.Node(prefixAssertion, AssertionNamespace, xmlNameSubject)
	xmlutil.Add(subject, id)

	conf, err := confirmationNode(s)
	if err != nil {
		return nil, err
	}

	xmlutil.Add(subject, conf)
	xmlutil.Add(node, subject)

	conditions := xmlutil.Node(prefixAssertion, AssertionNamespace, xmlNameConditions)
	xmlutil.Set(conditions, nameNotBefore, profile.Time(a.NotBefore))
	xmlutil.Set(conditions, nameNotOnOrAfter, profile.Time(a.NotOnOrAfter))

	restriction := xmlutil.Node(prefixAssertion, AssertionNamespace, xmlNameAudienceRestriction)
	audience := xmlutil.Node(prefixAssertion, AssertionNamespace, xmlNameAudience)
	xmlutil.Text(audience, s.Audience)
	xmlutil.Add(restriction, audience)
	xmlutil.Add(conditions, restriction)

	if a.OneTimeUse {
		xmlutil.Add(conditions, xmlutil.Node(prefixAssertion, AssertionNamespace, xmlNameOneTimeUse))
	}

	if err := appendProxyRestriction(conditions, a.ProxyRestriction); err != nil {
		return nil, err
	}

	xmlutil.Add(node, conditions)

	if err := appendWebAdvice(node, a.Advice, a.ChannelBindings); err != nil {
		return nil, err
	}

	auth := xmlutil.Node(prefixAssertion, AssertionNamespace, xmlNameAuthnStatement)
	xmlutil.Set(auth, xmlNameAuthnInstant, profile.Time(a.AuthnInstant))

	if a.SessionIndex != "" {
		xmlutil.Set(auth, xmlNameSessionIndex, a.SessionIndex)
	}

	if !a.SessionNotOnOrAfter.IsZero() {
		xmlutil.Set(auth, nameSessionNotOnOrAfter, profile.Time(a.SessionNotOnOrAfter))
	}

	if err := appendWebContext(auth, a); err != nil {
		return nil, err
	}

	xmlutil.Add(node, auth)

	if len(a.Attributes) > 0 {
		statement, err := attributeStatementNode(ctx, a.Attributes, l)
		if err != nil {
			return nil, err
		}

		xmlutil.Add(node, statement)
	}

	return node, nil
}

func attributeStatementNode(ctx context.Context, attributes []Attribute, l Limits) (*tree.Node, error) {
	statement := xmlutil.Node(prefixAssertion, AssertionNamespace, xmlNameAttributeStatement)
	seen := map[[2]string]struct{}{}

	for _, v := range attributes {
		format := v.NameFormat
		if format == "" {
			format = AttributeUnspecified
		}

		key := attributeKey(v.Name, format, v.XACMLDataType != "" && v.LDAPType == "")
		if _, exists := seen[key]; v.Name == "" || len(v.Name) > maximumAttributeNameBytes || !profile.URI(format) || !validAttributeName(v.Name, format) || len(v.FriendlyName) > maximumFriendlyNameBytes || len(v.Values)+len(v.XMLValues) < 1 || len(v.Values)+len(v.XMLValues) > l.MaxValuesPerAttribute || exists {
			return nil, ErrProfile
		}

		seen[key] = struct{}{}
		attr := xmlutil.Node(prefixAssertion, AssertionNamespace, xmlNameAttribute)
		xmlutil.Set(attr, nameAttributeName, v.Name)
		xmlutil.Set(attr, xmlNameNameFormat, format)

		if v.FriendlyName != "" {
			xmlutil.Set(attr, xmlNameFriendlyName, v.FriendlyName)
		}

		if err := writeProfileAttributes(attr, v); err != nil {
			return nil, err
		}

		if len(v.XMLValues) > 0 {
			if err := appendUUIDXML(ctx, attr, v, l); err != nil {
				return nil, err
			}
		}

		for i, s := range v.Values {
			if len(s) > l.MaxValueBytes {
				return nil, ErrProfile
			}

			value := xmlutil.Node(prefixAssertion, AssertionNamespace, xmlNameAttributeValue)
			if err := writeValueType(value, v, i); err != nil {
				return nil, err
			}

			xmlutil.Text(value, s)
			xmlutil.Add(attr, value)
		}

		xmlutil.Add(statement, attr)
	}

	return statement, nil
}

func validateProducedAssertion(ctx context.Context, d *document.Document, s Response) error {
	plain, e := xmlutil.Direct(d.Root(), xmlutil.Name(AssertionNamespace, nameAssertion))
	if e != nil {
		return e
	}

	l, e := normalize(s.Limits)
	if e != nil {
		return e
	}

	if _, e = parseAssertion(ctx, plain, ResponseOptions{ExpectedAttester: s.Assertion.Attester, AllowContextDeclaration: true, AllowUUIDXML: true, Issuer: s.Issuer, Audience: s.Audience, Destination: s.Destination, ExpectedRequestID: s.InResponseTo, At: s.IssueInstant, AllowUnsignedAssertion: true, producedCertificate: s.Assertion.HolderOfKeyCertificate, unsolicited: s.unsolicited, AllowProxyRestriction: s.Assertion.ProxyRestriction != nil, BaseIDs: s.BaseIDs}, l); e != nil {
		return e
	}

	return nil
}

func appendNameQualifiers(name *tree.Node, a AssertionData) {
	for _, attr := range [][2]string{{nameNameQualifier, a.NameQualifier}, {nameSPNameQualifier, a.SPNameQualifier}, {nameSPProvidedID, a.SPProvidedID}} {
		if attr[1] != "" {
			xmlutil.Set(name, attr[0], attr[1])
		}
	}
}
