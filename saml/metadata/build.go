package metadata

import (
	"context"
	"crypto"
	"errors"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/signature"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/saml/internal/profile"
	"github.com/skarm/xmlsec/saml/internal/xmlsig"
	"github.com/skarm/xmlsec/saml/internal/xmlutil"
	"github.com/skarm/xmlsec/xmldsig"
)

// Suggested prefix used by metadata construction. Parsing accepts other prefixes and checks the metadata namespace instead.
const (
	prefixMetadata = "md"
)

// KeyDescriptor advertises one key for signing, encryption or both uses.
type KeyDescriptor struct {
	// Use is signing, encryption or empty for both uses.
	Use string
	// KeyValue emits a ds:KeyValue. When both forms are present their keys must match.
	KeyValue crypto.PublicKey
	// CertificateDER is the DER certificate advertised for this key. It does not establish
	// trust.
	CertificateDER []byte
}

// RoleDescriptor supplies keys, endpoints and signature requirements for a supported
// SAML role.
type RoleDescriptor struct {
	// AdditionalProtocols advertises other protocol URIs alongside SAML 2.0.
	AdditionalProtocols []string
	// ID is the optional XML identifier of the role.
	ID string
	// ErrorURL identifies operator support information, never a delivery endpoint.
	ErrorURL string
	// CacheDuration optionally narrows the enclosing metadata cache duration.
	CacheDuration time.Duration
	// AttributeProfiles lists attribute profile URIs for IdP or attribute authority roles.
	AttributeProfiles []string
	// AdvertisedAttributes declares possible SAML Attribute elements for these roles.
	AdvertisedAttributes []document.Element
	// AttributeServices lists the SP services requesting attributes.
	AttributeServices []AttributeConsumingService
	// Details supplies optional role-specific descriptive metadata.
	Details Details
	// Keys lists certificates advertised for this role and their intended uses.
	Keys []KeyDescriptor
	// Endpoints maps metadata element local names, such as [AssertionConsumerService],
	// to their endpoint declarations.
	Endpoints map[string][]Endpoint
	// NameIDFormats lists supported subject identifier format URIs.
	NameIDFormats []string
	// ValidUntil, when nonzero, narrows the entity's validity period.
	ValidUntil time.Time
	// AuthnRequestsSigned declares that this SP signs its authentication requests.
	AuthnRequestsSigned bool
	// WantAuthnRequestsSigned declares that this IdP requests signed authentication
	// requests.
	WantAuthnRequestsSigned bool
	// WantAssertionsSigned declares that this SP requires signed assertions.
	WantAssertionsSigned bool
}

// EntityDescriptor supplies an entity identifier, expiration and optional SSO
// provider and authority roles.
type EntityDescriptor struct {
	// Affiliation describes a federation of members in place of entity roles.
	Affiliation *AffiliationDescriptor
	// Details supplies optional descriptive metadata.
	Details Details
	// AdditionalLocations advertises supplementary metadata without fetching it.
	AdditionalLocations []AdditionalMetadataLocation
	// ID is the entity descriptor XML ID. Empty generates an unpredictable ID.
	ID string
	// EntityID is the required SAML entity identifier URI.
	EntityID string
	// ValidUntil is the required entity metadata expiration time.
	ValidUntil time.Time
	// CacheDuration optionally limits metadata caching. Zero omits the attribute.
	CacheDuration time.Duration
	// SP supplies the service provider role. Nil omits that role.
	SP *RoleDescriptor
	// IDP supplies the identity provider role. Nil omits that role.
	IDP *RoleDescriptor
	// AuthnAuthority supplies an authentication-authority role.
	AuthnAuthority *RoleDescriptor
	// AttributeAuthority supplies an attribute-authority role.
	AttributeAuthority *RoleDescriptor
	// PDP supplies an authorization-decision authority role.
	PDP *RoleDescriptor
}

// Build builds a supported metadata document with explicit validity. The returned document
// is unsigned.
func Build(ctx context.Context, s EntityDescriptor, at time.Time, o Options) (*document.Document, error) {
	var err error

	o, err = normalize(o)
	if err != nil {
		return nil, err
	}

	if ctx == nil || at.IsZero() || !s.ValidUntil.After(at) || s.ValidUntil.IsZero() || !validEntityID(s.EntityID) {
		return nil, ErrMetadata
	}

	hasRoles := s.SP != nil || s.IDP != nil || s.AuthnAuthority != nil || s.AttributeAuthority != nil || s.PDP != nil
	if hasRoles == (s.Affiliation != nil) {
		return nil, ErrMetadata
	}

	id := s.ID
	if id == "" {
		var e error

		id, e = profile.NewID()
		if e != nil {
			return nil, e
		}
	}

	if !profile.ID(id) {
		return nil, ErrMetadata
	}

	root := md(xmlNameEntityDescriptor)
	root.NS = []tree.Namespace{{Prefix: prefixMetadata, URI: Namespace}, {Prefix: lexicon.PrefixDSig, URI: xmlutil.DS}}
	xmlutil.Set(root, lexicon.SAMLAttrID, id)
	xmlutil.Set(root, xmlNameEntityID, s.EntityID)
	xmlutil.Set(root, nameValidUntil, profile.Time(s.ValidUntil))

	if err := appendCacheDuration(s.CacheDuration, root); err != nil {
		return nil, err
	}

	if s.Affiliation != nil {
		if err := s.Affiliation.appendTo(ctx, root, o); err != nil {
			return nil, err
		}
	} else if err := appendRoles(ctx, &s, root, o); err != nil {
		return nil, err
	}

	if err := s.Details.appendTo(root); err != nil {
		return nil, err
	}

	if err := appendLocations(root, s.AdditionalLocations); err != nil {
		return nil, err
	}

	d, e := xmlutil.Document(ctx, root)
	if e != nil {
		return nil, e
	}

	if _, e := d.WriteXML(ctx, io.Discard, o.MaxBytes); e != nil {
		if errors.Is(e, document.ErrLimit) {
			return nil, errors.Join(ErrMetadata, e)
		}

		return nil, e
	}

	if _, e := parse(ctx, d, at, o); e != nil {
		return nil, e
	}

	return d, nil
}

// Sign creates a root signature before the first metadata child at the supplied
// nonzero validation time. It rejects aggregates that already contain signatures.
func Sign(ctx context.Context, d *document.Document, key crypto.Signer, certificateDER []byte, method string, at time.Time, o Options) (*document.Document, error) {
	if d == nil || at.IsZero() || len(xmldsig.Signatures(d)) != 0 {
		return nil, ErrMetadata
	}

	o, e := normalize(o)
	if e != nil {
		return nil, e
	}

	if _, e := expiry(d.Root(), at, at.Add(o.MaxLifetime)); e != nil {
		return nil, e
	}

	signed, e := xmlsig.Sign(ctx, d, d.Root(), xmlsig.SigningKey{Key: key, CertificateDER: certificateDER, Method: method, Policy: o.Policy}, false)
	if e != nil {
		return nil, e
	}

	v, e := newVerifier([]crypto.PublicKey{signature.SignerPublic(key)}, o)
	if e != nil {
		return nil, e
	}

	if _, e := signed.WriteXML(ctx, io.Discard, v.o.MaxBytes); e != nil {
		if errors.Is(e, document.ErrLimit) {
			return nil, errors.Join(ErrMetadata, e)
		}

		return nil, e
	}

	if _, e := v.verifyDocument(ctx, signed, at); e != nil {
		return nil, e
	}

	return signed, nil
}

func md(local string) *tree.Node { return xmlutil.Node(prefixMetadata, Namespace, local) }

func appendRoleEndpoints(order []string, role *RoleDescriptor, n *tree.Node, used map[string]struct{}) {
	for _, kind := range order {
		if kind == nameNameIDFormat {
			for _, f := range role.NameIDFormats {
				nf := md(kind)
				xmlutil.Text(nf, f)
				xmlutil.Add(n, nf)
			}

			continue
		}

		used[kind] = struct{}{}
		for _, ep := range role.Endpoints[kind] {
			n2 := md(kind)
			xmlutil.Set(n2, xmlNameBinding, ep.Binding)
			xmlutil.Set(n2, xmlNameLocation, ep.Location)
			endpointExtensions(n2, ep)

			if ep.ResponseLocation != "" {
				xmlutil.Set(n2, xmlNameResponseLocation, ep.ResponseLocation)
			}

			if kind == AssertionConsumerService || kind == ArtifactResolutionService {
				xmlutil.Set(n2, xmlNameIndex, strconv.Itoa(int(ep.Index)))

				if ep.DefaultSet || ep.Default {
					xmlutil.Set(n2, xmlNameIsDefault, strconv.FormatBool(ep.Default))
				}
			}

			xmlutil.Add(n, n2)
		}
	}
}

func appendCacheDuration(duration time.Duration, root *tree.Node) error {
	const (
		decimalRadix         = 10
		maximumCacheDuration = 365 * 24 * time.Hour
		nanosecondsPerSecond = int64(time.Second)
	)

	if duration != 0 {
		if duration <= 0 || duration > maximumCacheDuration {
			return ErrMetadata
		}

		secs := duration / time.Second
		frac := duration % time.Second

		value := strconv.FormatInt(int64(secs), decimalRadix)
		if frac != 0 {
			value += "." + strings.TrimRight(strconv.FormatInt(int64(frac)+nanosecondsPerSecond, decimalRadix)[1:], "0")
		}

		xmlutil.Set(root, nameCacheDuration, "PT"+value+"S")
	}

	return nil
}

func appendRoles(ctx context.Context, s *EntityDescriptor, root *tree.Node, o Options) error {
	remaining := o.MaxBytes

	for _, r := range []struct {
		kind RoleType
		spec *RoleDescriptor
	}{{IdentityProvider, s.IDP}, {ServiceProvider, s.SP}, {AuthenticationAuthority, s.AuthnAuthority}, {AttributeAuthority, s.AttributeAuthority}, {PolicyDecisionPoint, s.PDP}} {
		if r.spec == nil {
			continue
		}

		if err := r.spec.appendRole(ctx, root, r.kind, o, &remaining); err != nil {
			return err
		}
	}

	return nil
}

func (r *RoleDescriptor) appendRole(ctx context.Context, root *tree.Node, kind RoleType, o Options, remaining *int) error {
	if len(r.Keys) > o.MaxKeysPerRole || validateEndpointExtensionValues(r.Endpoints) != nil {
		return ErrMetadata
	}

	if (kind != ServiceProvider && (r.AuthnRequestsSigned || r.WantAssertionsSigned)) || (kind != IdentityProvider && r.WantAuthnRequestsSigned) {
		return ErrMetadata
	}

	n := md(string(kind))
	if r.ID != "" {
		xmlutil.Set(n, lexicon.SAMLAttrID, r.ID)
	}

	if r.ErrorURL != "" {
		xmlutil.Set(n, xmlNameErrorURL, r.ErrorURL)
	}

	if err := appendCacheDuration(r.CacheDuration, n); err != nil {
		return err
	}

	if len(r.AdditionalProtocols) >= maxDetails {
		return ErrMetadata
	}

	for _, uri := range r.AdditionalProtocols {
		if !profile.URI(uri) || len(uri) > maxDetailBytes {
			return ErrMetadata
		}
	}

	xmlutil.Set(n, xmlNameProtocolSupportEnumeration, strings.Join(append([]string{Protocol}, r.AdditionalProtocols...), " "))

	if !r.ValidUntil.IsZero() {
		xmlutil.Set(n, nameValidUntil, profile.Time(r.ValidUntil))
	}

	switch kind {
	case IdentityProvider:
		xmlutil.Set(n, xmlNameWantAuthnRequestsSigned, strconv.FormatBool(r.WantAuthnRequestsSigned))
	case ServiceProvider:
		xmlutil.Set(n, xmlNameAuthnRequestsSigned, strconv.FormatBool(r.AuthnRequestsSigned))
		xmlutil.Set(n, xmlNameWantAssertionsSigned, strconv.FormatBool(r.WantAssertionsSigned))
	}

	for _, k := range r.Keys {
		if err := k.appendTo(ctx, n); err != nil {
			return err
		}
	}

	if err := r.Details.appendTo(n); err != nil {
		return err
	}

	order := roleEndpointOrder(kind)

	used := map[string]struct{}{}

	appendRoleEndpoints(order, r, n, used)

	if err := r.appendAttributes(ctx, n, kind, remaining); err != nil {
		return err
	}

	if len(r.AttributeServices) > maxDetails || kind != ServiceProvider && len(r.AttributeServices) != 0 {
		return ErrMetadata
	}

	for _, service := range r.AttributeServices {
		if err := service.appendTo(ctx, n, remaining); err != nil {
			return err
		}
	}

	for kind := range r.Endpoints {
		if _, exists := used[kind]; !exists {
			return ErrMetadata
		}
	}

	xmlutil.Add(root, n)

	return nil
}
