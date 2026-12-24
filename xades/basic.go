package xades

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"mime"
	"strings"
	"time"

	"github.com/skarm/xmlsec/c14n"
	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/nilcheck"
	"github.com/skarm/xmlsec/internal/signature"
	"github.com/skarm/xmlsec/internal/streamio"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/internal/x509cert"
	"github.com/skarm/xmlsec/internal/xmltime"
	"github.com/skarm/xmlsec/pki"
	"github.com/skarm/xmlsec/reference"
	"github.com/skarm/xmlsec/xmldsig"
)

const (
	defaultDataReferenceID = "data-reference"
	defaultIDAttribute     = "ID"
	base64CancellationMask = 4095
	base64LexicalReadBytes = 4096
	maximumIDBytes         = 256
)

const (
	// Namespace is the XAdES 1.3.2 namespace URI.
	Namespace = "http://uri.etsi.org/01903/v1.3.2#"
	// SignedPropertiesType is the XAdES SignedProperties reference type URI.
	SignedPropertiesType = "http://uri.etsi.org/01903#SignedProperties"
)

var (
	// ErrProfile reports unsupported or invalid basic enveloped XAdES profile.
	ErrProfile = errors.New("unsupported or invalid basic enveloped XAdES profile")
	// ErrCertificate reports XAdES signing certificate binding mismatch.
	ErrCertificate = errors.New("XAdES signing certificate binding mismatch")
)

// SignOptions sets identifiers, algorithms and claimed signing time for the closed
// basic enveloped XAdES profile.
type SignOptions struct {
	// SignaturePolicy optionally signs an implied policy or explicit identifier.
	SignaturePolicy *BasicSignaturePolicy
	// ProductionPlace optionally includes a signed SignatureProductionPlaceV2.
	ProductionPlace ProductionPlace
	// AdditionalCertificateDigests selects up to 16 ordered SHA-256 digests
	// of DER path certificates following the signer. These grant no trust.
	// By default SigningCertificateV2 contains only the signer.
	AdditionalCertificateDigests [][sha256.Size]byte
	// SignatureID is the generated Signature Id. Empty selects "signature".
	SignatureID string
	// SignedPropertiesID is the generated SignedProperties Id. Empty selects
	// "signed-properties".
	SignedPropertiesID string
	// DataReferenceID is the data Reference Id. Empty selects "data-reference".
	DataReferenceID string
	// SignatureMethod is required, for example xmldsig.ECDSASHA256.
	SignatureMethod string
	// ClaimedSigningTime is required and serialized in UTC. This signer claim is not a
	// trusted timestamp.
	ClaimedSigningTime time.Time
	// MIMEType defaults to application/xml.
	MIMEType string
	// IDAttribute selects the application root attribute; zero uses unqualified ID.
	IDAttribute document.Name
	// Policy sets permitted signature and digest algorithms and key limits.
	Policy xmldsig.Policy
}

// VerifyOptions sets the application ID attribute and signature algorithms for closed
// basic XAdES verification.
type VerifyOptions struct {
	// VerifyLocalDigestsFirst checks the two local reference digests before
	// SignatureValue. It does not enable any external processing.
	VerifyLocalDigestsFirst bool
	// AllowSignaturePolicy permits a signed implied or explicit policy.
	AllowSignaturePolicy bool
	// PolicyDocument supplies offline bytes for an explicit policy digest.
	PolicyDocument []byte
	// AdditionalCertificateDigests selects up to 16 ordered SHA-256 digests
	// of DER path certificates following the signer. These grant no trust.
	// By default SigningCertificateV2 contains only the signer.
	AdditionalCertificateDigests [][sha256.Size]byte
	// Claims optionally restricts the signed time, place and data format.
	Claims BasicClaimConstraints
	// IDAttribute selects the application ID attribute; it is never inferred from a schema.
	IDAttribute document.Name
	// Policy sets permitted signature and digest algorithms and key limits.
	Policy xmldsig.Policy
}

// BasicResult authenticates the profile's signed properties with the explicitly
// supplied certificate's key. It does not check certificate dates, PKIX trust,
// revocation, claimed time, legal status or other AdES evidence.
type BasicResult struct {
	creationPolicy CreationPolicyID
	place          ProductionPlace
	// signature retains the verified XML signature and reference results.
	signature *xmldsig.SignatureResult
	// properties identifies the authenticated SignedProperties element.
	properties document.Element
	// certificate retains the exact signer certificate bound by signed properties.
	certificate []byte
	// claimedTime is the signed signing-time claim, not an independently trusted
	// time.
	claimedTime time.Time
	// mimeType retains the authenticated data format claim when unambiguous.
	mimeType string
}

type basicPropertySet struct {
	signed    document.Element
	id        string
	signature document.Element
	data      document.Element
}

// VerifyBasicEnveloped validates the small profile described by this package.
// trustedCertificateDER is an EXTERNAL trust decision, not a candidate selected
// from KeyInfo. Certificate pinning is not PKIX; call pki.Verifier separately when
// a certificate path and revocation policy are required. Unsupported properties
// (including timestamps) are rejected rather than silently ignored/downgraded.
func VerifyBasicEnveloped(ctx context.Context, doc *document.Document, selected document.Element, trustedCertificateDER []byte, o VerifyOptions) (*BasicResult, error) {
	return verifyBasicEnveloped(ctx, doc, selected, trustedCertificateDER, o, false)
}

// Signature returns the underlying verified XML signature result.
func (r *BasicResult) Signature() *xmldsig.SignatureResult {
	if r == nil {
		return nil
	}

	return r.signature
}

// SignedProperties returns the authenticated SignedProperties handle.
func (r *BasicResult) SignedProperties() document.Element {
	if r == nil {
		return document.Element{}
	}

	return r.properties
}

// CertificateDER returns an owned copy of the certificate DER.
func (r *BasicResult) CertificateDER() []byte {
	if r == nil {
		return nil
	}

	return bytes.Clone(r.certificate)
}

// ClaimedSigningTime returns the signed claimed signing time; it is not trusted timestamp
// evidence.
func (r *BasicResult) ClaimedSigningTime() time.Time {
	if r == nil {
		return time.Time{}
	}

	return r.claimedTime
}

// MIMEType returns the signed MIME type claim.
func (r *BasicResult) MIMEType() string {
	if r == nil {
		return ""
	}

	return r.mimeType
}

// SignBasicEnveloped creates and self-verifies a new document. The input must
// have an application ID on its root and no existing Signature. Certificate DER
// is bound by SHA-256, embedded as X509Data, and must match signer's public key.
// No trust chain or revocation status is inferred from the embedded certificate.
func SignBasicEnveloped(ctx context.Context, doc *document.Document, signer crypto.Signer, certificateDER []byte, o SignOptions) (*document.Document, *BasicResult, error) {
	return signBasicEnveloped(ctx, doc, signer, certificateDER, o, nil)
}

func signBasicEnveloped(ctx context.Context, doc *document.Document, signer crypto.Signer, certificateDER []byte, o SignOptions, approval *basicApproval) (*document.Document, *BasicResult, error) {
	if ctx == nil || doc == nil || !doc.Root().Valid() || nilcheck.IsNil(signer) {
		return nil, nil, ErrProfile
	}

	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}

	c, err := cert(certificateDER)
	if err != nil {
		return nil, nil, err
	}

	if len(xmldsig.Signatures(doc)) != 0 || o.ClaimedSigningTime.IsZero() || o.ClaimedSigningTime.UTC().Year() < 1 || o.ClaimedSigningTime.UTC().Year() > maximumTimeYear {
		return nil, nil, ErrProfile
	}
	// Use a DER pin rather than relying on a provider-specific key representation.
	pin, err := pki.NewKeyPin(signature.SignerPublic(signer))
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrCertificate, err)
	}

	if err := pin.MatchCertificate(c.Raw); err != nil {
		return nil, nil, ErrCertificate
	}

	if o.SignatureID == "" {
		o.SignatureID = defaultBaselineSignatureID
	}

	if o.SignedPropertiesID == "" {
		o.SignedPropertiesID = defaultSignedPropertiesID
	}

	if o.DataReferenceID == "" {
		o.DataReferenceID = defaultDataReferenceID
	}

	for _, id := range []string{o.SignatureID, o.SignedPropertiesID, o.DataReferenceID} {
		if !tree.NCName(id) {
			return nil, nil, ErrProfile
		}
	}

	if o.MIMEType == "" {
		o.MIMEType = lexicon.MediaTypeXML
	}

	if !validMime(o.MIMEType) {
		return nil, nil, ErrProfile
	}

	idAttr := normalizeID(o.IDAttribute)

	rootID, ok := doc.Root().Attribute(idAttr)
	if !ok || !tree.NCName(rootID) {
		return nil, nil, ErrProfile
	}

	qp := xnode(nameQualifyingProperties)
	qp.NS = []tree.Namespace{{Prefix: prefixXAdES, URI: Namespace}, {Prefix: lexicon.PrefixDSig, URI: xmldsig.Namespace}}
	attr(qp, lexicon.SecurityAttrTarget, "#"+o.SignatureID)

	sp := xnode(nameSignedProperties)
	attr(sp, lexicon.SecurityAttrID, o.SignedPropertiesID)
	add(qp, sp)

	ssp := xnode(nameSignedSignatureProperties)
	add(sp, ssp)

	st := xnode(nameSigningTime)
	text(st, o.ClaimedSigningTime.UTC().Format(time.RFC3339Nano))
	add(ssp, st)

	if err := addBasicClaims(ctx, ssp, c, o); err != nil {
		return nil, nil, err
	}

	sdop := xnode(nameSignedDataObjectProperties)
	dof := xnode(nameDataObjectFormat)
	attr(dof, attrObjectReference, "#"+o.DataReferenceID)

	mt := xnode(lexicon.SecurityAttrMimeType)
	text(mt, o.MIMEType)
	add(dof, mt)
	add(sdop, dof)
	add(sp, sdop)

	propsDoc := tree.FromNodes([]*tree.Node{qp}, document.DefaultLimits())
	ex := reference.Transform{Algorithm: c14n.Exclusive}

	draft, selected, err := xmldsig.BuildTemplate(ctx, doc, doc.Root(), xmldsig.SignatureTemplate{
		ID: o.SignatureID, SignatureMethod: o.SignatureMethod, Canonicalization: ex, Certificates: [][]byte{c.Raw},
		References: []xmldsig.ReferenceTemplate{
			{ID: o.DataReferenceID, URI: "#" + rootID, Transforms: []reference.Transform{{Algorithm: reference.EnvelopedSignature}, ex}},
			{URI: "#" + o.SignedPropertiesID, Type: SignedPropertiesType, Transforms: []reference.Transform{ex}},
		},
		Objects: []xmldsig.ObjectTemplate{{XML: propsDoc}},
	})
	if err != nil {
		return nil, nil, err
	}

	object, err := childNamed(selected, ds(lexicon.DSigElementObject))
	if err != nil {
		return nil, nil, err
	}

	properties, err := childNamed(object, name(nameQualifyingProperties))
	if err != nil {
		return nil, nil, err
	}

	props, err := childNamed(properties, name(nameSignedProperties))
	if err != nil {
		return nil, nil, err
	}

	opt := profileOptions(idAttr, o.Policy, draft.Root(), props, rootID, o.SignedPropertiesID)

	if err := approval.authorize(ctx, doc.Root(), props, c.Raw, o); err != nil {
		return nil, nil, err
	}

	signed, err := xmldsig.SignTemplate(ctx, draft, selected, signer, xmldsig.TemplateSignOptions{Validation: opt})
	if err != nil {
		return nil, nil, err
	}

	result, err := VerifyBasicEnveloped(ctx, signed, xmldsig.Signatures(signed)[0], c.Raw, o.verifyOptions(idAttr))
	if err != nil {
		return nil, nil, err
	}

	return signed, result, nil
}

func localAttribute(e document.Element, k string) string {
	v, _ := e.Attribute(document.Name{Local: k})
	return v
}

// children enforces a fixed, small profile (not a general XAdES schema parser).
// Comments/PIs are ignored; application results never use their values.
func children(e document.Element, names ...document.Name) ([]document.Element, error) {
	_, n := tree.Unwrap(e)
	if n == nil {
		return nil, ErrProfile
	}

	for _, v := range n.Children {
		if v.Kind == tree.TextNode && !xmlSpace(v.Data) {
			return nil, ErrProfile
		}
	}

	a := e.Children()
	if len(a) != len(names) {
		return nil, ErrProfile
	}

	for i, n := range names {
		if a[i].Name() != n {
			return nil, ErrProfile
		}
	}

	return a, nil
}

func attrs(e document.Element, names ...string) error {
	_, n := tree.Unwrap(e)
	if n == nil || len(n.Attrs) != len(names) {
		return ErrProfile
	}

	for _, a := range n.Attrs {
		if a.Name.Space != "" {
			return ErrProfile
		}

		found := false

		for _, name := range names {
			if a.Name.Local == name {
				found = true
			}
		}

		if !found {
			return ErrProfile
		}
	}

	return nil
}

func simple(e document.Element) (string, error) {
	if len(e.Children()) != 0 || attrs(e) != nil {
		return "", ErrProfile
	}

	return e.Text(), nil
}

func decodeElementBase64(ctx context.Context, element document.Element, encodedLimit, decodedLimit int) ([]byte, error) {
	if ctx == nil || !element.Valid() || encodedLimit < 0 || decodedLimit < 0 {
		return nil, ErrProfile
	}

	_, node := tree.Unwrap(element)

	encodedLength, err := base64TextLength(ctx, node.Children, encodedLimit)
	if err != nil {
		return nil, err
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	if encodedLength > base64.StdEncoding.EncodedLen(decodedLimit) {
		return nil, ErrProfile
	}

	decoder := streamio.NewBase64Decoder(base64.StdEncoding.Strict(), &base64TextReader{ctx: ctx, nodes: node.Children})
	reader := &streamio.Reader{Context: ctx, Source: decoder, Limit: int64(decodedLimit), LimitError: ErrProfile}
	output := make([]byte, min(base64.StdEncoding.DecodedLen(encodedLength), decodedLimit))
	used := 0

	var probe [1]byte

	for {
		destination := output[used:]
		if len(destination) == 0 {
			destination = probe[:]
		}

		n, err := reader.Read(destination)
		if n > len(output)-used {
			return nil, ErrProfile
		}

		used += n

		if err != nil {
			if errors.Is(err, io.EOF) {
				if err := ctx.Err(); err != nil {
					return nil, err
				}

				return output[:used:used], nil
			}

			return nil, errors.Join(ErrProfile, err)
		}
	}
}

// unsigned=true is only used by higher profiles which MUST validate every
// unsigned property before returning their result. The public basic API stays closed.
func verifyBasicEnveloped(ctx context.Context, doc *document.Document, selected document.Element, trustedCertificateDER []byte, o VerifyOptions, unsigned bool) (*BasicResult, error) {
	// This profile requires canonicalization, signature method, and exactly
	// two references: the data object and SignedProperties.
	const basicSignedInfoChildren = 4

	if ctx == nil || doc == nil || !selected.Valid() {
		return nil, ErrProfile
	}

	if err := checkBaseFormat(ctx, doc, selected); err != nil {
		return nil, err
	}

	all := xmldsig.Signatures(doc)
	if len(all) != 1 || !all[0].Same(selected) {
		return nil, ErrProfile
	}

	_, node := tree.Unwrap(selected)
	if node.Parent != tree.Root(doc) {
		return nil, ErrProfile
	}

	certificate, err := cert(trustedCertificateDER)
	if err != nil {
		return nil, err
	}

	if attrs(selected, lexicon.SecurityAttrID) != nil {
		return nil, ErrProfile
	}

	sigID := localAttribute(selected, lexicon.SecurityAttrID)
	if !tree.NCName(sigID) {
		return nil, ErrProfile
	}

	sc, err := children(selected, ds(lexicon.DSigElementSignedInfo), ds(lexicon.DSigElementSignatureValue), ds(lexicon.DSigElementKeyInfo), ds(lexicon.DSigElementObject))
	if err != nil {
		return nil, err
	}

	if err := verifyEmbeddedCertificate(ctx, sc[2], certificate); err != nil {
		return nil, err
	}

	properties, err := parseBasicProperties(sc[3], sigID, unsigned)
	if err != nil {
		return nil, err
	}

	sp, spID := properties.signed, properties.id

	claims, err := parseBasicClaims(ctx, properties.signature, certificate, o)
	if err != nil {
		return nil, err
	}

	fmtRef, mimeType, err := parseBasicDataFormat(properties.data)
	if err != nil {
		return nil, err
	}

	siChildren := sc[0].Children()
	if len(siChildren) != basicSignedInfoChildren {
		return nil, ErrProfile
	}

	rootID, ok := doc.Root().Attribute(normalizeID(o.IDAttribute))
	if !ok || !tree.NCName(rootID) {
		return nil, ErrProfile
	}

	refs := siChildren[2:]

	dataID := localAttribute(refs[0], lexicon.SecurityAttrID)
	if !tree.NCName(dataID) || fmtRef != "#"+dataID {
		return nil, ErrProfile
	}

	if localAttribute(refs[0], lexicon.SecurityAttrURI) != "#"+rootID || localAttribute(refs[0], lexicon.SecurityAttrType) != "" || localAttribute(refs[1], lexicon.SecurityAttrURI) != "#"+spID || localAttribute(refs[1], lexicon.SecurityAttrType) != SignedPropertiesType {
		return nil, ErrProfile
	}
	// Exact transforms preserve original-node coverage and exclude only our Signature.
	if err := validateBasicTransforms(refs); err != nil {
		return nil, err
	}

	opt := profileOptions(o.IDAttribute, o.Policy, doc.Root(), sp, rootID, spID)
	opt.VerifyLocalDigestsFirst = o.VerifyLocalDigestsFirst

	verified, err := xmldsig.VerifySignature(ctx, doc, selected, certificate.PublicKey, opt)
	if err != nil {
		return nil, err
	}

	if err := claims.check(ctx, o, fmtRef, mimeType); err != nil {
		return nil, err
	}

	return &BasicResult{creationPolicy: claims.policyID, place: claims.place, signature: verified, properties: sp, certificate: certificate.Raw, claimedTime: claims.claimed, mimeType: mimeType}, nil
}

// XML S is only space, tab, CR and LF, not Unicode's broader whitespace set.
func xmlSpace(s string) bool {
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case ' ', '\t', '\r', '\n':
		default:
			return false
		}
	}

	return true
}

func validateBasicTransforms(refs []tree.Element) error {
	// Each Reference has Transforms, DigestMethod and DigestValue.
	const basicReferenceChildren = 3

	for i, r := range refs {
		a := r.Children()
		if len(a) != basicReferenceChildren || a[0].Name() != ds(lexicon.DSigElementTransforms) {
			return ErrProfile
		}

		trs := a[0].Children()

		want := []string{c14n.Exclusive}
		if i == 0 {
			want = []string{reference.EnvelopedSignature, c14n.Exclusive}
		}

		if len(trs) != len(want) {
			return ErrProfile
		}

		for j, t := range trs {
			if t.Name() != ds(lexicon.DSigElementTransform) || attrs(t, lexicon.SecurityAttrAlgorithm) != nil || len(t.Children()) != 0 || localAttribute(t, lexicon.SecurityAttrAlgorithm) != want[j] {
				return ErrProfile
			}
		}
	}

	return nil
}

func verifyEmbeddedCertificate(ctx context.Context, keyInfo document.Element, certificate *x509.Certificate) error {
	ki, err := children(keyInfo, ds(lexicon.DSigElementX509Data))
	if err != nil || attrs(keyInfo) != nil {
		return ErrProfile
	}

	xc, err := children(ki[0], ds(lexicon.DSigElementX509Certificate))
	if err != nil || attrs(ki[0]) != nil {
		return ErrProfile
	}

	if len(xc[0].Children()) != 0 || attrs(xc[0]) != nil {
		return ErrProfile
	}

	owner, _ := tree.Unwrap(keyInfo)

	embedded, err := decodeElementBase64(ctx, xc[0], tree.Policy(owner).MaxBytes, len(certificate.Raw))
	if err != nil {
		return errors.Join(ErrCertificate, err)
	}

	if !bytes.Equal(embedded, certificate.Raw) {
		return ErrCertificate
	}

	return nil
}

func verifyBasicReference(ctx context.Context, property document.Element, sum [sha256.Size]byte) error {
	cd, err := children(property, name(nameCertDigest))
	if err != nil || attrs(property) != nil {
		return ErrProfile
	}

	cvd, err := children(cd[0], ds(lexicon.DSigElementDigestMethod), ds(lexicon.DSigElementDigestValue))
	if err != nil || attrs(cd[0]) != nil {
		return ErrProfile
	}

	if attrs(cvd[0], lexicon.SecurityAttrAlgorithm) != nil || len(cvd[0].Children()) != 0 || !xmlSpace(cvd[0].Text()) || localAttribute(cvd[0], lexicon.SecurityAttrAlgorithm) != xmldsig.SHA256 {
		return ErrProfile
	}

	if len(cvd[1].Children()) != 0 || attrs(cvd[1]) != nil {
		return ErrProfile
	}

	owner, _ := tree.Unwrap(property)

	digest, err := decodeElementBase64(ctx, cvd[1], tree.Policy(owner).MaxBytes, sha256.Size)
	if err != nil {
		return errors.Join(ErrCertificate, err)
	}

	if subtle.ConstantTimeCompare(digest, sum[:]) != 1 {
		return ErrCertificate
	}

	return nil
}

func parseClaimedSigningTime(property document.Element) (time.Time, error) {
	ts, err := simple(property)
	if err != nil || !strings.HasSuffix(ts, "Z") {
		return time.Time{}, ErrProfile
	}

	claimed, err := xmltime.ParseUTC(ts)
	if err != nil {
		return time.Time{}, ErrProfile
	}

	return claimed, nil
}

func parseBasicProperties(object document.Element, sigID string, unsigned bool) (basicPropertySet, error) {
	ob, err := children(object, name(nameQualifyingProperties))
	if err != nil || attrs(object) != nil {
		return basicPropertySet{}, ErrProfile
	}

	qp := ob[0]
	if attrs(qp, lexicon.SecurityAttrTarget) != nil || localAttribute(qp, lexicon.SecurityAttrTarget) != "#"+sigID {
		return basicPropertySet{}, ErrProfile
	}

	qpNames := []document.Name{name(nameSignedProperties)}
	if unsigned && len(qp.Children()) == 2 {
		qpNames = append(qpNames, name(nameUnsignedProperties))
	}

	qpChildren, err := children(qp, qpNames...)
	if err != nil {
		return basicPropertySet{}, err
	}

	sp := qpChildren[0]
	if attrs(sp, lexicon.SecurityAttrID) != nil {
		return basicPropertySet{}, ErrProfile
	}

	spID := localAttribute(sp, lexicon.SecurityAttrID)
	if !tree.NCName(spID) {
		return basicPropertySet{}, ErrProfile
	}

	spChildren, err := children(sp, name(nameSignedSignatureProperties), name(nameSignedDataObjectProperties))
	if err != nil {
		return basicPropertySet{}, err
	}

	if attrs(spChildren[0]) != nil || attrs(spChildren[1]) != nil {
		return basicPropertySet{}, ErrProfile
	}

	return basicPropertySet{signed: sp, id: spID, signature: spChildren[0], data: spChildren[1]}, nil
}

func parseBasicDataFormat(data document.Element) (string, string, error) {
	formats, err := children(data, name(nameDataObjectFormat))
	if err != nil {
		return "", "", err
	}

	if attrs(formats[0], attrObjectReference) != nil {
		return "", "", ErrProfile
	}

	fmtRef := localAttribute(formats[0], attrObjectReference)

	mts, err := children(formats[0], name(lexicon.SecurityAttrMimeType))
	if err != nil {
		return "", "", err
	}

	mimeType, err := simple(mts[0])
	if err != nil || !validMime(mimeType) {
		return "", "", ErrProfile
	}

	return fmtRef, mimeType, nil
}

func base64TextLength(ctx context.Context, nodes []*tree.Node, encodedLimit int) (int, error) {
	remaining, encodedLength := encodedLimit, 0

	for _, child := range nodes {
		if child.Kind == tree.ElementNode {
			return 0, ErrProfile
		}

		if child.Kind != tree.TextNode {
			continue
		}

		if len(child.Data) > remaining {
			return 0, ErrProfile
		}

		remaining -= len(child.Data)
		for i := range len(child.Data) {
			if i&base64CancellationMask == 0 {
				if err := ctx.Err(); err != nil {
					return 0, err
				}
			}

			if !base64Space(child.Data[i]) {
				encodedLength++
			}
		}
	}

	return encodedLength, nil
}

func xnode(local string) *tree.Node {
	return &tree.Node{Kind: tree.ElementNode, Name: document.Name{Space: Namespace, Local: local}, Prefix: prefixXAdES}
}

func dsnode(local string) *tree.Node {
	return &tree.Node{Kind: tree.ElementNode, Name: document.Name{Space: xmldsig.Namespace, Local: local}, Prefix: lexicon.PrefixDSig}
}

func add(p, c *tree.Node) { p.Children = append(p.Children, c); c.Parent = p }

func text(n *tree.Node, s string) { add(n, &tree.Node{Kind: tree.TextNode, Data: s}) }

func attr(n *tree.Node, k, v string) {
	n.Attrs = append(n.Attrs, tree.Attribute{Name: document.Name{Local: k}, Value: v})
}

func childNamed(e document.Element, n document.Name) (document.Element, error) {
	var out document.Element

	for _, c := range e.Children() {
		if c.Name() == n {
			if out.Valid() {
				return document.Element{}, ErrProfile
			}

			out = c
		}
	}

	if !out.Valid() {
		return out, ErrProfile
	}

	return out, nil
}

func normalizeID(n document.Name) document.Name {
	if n == (document.Name{}) {
		return document.Name{Local: defaultIDAttribute}
	}

	return n
}

func cert(der []byte) (*x509.Certificate, error) {
	if len(der) == 0 || len(der) > maximumCertificateBytes {
		return nil, ErrCertificate
	}

	c, e := x509cert.ParseWithMaxBytes(bytes.Clone(der), len(der))
	if e != nil {
		return nil, fmt.Errorf("%w: %w", ErrCertificate, e)
	}

	return c, nil
}

func validMime(s string) bool {
	if len(s) == 0 || len(s) > maximumIDBytes {
		return false
	}

	value, _, err := mime.ParseMediaType(s)

	return err == nil && strings.ContainsRune(value, '/') && !strings.ContainsAny(s, "\r\n")
}

func profileOptions(id document.Name, policy xmldsig.Policy, root, props document.Element, rootID, propsID string) xmldsig.SignatureOptions {
	return xmldsig.SignatureOptions{
		IDAttribute: normalizeID(id), Policy: policy,
		AdditionalIDRules: []reference.IDAttributeRule{{Attribute: document.Name{Local: lexicon.SecurityAttrID}, Elements: []document.Name{{Space: Namespace, Local: nameSignedProperties}}}},
		RequiredElements:  []document.Element{root, props}, ExpectedURIs: []string{"#" + rootID, "#" + propsID},
	}
}

func name(l string) document.Name { return document.Name{Space: Namespace, Local: l} }

func ds(l string) document.Name { return document.Name{Space: xmldsig.Namespace, Local: l} }

func base64Space(c byte) bool { return c == ' ' || c == '\n' || c == '\r' || c == '\t' }

// base64TextReader borrows direct text nodes and skips only XML whitespace.
type base64TextReader struct {
	ctx   context.Context
	nodes []*tree.Node
	text  string
}

func (r *base64TextReader) Read(dst []byte) (int, error) {
	if len(dst) == 0 {
		return 0, nil
	}

	used := 0
	for used < len(dst) {
		if err := r.ctx.Err(); err != nil {
			return used, err
		}

		for r.text == "" {
			if len(r.nodes) == 0 {
				if used > 0 {
					return used, nil
				}

				return 0, io.EOF
			}

			node := r.nodes[0]

			r.nodes = r.nodes[1:]
			if node.Kind == tree.TextNode {
				r.text = node.Data
			}
		}

		span := r.text[:min(len(r.text), base64LexicalReadBytes)]

		taken := 0
		for taken < len(span) && used < len(dst) {
			c := span[taken]
			taken++

			if !base64Space(c) {
				dst[used] = c
				used++
			}
		}

		r.text = r.text[taken:]
	}

	return used, nil
}
