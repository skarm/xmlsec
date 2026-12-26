package xades

import (
	"bytes"
	"context"
	"crypto"
	"crypto/x509"
	"errors"
	"maps"
	"slices"
	"strconv"

	"github.com/skarm/xmlsec/c14n"
	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/nilcheck"
	"github.com/skarm/xmlsec/internal/signature"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/pki"
	"github.com/skarm/xmlsec/reference"
	"github.com/skarm/xmlsec/xmldsig"
)

const (
	// Fallback SignedProperties ID used when the caller omits an explicit identifier.
	defaultSignedPropertiesID         = "signed-properties"
	nameQualifyingPropertiesReference = "QualifyingPropertiesReference"
	dataReferenceIDSuffix             = "-data-reference-"
	maximumAdditionalCertificates     = 63
	// Caps each certificate encoding before XAdES binding or evidence checks, in bytes.
	maximumCertificateBytes     = 1 << 20
	maximumCertificateValues    = 64
	maximumCommitments          = 64
	maximumCoverageRequirements = 64
	maximumDataObjectFormats    = 256
	// Bounds a supplied signature-policy document before transforms or digest verification, in bytes.
	maximumPolicyDocumentBytes = 8 << 20
)

const (
	octetStreamMediaType = "application/octet-stream"
)

const countersignedSignatureType = "http://uri.etsi.org/01903#CountersignedSignature"

type baselineLayout struct {
	additional []document.Element
	signedURI  string
	qualifying document.Element
	signed     document.Element
	signature  document.Element
	data       document.Element
	unsigned   document.Element
}

// VerifyBaseline authenticates one explicitly selected baseline signature and
// its signed properties. XMLDSig resource/transform/coverage policy is supplied
// explicitly. Unsigned properties are exposed for a separate evidence workflow;
// this operation does not assign a B-T/LT/LTA level or historical trust.
func VerifyBaseline(ctx context.Context, doc *document.Document, selected document.Element, certificateDER []byte, options BaselineVerifyOptions) (*BaselineResult, error) {
	return verifyBaseline(ctx, doc, selected, certificateDER, options, false)
}

func verifyBaseline(ctx context.Context, doc *document.Document, selected document.Element, certificateDER []byte, options BaselineVerifyOptions, legacy bool) (*BaselineResult, error) {
	if ctx == nil || doc == nil || !selected.Valid() {
		return nil, ErrProfile
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	owner, _ := tree.Unwrap(selected)
	if owner != doc || selected.Name() != ds(lexicon.DSigElementSignature) {
		return nil, ErrProfile
	}

	options, err := normalizeBaselineVerifyOptions(options)
	if err != nil {
		return nil, err
	}

	certificate, err := cert(certificateDER)
	if err != nil {
		return nil, err
	}

	if legacy && options.Indirect != nil {
		return nil, ErrProfile
	}

	layout, err := options.Indirect.layout(ctx, selected, options)
	if err != nil {
		return nil, err
	}

	if err := options.Schemas.checkSignature(ctx, selected); err != nil {
		return nil, err
	}

	opt := baselineCanonicalizationOptions(options.Signature)
	if err := layout.bindSignature(ctx, &opt, options.DataTimestamps.MaxInputBytes); err != nil {
		return nil, err
	}

	verified, err := xmldsig.VerifySignature(ctx, doc, selected, certificate.PublicKey, opt)
	if err != nil {
		return nil, err
	}

	if err := options.Algorithms.check(ctx, selected, certificate, verified); err != nil {
		return nil, err
	}

	if err := checkBaselineCounterReferences(ctx, verified, options.DetachedCounterTargets); err != nil {
		return nil, err
	}

	if err := options.Indirect.check(ctx, verified, layout, options.DataTimestamps.MaxInputBytes); err != nil {
		return nil, err
	}

	store, err := readPolicyStore(ctx, layout, &options)
	if err != nil {
		return nil, err
	}

	parseClaims := parseBaselineSignatureClaims
	if legacy {
		parseClaims = parseLegacyClaims
	} else if err := rejectDeprecated(layout); err != nil {
		return nil, err
	}

	result, err := parseBaselineSigned(ctx, layout, certificate, options, verified, parseClaims)
	if err != nil {
		return nil, err
	}

	if store != nil {
		if err := store.check(result.policy); err != nil {
			return nil, err
		}
	}

	result.basic.signature = verified
	result.basic.properties = layout.signed
	result.basic.certificate = certificate.Raw

	result.indirect = options.Indirect

	result.unsigned = layout.unsigned

	result.additional = layout.additional
	if err := result.readUnsignedClaims(ctx, options.Schemas != nil); err != nil {
		return nil, err
	}

	if err := options.RevocationReferences.check(ctx, layout.unsignedEntries(), options); err != nil {
		return nil, err
	}

	if options.ValidationReferences != nil {
		embedded, err := baselineEmbeddedCertificates(ctx, selected, certificate.Raw)
		if err != nil {
			return nil, err
		}

		if err := options.ValidationReferences.check(ctx, layout.unsignedEntries(), embedded, certificate.Raw, result.certificates, options); err != nil {
			return nil, err
		}
	}

	return result, nil
}

// SignBaseline adds a property-bearing Object to the caller XMLDSig template.
// doc/parent select an arbitrary enveloped or sibling position; nil doc creates
// a standalone enveloping/detached signature. Existing signatures remain present
// and confer no implicit trust. The signer must match the explicit certificate.
func SignBaseline(ctx context.Context, doc *document.Document, parent document.Element, signer crypto.Signer, certificateDER []byte, options BaselineSignOptions) (*document.Document, *BaselineResult, error) {
	certificate, err := baselineSignerCertificate(ctx, signer, certificateDER)
	if err != nil {
		return nil, nil, err
	}

	if err := normalizeSigningLayout(&options); err != nil {
		return nil, nil, err
	}

	template, verification, err := prepareBaselineTemplate(ctx, certificate, options)
	if err != nil {
		return nil, nil, err
	}

	draft, selected, err := xmldsig.BuildTemplate(ctx, doc, parent, template)
	if err != nil {
		return nil, nil, err
	}

	if len(options.EvidenceLocations) > 0 {
		draft, selected, err = reserveEvidence(ctx, draft, selected, options.EvidenceLocations, &verification)
		if err != nil {
			return nil, nil, err
		}
	}

	layout, err := verification.Indirect.layout(ctx, selected, verification)
	if err != nil {
		return nil, nil, err
	}

	if err := verification.Algorithms.check(ctx, selected, certificate, nil); err != nil {
		return nil, nil, err
	}

	embedded, err := baselineEmbeddedCertificates(ctx, selected, certificate.Raw)
	if err != nil {
		return nil, nil, err
	}

	if err := checkGenerationMaterial(ctx, selected, embedded, options); err != nil {
		return nil, nil, err
	}

	if err := verification.RevocationReferences.check(ctx, layout.unsignedEntries(), verification); err != nil {
		return nil, nil, err
	}

	if verification.ValidationReferences != nil {
		var signedRefs []CertificateReference
		for _, entry := range options.Properties.AdditionalCertificates {
			signedRefs = append(signedRefs, CertificateReference{certificate: entry.DER})
		}

		if err := verification.ValidationReferences.check(ctx, layout.unsignedEntries(), embedded, certificate.Raw, signedRefs, verification); err != nil {
			return nil, nil, err
		}
	}

	if err := verification.Schemas.checkSignature(ctx, selected); err != nil {
		return nil, nil, err
	}

	// Never delegate the choice of generated property bytes to a data resolver.
	if layout.signedURI != "" && verification.Signature.External != nil {
		if err := layout.pinProperties(ctx, &verification.Signature, verification.DataTimestamps.MaxInputBytes); err != nil {
			return nil, nil, err
		}
	}

	validation, err := remapBaselineSignatureOptions(doc, draft, baselineCanonicalizationOptions(verification.Signature))
	if err != nil {
		return nil, nil, err
	}

	if err := layout.bindSignature(ctx, &validation, verification.DataTimestamps.MaxInputBytes); err != nil {
		return nil, nil, err
	}

	preserve, err := remapBaselinePreservation(doc, draft, options.Preserve)
	if err != nil {
		return nil, nil, err
	}

	signed, err := xmldsig.SignTemplate(ctx, draft, selected, signer, xmldsig.TemplateSignOptions{Validation: validation, Preserve: preserve})
	if err != nil {
		return nil, nil, err
	}

	chosen, err := signatureByID(signed, template.ID)
	if err != nil {
		return nil, nil, err
	}

	verification.Signature, err = remapBaselineSignatureOptions(doc, signed, verification.Signature)
	if err != nil {
		return nil, nil, err
	}

	result, err := VerifyBaseline(ctx, signed, chosen, certificate.Raw, verification)
	if err != nil {
		return nil, nil, err
	}

	return signed, result, nil
}

func baselineSignerCertificate(ctx context.Context, signer crypto.Signer, certificateDER []byte) (*x509.Certificate, error) {
	if ctx == nil || nilcheck.IsNil(signer) {
		return nil, ErrProfile
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	certificate, err := cert(certificateDER)
	if err != nil {
		return nil, err
	}

	pin, err := pki.NewKeyPin(signature.SignerPublic(signer))
	if err != nil {
		return nil, errors.Join(ErrCertificate, err)
	}

	if err := pin.MatchCertificate(certificate.Raw); err != nil {
		return nil, ErrCertificate
	}

	return certificate, nil
}

func prepareBaselineTemplate(ctx context.Context, certificate *x509.Certificate, options BaselineSignOptions) (xmldsig.SignatureTemplate, BaselineVerifyOptions, error) {
	template := options.Template
	if len(options.Properties.AdditionalCertificates) > maximumAdditionalCertificates || len(options.Properties.DataObjects) > maximumDataObjectFormats || len(options.Properties.Commitments) > maximumCommitments {
		return template, options.Validation, ErrProfile
	}

	// These values share the candidate limit during post-signature validation.
	if len(options.Properties.AdditionalCertificates) > maximumCertificateValues-len(options.Validation.CertificateValues) {
		return template, options.Validation, ErrProfile
	}

	for _, value := range options.Properties.AdditionalCertificates {
		if len(value.DER) == 0 || len(value.DER) > maximumCertificateBytes {
			return template, options.Validation, ErrCertificate
		}

		options.Validation.CertificateValues = append(options.Validation.CertificateValues, slices.Clone(value.DER))
	}

	if template.ID == "" {
		template.ID = defaultBaselineSignatureID
	}

	if options.SignedPropertiesID == "" {
		options.SignedPropertiesID = defaultSignedPropertiesID
	}

	if !tree.NCName(template.ID) || !tree.NCName(options.SignedPropertiesID) {
		return template, options.Validation, ErrProfile
	}

	template.References = slices.Clone(template.References)
	for i := range template.References {
		if template.References[i].Type == SignedPropertiesType {
			return template, options.Validation, ErrProfile
		}

		if template.References[i].ID == "" {
			template.References[i].ID = baselineReferenceID(template.ID, i)
		}
	}

	if len(options.Properties.DataObjects) == 0 {
		// Default formats belong to this operation, even when the caller's empty slice has spare capacity.
		options.Properties.DataObjects = nil

		for _, ref := range template.References {
			if ref.Type == countersignedSignatureType {
				continue
			}

			options.Properties.DataObjects = append(options.Properties.DataObjects, DataObjectFormat{ObjectReference: "#" + ref.ID, MIMEType: octetStreamMediaType})
		}
	}

	if err := checkBaselineTemplateBindings(template, options.Properties, options.Validation); err != nil {
		return template, options.Validation, err
	}

	return addBaselineProperties(ctx, template, certificate, options)
}

func addBaselineProperties(ctx context.Context, template xmldsig.SignatureTemplate, certificate *x509.Certificate, options BaselineSignOptions) (xmldsig.SignatureTemplate, BaselineVerifyOptions, error) {
	if options.Indirect != nil {
		options.Properties = options.Indirect.qualify(options.Properties)
	}

	properties, err := buildBaselineProperties(ctx, certificate, template.ID, options.SignedPropertiesID, options)
	if err != nil {
		return template, options.Validation, err
	}

	signedURI := "#" + options.SignedPropertiesID
	if options.Indirect != nil {
		base, _, err := options.Indirect.split()
		if err != nil {
			return template, options.Validation, err
		}

		for _, ref := range template.References {
			if baselineReferenceResource(ref.URI) == base {
				return template, options.Validation, ErrProfile
			}
		}

		signedURI = base + signedURI

		snapshot, err := publishDraft(ctx, properties)
		if err != nil {
			return template, options.Validation, err
		}

		options.Validation.Indirect = &IndirectProperties{PropertyLocation: *options.Indirect, Document: snapshot}
		link := xnode(nameQualifyingPropertiesReference)
		link.NS = []tree.Namespace{{Prefix: prefixXAdES, URI: Namespace}}
		attr(link, lexicon.SecurityAttrURI, options.Indirect.PropertiesURI)
		properties = tree.FromNodes([]*tree.Node{link}, document.DefaultLimits())
	}

	appendBaselineSignerCertificate(&template, certificate.Raw)

	template.Objects = append(slices.Clone(template.Objects), xmldsig.ObjectTemplate{XML: properties})
	transform := reference.Transform{Algorithm: c14n.Exclusive}
	template.References = append(template.References, xmldsig.ReferenceTemplate{URI: signedURI, Type: SignedPropertiesType, Transforms: []reference.Transform{transform}})

	// The signer supplied the template, so its complete URI list is the
	// expected coverage for the post-signing verification.
	if options.Indirect != nil && options.Validation.Signature.ExpectedURIs == nil {
		for _, ref := range template.References {
			options.Validation.Signature.ExpectedURIs = append(options.Validation.Signature.ExpectedURIs, ref.URI)
		}
	}

	return template, options.Validation, nil
}

func remapBaselinePreservation(from, to *document.Document, requirements []xmldsig.SignatureRequirement) ([]xmldsig.SignatureRequirement, error) {
	if len(requirements) > maximumCoverageRequirements {
		return nil, ErrProfile
	}

	out := make([]xmldsig.SignatureRequirement, len(requirements))
	for i, req := range requirements {
		var err error

		req.Signature, err = remapBaselineElement(from, to, req.Signature)
		if err != nil {
			return nil, err
		}

		req.Options, err = remapBaselineSignatureOptions(from, to, req.Options)
		if err != nil {
			return nil, err
		}

		out[i] = req
	}

	return out, nil
}

func baselineLayoutFor(selected document.Element) (baselineLayout, error) {
	var out baselineLayout

	id := localAttribute(selected, lexicon.SecurityAttrID)
	if !tree.NCName(id) {
		return out, ErrProfile
	}

	qp, err := findBaselineQualifying(selected)
	if err != nil {
		return out, err
	}

	return parseBaselineLayout(qp, "#"+id)
}

func parseBaselineLayout(qp document.Element, target string) (baselineLayout, error) {
	out := baselineLayout{qualifying: qp}
	if !out.qualifying.Valid() || baselineAttrs(out.qualifying, []string{lexicon.SecurityAttrTarget}, lexicon.SecurityAttrID) != nil || localAttribute(out.qualifying, lexicon.SecurityAttrTarget) != target {
		return out, ErrProfile
	}

	children, err := baselineContent(out.qualifying)
	if err != nil {
		return out, err
	}

	if len(children) < 1 || len(children) > 2 || children[0].Name() != name(nameSignedProperties) {
		return out, ErrProfile
	}

	out.signed = children[0]
	if baselineAttrs(out.signed, []string{lexicon.SecurityAttrID}) != nil || !tree.NCName(localAttribute(out.signed, lexicon.SecurityAttrID)) {
		return out, ErrProfile
	}

	if len(children) == 2 {
		if children[1].Name() != name(nameUnsignedProperties) || baselineAttrs(children[1], nil, lexicon.SecurityAttrID) != nil || len(children[1].Children()) == 0 {
			return out, ErrProfile
		}

		if err := checkBaselineUnsigned(children[1]); err != nil {
			return out, err
		}

		out.unsigned = children[1]
	}

	properties, err := baselineContent(out.signed)
	if err != nil {
		return out, err
	}

	if len(properties) < 1 || len(properties) > 2 || properties[0].Name() != name(nameSignedSignatureProperties) {
		return out, ErrProfile
	}

	out.signature = properties[0]
	if baselineAttrs(out.signature, nil, lexicon.SecurityAttrID) != nil || len(out.signature.Children()) == 0 {
		return out, ErrProfile
	}

	if len(properties) == 2 {
		if properties[1].Name() != name(nameSignedDataObjectProperties) || baselineAttrs(properties[1], nil, lexicon.SecurityAttrID) != nil || len(properties[1].Children()) == 0 {
			return out, ErrProfile
		}

		out.data = properties[1]
	}

	return out, nil
}

func baselineAttrs(element document.Element, required []string, optional ...string) error {
	seen := map[string]struct{}{}

	for _, attr := range element.Attributes() {
		if attr.Name.Space != "" || (!slices.Contains(required, attr.Name.Local) && !slices.Contains(optional, attr.Name.Local)) {
			return ErrProfile
		}

		if attr.Name.Local == lexicon.SecurityAttrID && !tree.NCName(attr.Value) {
			return ErrProfile
		}

		seen[attr.Name.Local] = struct{}{}
	}

	for _, name := range required {
		if _, exists := seen[name]; !exists {
			return ErrProfile
		}
	}

	return nil
}

func cloneBaselineOptions(options BaselineVerifyOptions) BaselineVerifyOptions {
	if options.Algorithms != nil {
		a := *options.Algorithms
		options.Algorithms = &a
	}

	if options.Indirect != nil {
		options.Indirect = options.Indirect.clone()
	}

	options.DetachedCounterTargets = maps.Clone(options.DetachedCounterTargets)
	signature := &options.Signature
	signature.Policy.AllowedSignatureMethods = slices.Clone(signature.Policy.AllowedSignatureMethods)
	signature.Policy.AllowedDigestMethods = slices.Clone(signature.Policy.AllowedDigestMethods)
	signature.AllowedCanonicalizationMethods = slices.Clone(signature.AllowedCanonicalizationMethods)
	signature.Processing.AllowedTransforms = slices.Clone(signature.Processing.AllowedTransforms)
	signature.Processing.IDRules = baselineCloneIDRules(signature.Processing.IDRules)
	signature.AdditionalIDRules = baselineCloneIDRules(signature.AdditionalIDRules)
	signature.RequiredElements = slices.Clone(signature.RequiredElements)

	signature.ExpectedURIs = slices.Clone(signature.ExpectedURIs)
	if signature.External != nil {
		snapshot := *signature.External
		snapshot.AllowedURIs = slices.Clone(snapshot.AllowedURIs)
		signature.External = &snapshot
	}

	if refs := options.RevocationReferences; refs != nil {
		options.RevocationReferences = &ValidationRevocationReferences{Complete: cloneMaterial(refs.Complete), Attribute: cloneMaterial(refs.Attribute)}
	}

	if refs := options.ValidationReferences; refs != nil {
		options.ValidationReferences = &ValidationCertificateReferences{Complete: cloneDERValues(refs.Complete), Attribute: cloneDERValues(refs.Attribute)}
	}

	options.CertificateValues = cloneDERValues(options.CertificateValues)
	options.PolicyDocument = slices.Clone(options.PolicyDocument)

	return options
}

func baselineCloneIDRules(rules []reference.IDAttributeRule) []reference.IDAttributeRule {
	out := slices.Clone(rules)
	for i := range out {
		out[i].Elements = slices.Clone(out[i].Elements)
	}

	return out
}

func cloneDERValues(values [][]byte) [][]byte {
	if values == nil {
		return nil
	}

	out := make([][]byte, len(values))
	for i, value := range values {
		out[i] = slices.Clone(value)
	}

	return out
}

func baselineReferenceID(signatureID string, index int) string {
	return signatureID + dataReferenceIDSuffix + strconv.Itoa(index+1)
}

func signatureByID(doc *document.Document, id string) (document.Element, error) {
	var found document.Element

	for _, selected := range xmldsig.Signatures(doc) {
		if localAttribute(selected, lexicon.SecurityAttrID) == id {
			if found.Valid() {
				return found, ErrProfile
			}

			found = selected
		}
	}

	if !found.Valid() {
		return found, ErrProfile
	}

	return found, nil
}

func remapBaselineSignatureOptions(from, to *document.Document, options xmldsig.SignatureOptions) (xmldsig.SignatureOptions, error) {
	options = cloneBaselineOptions(BaselineVerifyOptions{Signature: options}).Signature
	for i, element := range options.RequiredElements {
		mapped, err := remapBaselineElement(from, to, element)
		if err != nil {
			return options, err
		}

		options.RequiredElements[i] = mapped
	}

	return options, nil
}

func remapBaselineElement(from, to *document.Document, element document.Element) (document.Element, error) {
	if from == nil || to == nil || !element.Valid() {
		return document.Element{}, ErrProfile
	}

	owner, node := tree.Unwrap(element)
	if owner != from {
		return document.Element{}, ErrProfile
	}

	var path []int

	for node != tree.Root(from) {
		parent := node.Parent
		if parent == nil {
			return document.Element{}, ErrProfile
		}

		index := slices.Index(parent.Children, node)
		if index < 0 {
			return document.Element{}, ErrProfile
		}

		path = append(path, index)
		node = parent
	}

	node = tree.Root(to)
	for _, index := range slices.Backward(path) {
		if index >= len(node.Children) {
			return document.Element{}, ErrProfile
		}

		node = node.Children[index]
	}

	if node.Name != element.Name() {
		return document.Element{}, ErrProfile
	}

	return tree.Wrap(to, node), nil
}

func checkUnsignedDataObjectProperties(element document.Element) error {
	if element.Name() != name(nameUnsignedDataObjectProperties) || baselineAttrs(element, nil, lexicon.SecurityAttrID) != nil {
		return ErrProfile
	}

	entries, err := baselineContent(element)
	if err != nil || len(entries) == 0 {
		return ErrProfile
	}

	for _, entry := range entries {
		if entry.Name() != name("UnsignedDataObjectProperty") {
			return ErrProfile
		}
	}

	return nil
}

func checkBaselineUnsigned(element document.Element) error {
	values, err := baselineContent(element)
	if err != nil || len(values) == 0 || len(values) > 2 {
		return ErrProfile
	}

	previous := -1

	for _, child := range values {
		index := slices.Index([]document.Name{name(nameUnsignedSignatureProperties), name(nameUnsignedDataObjectProperties)}, child.Name())
		if index < 0 || index <= previous || baselineAttrs(child, nil, lexicon.SecurityAttrID) != nil {
			return ErrProfile
		}

		previous = index

		if child.Name() == name(nameUnsignedDataObjectProperties) {
			if err := checkUnsignedDataObjectProperties(child); err != nil {
				return err
			}

			continue
		}

		if err := checkUnsignedSignatureProperties(child); err != nil {
			return err
		}
	}

	return nil
}

func checkBaselineCoverage(layout baselineLayout, verified *xmldsig.SignatureResult) error {
	found := false

	for _, result := range verified.References() {
		if result.Type() != SignedPropertiesType {
			continue
		}

		if !result.Target().Same(layout.signed) || !result.CoversElement(layout.signed) {
			return ErrProfile
		}

		found = true
	}

	if !found {
		return ErrProfile
	}

	if layout.unsigned.Valid() && coversUnsigned(verified, layout.unsigned) {
		return ErrProfile
	}

	return nil
}

func coversUnsigned(verified *xmldsig.SignatureResult, unsigned document.Element) bool {
	if verified.CoversElement(unsigned) {
		return true
	}

	overlaps := func(refs []xmldsig.ReferenceResult) bool {
		for _, ref := range refs {
			if includeWithin(ref.Target(), unsigned) {
				return true
			}
		}

		return false
	}
	if overlaps(verified.References()) {
		return true
	}

	for _, manifest := range verified.Manifests() {
		if overlaps(manifest.References()) {
			return true
		}
	}

	return false
}

// Only properties defined by the selected XAdES specifications may occupy
// the unsigned signature extension point. Legacy names remain distinguishable.
func unsignedSignatureName(n document.Name) bool {
	switch n.Space {
	case Namespace:
		switch n.Local {
		case nameCounterSignature, nameSignatureTimeStamp, "CompleteCertificateRefs", "CompleteRevocationRefs", "AttributeCertificateRefs", "AttributeRevocationRefs", "SigAndRefsTimeStamp", "RefsOnlyTimeStamp", nameCertificateValues, nameRevocationValues, nameAttributeAuthorities, nameAttributeRevocation, nameArchiveTimeStamp:
			return true
		}
	case Namespace141:
		switch n.Local {
		case nameTimeStampValidationData, "AnyValidationData", namePolicyStore, "RenewedDigests", "RenewedDigestsV2", nameArchiveTimeStamp, "CompleteCertificateRefsV2", "AttributeCertificateRefsV2", "SigAndRefsTimeStampV2", "RefsOnlyTimeStampV2":
			return true
		}
	case SealingEvidenceNamespace:
		return n.Local == sealingProperty
	}

	return false
}

func checkUnsignedSignatureProperties(child document.Element) error {
	entries, err := baselineContent(child)
	if err != nil || len(entries) == 0 {
		return ErrProfile
	}

	for _, entry := range entries {
		if entry.Name() == name(nameSignatureTimeStamp) {
			_, tokens, err := signatureTimestampHeader(entry, maximumSignatureCanonicalBytes)
			if err != nil || len(tokens) != 1 {
				return ErrProfile
			}
		}

		if entry.Name() == name(nameCounterSignature) {
			if err := checkCounterContainer(entry); err != nil {
				return err
			}
		}
	}

	return nil
}

func baselineCanonicalizationOptions(options xmldsig.SignatureOptions) xmldsig.SignatureOptions {
	// Preserve explicitly empty lists for XMLDSig policy validation.
	if options.AllowedCanonicalizationMethods == nil {
		options.AllowedCanonicalizationMethods = []string{c14n.Exclusive, c14n.ExclusiveWithComments, c14n.Canonical10, c14n.Canonical10WithComments, c14n.Canonical11, c14n.Canonical11WithComments}
	}

	return options
}

func appendBaselineSignerCertificate(template *xmldsig.SignatureTemplate, signerDER []byte) {
	if template.KeyInfo == nil { // The template has no alternate KeyInfo source.
		if len(template.Certificates) == 0 {
			template.Certificates = [][]byte{signerDER}
		} else {
			present := false
			for _, raw := range template.Certificates {
				present = present || bytes.Equal(raw, signerDER)
			}

			if !present {
				template.Certificates = append([][]byte{signerDER}, template.Certificates...)
			}
		}
	}
}

func findBaselineQualifying(selected document.Element) (document.Element, error) {
	var element document.Element

	for _, object := range selected.Children() {
		if object.Name() != ds(lexicon.DSigElementObject) {
			continue
		}

		for _, child := range object.Children() {
			if child.Name() == name(nameQualifyingPropertiesReference) {
				return document.Element{}, ErrProfile
			}

			if child.Name() != name(nameQualifyingProperties) {
				continue
			}

			if element.Valid() {
				return document.Element{}, ErrProfile
			}

			element = child
		}
	}

	return element, nil
}

func normalizeBaselineVerifyOptions(options BaselineVerifyOptions) (BaselineVerifyOptions, error) {
	if options.Algorithms != nil {
		a := *options.Algorithms
		options.Algorithms = &a
	}

	if p := options.Indirect; p != nil {
		if _, err := p.locations(); err != nil {
			return options, ErrProfile
		}
	}

	if len(options.CertificateValues) > maximumCertificateValues || len(options.PolicyDocument) > maximumPolicyDocumentBytes {
		return options, ErrProfile
	}

	for _, value := range options.CertificateValues {
		if len(value) == 0 || len(value) > maximumCertificateBytes {
			return options, ErrCertificate
		}
	}

	if len(options.DetachedCounterTargets) > maximumCoverageRequirements || !boundedValidationReferences(options) {
		return options, ErrProfile
	}

	limits, err := normalizeDataTimestampLimits(options.DataTimestamps)
	if err != nil {
		return options, err
	}

	options.DataTimestamps = limits

	return cloneBaselineOptions(options), nil
}

func boundedValidationReferences(options BaselineVerifyOptions) bool {
	var groups [][][]byte

	if refs := options.RevocationReferences; refs != nil {
		if len(refs.Complete.Certificates)+len(refs.Attribute.Certificates) != 0 {
			return false
		}

		groups = append(groups, refs.Complete.CRLs, refs.Complete.OCSPResponses, refs.Attribute.CRLs, refs.Attribute.OCSPResponses)
	}

	if refs := options.ValidationReferences; refs != nil {
		groups = append(groups, refs.Complete, refs.Attribute)
	}

	for _, entries := range groups {
		if len(entries) > maximumMaterialGroupEntries {
			return false
		}

		remaining := maximumMaterialBytes

		for _, raw := range entries {
			if len(raw) == 0 || len(raw) > maximumMaterialValueBytes || len(raw) > remaining {
				return false
			}

			remaining -= len(raw)
		}
	}

	return true
}

func normalizeSigningLayout(options *BaselineSignOptions) error {
	if options.Validation.Indirect != nil {
		return ErrProfile
	}

	if options.Indirect != nil {
		location := *options.Indirect
		if _, _, err := location.split(); err != nil {
			return err
		}

		options.Indirect = &location
	}

	var err error

	options.Validation, err = normalizeBaselineVerifyOptions(options.Validation)

	return err
}
