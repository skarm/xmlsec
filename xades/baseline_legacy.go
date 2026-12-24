package xades

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/keyinfo"
	"github.com/skarm/xmlsec/xmldsig"
)

// ErrDeprecatedProperty identifies an Annex D property in a signature
// submitted for current baseline verification. It never requests fallback.
var ErrDeprecatedProperty = errors.New("deprecated XAdES property")

func rejectDeprecated(layout baselineLayout) error {
	for _, item := range layout.signature.Children() {
		switch item.Name() {
		case name("SigningCertificate"), name("SignatureProductionPlace"), name("SignerRole"):
			return fmt.Errorf("%w: %w: %s", ErrProfile, ErrDeprecatedProperty, item.Name().Local)
		}
	}

	for _, item := range (&BaselineResult{unsigned: layout.unsigned}).UnsignedSignatureProperties() {
		switch item.Name() {
		case name("CompleteCertificateRefs"), name("AttributeCertificateRefs"), name("SigAndRefsTimeStamp"), name("RefsOnlyTimeStamp"), name(nameArchiveTimeStamp):
			return fmt.Errorf("%w: %w: %s", ErrProfile, ErrDeprecatedProperty, item.Name().Local)
		}
	}

	return nil
}

// LegacyBaselineResult denotes an authenticated direct TS 103 171 V2.1.1
// B-level signature in the supported subset. It grants no baseline level,
// signer trust or approval of third-party statements.
type LegacyBaselineResult struct {
	result *BaselineResult
}

// Signature returns the immutable XML signature result for the legacy input.
func (r *LegacyBaselineResult) Signature() *xmldsig.SignatureResult {
	if r == nil || r.result == nil {
		return nil
	}

	return r.result.Basic().Signature()
}

// VerifyLegacyBaseline verifies the signed UTC time, legacy certificate
// digest, issuer and serial, KeyInfo and data-object formats. It accepts
// exactly the legacy mandatory signed signature properties. Unsigned
// preservation is restricted to supplemental AnyValidationData.
func VerifyLegacyBaseline(ctx context.Context, doc *document.Document, selected document.Element, certificate []byte, options BaselineVerifyOptions) (*LegacyBaselineResult, error) {
	result, err := verifyBaseline(ctx, doc, selected, certificate, options, true)
	if err != nil {
		return nil, err
	}

	if len(result.UnsignedDataObjectProperties()) != 0 {
		return nil, ErrProfile
	}

	for _, entry := range result.UnsignedSignatureProperties() {
		if entry.Name() != name141(nameAnyValidationData) {
			return nil, ErrProfile
		}

		if _, err := ReadValidationData(ctx, entry, ValidationDataOptions{}); err != nil {
			return nil, err
		}
	}

	return &LegacyBaselineResult{result: result}, nil
}

func parseLegacyClaims(ctx context.Context, element document.Element, signer *x509.Certificate, options BaselineVerifyOptions, verified *xmldsig.SignatureResult, result *BaselineResult) error {
	claims, err := children(element, name(nameSigningTime), name("SigningCertificate"))
	if err != nil || attrs(claims[1]) != nil {
		return ErrProfile
	}

	result.signingTime, result.basic.claimedTime, err = parseBaselineTime(claims[0])
	if err != nil {
		return err
	}

	if _, err := baselineEmbeddedCertificates(ctx, verified.Signature(), signer.Raw); err != nil {
		return err
	}

	certs, err := children(claims[1], name(nameCert))
	if err != nil || attrs(certs[0]) != nil {
		return ErrProfile
	}

	fields, err := children(certs[0], name(nameCertDigest), name("IssuerSerial"))
	if err != nil || attrs(fields[1]) != nil {
		return ErrProfile
	}

	method, sum, err := parseBaselineDigest(ctx, fields[0], options)
	if err != nil {
		return err
	}

	bound, err := matchBaselineCertificate([][]byte{signer.Raw}, method, sum, options)
	if err != nil {
		return err
	}

	identifiers, err := children(fields[1], ds("X509IssuerName"), ds("X509SerialNumber"))
	if err != nil {
		return err
	}

	issuer, err := keyinfo.FormatDistinguishedName(signer.RawIssuer)
	if err != nil || !statusField(identifiers[0], issuer) || !statusField(identifiers[1], signer.SerialNumber.String()) {
		return ErrCertificate
	}

	result.certificates = []CertificateReference{{certificate: bound, digest: sum, digestMethod: method}}

	return nil
}

// AddLegacyValidationData augments the supported legacy B-level signature
// only with current AnyValidationData. Existing archival or unknown evidence
// is rejected before modification. The signed claims are never rewritten.
func AddLegacyValidationData(ctx context.Context, legacy *LegacyBaselineResult, material ValidationMaterial, options BaselineVerifyOptions) (*document.Document, *LegacyBaselineResult, error) {
	if ctx == nil || legacy.Signature() == nil {
		return nil, nil, ErrProfile
	}

	prop, err := BuildValidationData(ctx, material, false, "")
	if err != nil {
		return nil, nil, err
	}

	selected := legacy.Signature().Signature()
	doc, _ := tree.Unwrap(selected)

	draft, parent, err := sealingUnsignedDraft(ctx, doc, selected)
	if err != nil {
		return nil, nil, err
	}

	add(parent, tree.ImportSubtree(tree.Root(prop)))

	next, err := publishDraft(ctx, draft)
	if err != nil {
		return nil, nil, err
	}

	mapped, err := remapBaselineElement(doc, next, selected)
	if err != nil {
		return nil, nil, err
	}

	options.Signature, err = remapBaselineSignatureOptions(doc, next, options.Signature)
	if err != nil {
		return nil, nil, err
	}

	checked, err := VerifyLegacyBaseline(ctx, next, mapped, legacy.result.Basic().CertificateDER(), options)
	if err != nil {
		return nil, nil, err
	}

	return next, checked, nil
}
