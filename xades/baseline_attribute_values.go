package xades

import (
	"context"
	"slices"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/tree"
)

const (
	nameAttributeAuthorities = "AttrAuthoritiesCertValues"
	nameAttributeRevocation  = "AttributeRevocationValues"
)

// AttributeValidation returns owned copies of untrusted attribute authority
// and status material. Neither inclusion nor an authenticated signer role
// establishes the issuer, subject binding, freshness or revocation status.
func (r *BaselineResult) AttributeValidation() ValidationMaterial {
	if r == nil {
		return ValidationMaterial{}
	}

	return cloneMaterial(r.attributeValidation)
}

// SignerValidation returns copies of untrusted unsigned CertificateValues and
// RevocationValues. KeyInfo, timestamps and attribute evidence are separate.
func (r *BaselineResult) SignerValidation() ValidationMaterial {
	if r == nil {
		return ValidationMaterial{}
	}

	return cloneMaterial(r.signerValidation)
}

func appendRoleValidation(ctx context.Context, parent *tree.Node, m ValidationMaterial, certName, statusName string) error {
	if err := checkRawMaterial(ctx, m); err != nil {
		return err
	}

	if err := checkDeltaBases(ctx, m.CRLs); err != nil {
		return err
	}

	certs, err := makeCertificateValues(ctx, m.Certificates)
	if err != nil {
		return err
	}

	status, err := makeRevocationValues(ctx, m.evidence())
	if err != nil {
		return err
	}

	if certs == nil && status == nil {
		return ErrProfile
	}

	if certs != nil {
		certs.Name = name(certName)
		add(parent, certs)
	}

	if status != nil {
		status.Name = name(statusName)
		add(parent, status)
	}

	return nil
}

func (r *BaselineResult) readUnsignedClaims(ctx context.Context, strict bool) error {
	var m, signer ValidationMaterial

	hasRole := len(r.certifiedRoles)+len(r.assertions) > 0
	for _, entry := range r.UnsignedSignatureProperties() {
		if strict && !unsignedSignatureName(entry.Name()) {
			return ErrProfile
		}

		var err error

		switch entry.Name() {
		case name(nameCertificateValues):
			if len(signer.Certificates) != 0 {
				return ErrProfile
			}

			signer.Certificates, err = parseCertificateValues(ctx, entry)
		case name(nameRevocationValues):
			if len(signer.CRLs)+len(signer.OCSPResponses) != 0 {
				return ErrProfile
			}

			signer.CRLs, signer.OCSPResponses, err = parseRevocationValues(ctx, entry)
		case name(nameAttributeAuthorities):
			if !hasRole || len(m.Certificates) != 0 {
				return ErrProfile
			}

			m.Certificates, err = parseCertificateValueChildren(ctx, entry)
		case name(nameAttributeRevocation):
			if !hasRole || len(m.CRLs)+len(m.OCSPResponses) != 0 {
				return ErrProfile
			}

			m.CRLs, m.OCSPResponses, err = parseRevocationValueChildren(ctx, entry)
		case name("AttributeRevocationRefs"), name141("AttributeCertificateRefsV2"):
			if !hasRole {
				return ErrProfile
			}
		}

		if err != nil {
			return err
		}
	}

	if err := checkRawMaterial(ctx, m); err != nil {
		return err
	}

	if err := checkDeltaBases(ctx, m.CRLs); err != nil {
		return err
	}

	if err := checkRawMaterial(ctx, signer); err != nil {
		return err
	}

	if err := checkDeltaBases(ctx, signer.CRLs); err != nil {
		return err
	}

	r.signerValidation = signer
	r.attributeValidation = m

	return nil
}

// checkGenerationMaterial applies one aggregate size and duplicate budget to
// every value emitted by SignBaseline, including custom KeyInfo certificates.
func checkGenerationMaterial(ctx context.Context, selected document.Element, embedded [][]byte, options BaselineSignOptions) error {
	info, err := childNamed(selected, ds(lexicon.DSigElementKeyInfo))
	if err != nil {
		return err
	}

	for _, data := range info.Children() {
		for _, value := range data.Children() {
			if value.Name() == ds(lexicon.DSigElementX509CRL) {
				return ErrProfile
			}
		}
	}

	all := ValidationMaterial{Certificates: slices.Clone(embedded)}

	for _, group := range []*ValidationMaterial{options.SignerValidation, options.AttributeValidation, options.AnyValidation} {
		if group == nil {
			continue
		}

		all.Certificates = append(all.Certificates, group.Certificates...)
		all.CRLs = append(all.CRLs, group.CRLs...)
		all.OCSPResponses = append(all.OCSPResponses, group.OCSPResponses...)
	}

	return checkRawMaterial(ctx, all)
}
