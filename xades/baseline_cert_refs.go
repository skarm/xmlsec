package xades

import (
	"bytes"
	"context"
	"slices"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/tree"
)

const (
	completeCertificateRefs  = "CompleteCertificateRefsV2"
	attributeCertificateRefs = "AttributeCertificateRefsV2"
	certRefs                 = "CertRefs"
)

// ValidationCertificateReferences selects the exact DER sets for Annex A.1.1
// and A.1.3. Path selection and trust belong to the caller. An empty set
// requires absence of the corresponding unsigned property.
type ValidationCertificateReferences struct {
	// Complete lists applicable CA and anchor certificates, excluding the signer.
	// It may also include relevant timestamp and status authority paths.
	Complete [][]byte
	// Attribute lists remaining authority certificates for incorporated role
	// credentials, excluding any already referenced by SigningCertificateV2
	// or CompleteCertificateRefsV2.
	Attribute [][]byte
}

func (refs *ValidationCertificateReferences) build(ctx context.Context, parent *tree.Node, sign BaselineSignOptions) error {
	if refs == nil {
		return nil
	}

	if len(refs.Attribute) > 0 && len(sign.Properties.CertifiedRoles)+len(sign.Properties.SignedAssertions) == 0 {
		return ErrProfile
	}

	for _, group := range refs.groups() {
		if len(group.values) == 0 {
			continue
		}

		if err := checkRawMaterial(ctx, ValidationMaterial{Certificates: group.values}); err != nil {
			return err
		}

		prop := node141(group.local)
		list := node141(certRefs)

		for _, der := range group.values {
			item, err := buildBaselineCertificate(ctx, CertificateIdentifier{DER: der}, sign.Validation)
			if err != nil {
				return err
			}

			add(list, item)
		}

		add(prop, list)
		add(parent, prop)
	}

	return nil
}

type certificateGroup struct {
	local  string
	values [][]byte
}

func (refs *ValidationCertificateReferences) groups() [2]certificateGroup {
	return [2]certificateGroup{{completeCertificateRefs, refs.Complete}, {attributeCertificateRefs, refs.Attribute}}
}

func (refs *ValidationCertificateReferences) check(ctx context.Context, unsigned document.Element, embedded [][]byte, signer []byte, signed []CertificateReference, options BaselineVerifyOptions) error {
	if refs == nil {
		return nil
	}

	props := (&BaselineResult{unsigned: unsigned}).UnsignedSignatureProperties()

	required, available, err := referenceCertificates(ctx, props, embedded)
	if err != nil {
		return err
	}

	for _, group := range refs.groups() {
		element, err := group.find(props)
		if err != nil {
			return err
		}

		if len(group.values) == 0 && !element.Valid() {
			continue
		}

		if len(group.values) == 0 || !element.Valid() {
			return ErrProfile
		}

		if err := checkRawMaterial(ctx, ValidationMaterial{Certificates: group.values}); err != nil {
			return err
		}

		for _, der := range group.values {
			if bytes.Equal(der, signer) || required && !containsDER(available, der) {
				return ErrCertificate
			}

			if group.local == attributeCertificateRefs {
				if containsDER(refs.Complete, der) || slices.ContainsFunc(signed, func(r CertificateReference) bool { return bytes.Equal(r.certificate, der) }) {
					return ErrCertificate
				}
			}
		}

		if err := group.check(ctx, element, options); err != nil {
			return err
		}
	}

	return nil
}

func containsDER(set [][]byte, der []byte) bool {
	return slices.ContainsFunc(set, func(value []byte) bool { return bytes.Equal(value, der) })
}

func referenceCertificates(ctx context.Context, props []document.Element, embedded [][]byte) (bool, [][]byte, error) {
	required := false
	available := slices.Clone(embedded)

	for _, prop := range props {
		if err := ctx.Err(); err != nil {
			return false, nil, err
		}

		switch prop.Name() {
		case name(nameAttributeAuthorities), name(nameCertificateValues):
			required = true
		case name141(nameArchiveTimeStamp):
			required = true
			continue
		case name141("AnyValidationData"), name141(nameTimeStampValidationData):
			if !slices.ContainsFunc(prop.Children(), func(e document.Element) bool { return e.Name() == name(nameCertificateValues) }) {
				continue
			}

			child, err := childNamed(prop, name(nameCertificateValues))
			if err != nil {
				return false, nil, err
			}

			required = required || prop.Name() == name141("AnyValidationData")
			prop = child
		default:
			continue
		}

		values, err := parseCertificateValueChildren(ctx, prop)
		if err != nil {
			return false, nil, err
		}

		if len(available)+len(values) > maximumCertificateCandidates {
			return false, nil, ErrProfile
		}

		available = append(available, values...)
	}

	return required, available, nil
}

func (group certificateGroup) check(ctx context.Context, prop document.Element, options BaselineVerifyOptions) error {
	children, err := baselineContent(prop)
	if err != nil || optionalID(prop) != nil || len(children) != 1 || children[0].Name() != name141(certRefs) || attrs(children[0]) != nil {
		return ErrProfile
	}

	entries, err := baselineContent(children[0])
	if err != nil || len(entries) != len(group.values) {
		return ErrProfile
	}

	remaining := slices.Clone(group.values)
	for _, entry := range entries {
		ref, err := parseBaselineCertificate(ctx, entry, remaining, options)
		if err != nil {
			return err
		}

		idx := slices.IndexFunc(remaining, func(value []byte) bool { return bytes.Equal(value, ref.certificate) })
		if idx < 0 {
			return ErrCertificate
		}

		remaining = slices.Delete(remaining, idx, idx+1)
	}

	return nil
}

func (group certificateGroup) find(props []document.Element) (document.Element, error) {
	var element document.Element

	for _, prop := range props {
		if prop.Name() == name141(group.local) {
			if element.Valid() {
				return document.Element{}, ErrProfile
			}

			element = prop
		}
	}

	return element, nil
}
