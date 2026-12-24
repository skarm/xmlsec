package xades

import (
	"context"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/pki"
)

// Embedded material is an additional source of untrusted status data. The
// configured roots and the two roles remain independent. Archive timestamps
// require a different process and cannot be dropped during selection.
func (v *WithTimeValidator) withMaterial(ctx context.Context, sig document.Element, evidence ValidationEvidence) (*WithTimeValidator, ValidationEvidence, bool, error) {
	if !v.allowEmbedded {
		return v, evidence, false, nil
	}

	present, err := hasPreservation(sig)
	if err != nil || !present {
		return v, evidence, false, err
	}

	if err := v.signer.CheckEvidenceLimits(ctx, evidence.Signer); err != nil {
		return nil, evidence, false, err
	}

	if err := v.tsa.CheckEvidenceLimits(ctx, evidence.TSA); err != nil {
		return nil, evidence, false, err
	}

	material, err := parsePreservation(ctx, sig, 0)
	if err != nil {
		return nil, evidence, false, err
	}

	local := *v

	local.tsa, err = v.tsa.WithEvidenceCertificates(appendUnique(material.tsa.Certificates, material.signer.Certificates...))
	if err != nil {
		return nil, evidence, false, err
	}

	merge := func(source pki.Evidence, additional ValidationMaterial) pki.Evidence {
		source = historicalEvidenceSlices(source)
		source.Intermediates = appendUnique(source.Intermediates, additional.Certificates...)
		source.CRLs = appendUnique(source.CRLs, additional.CRLs...)
		source.OCSPResponses = appendUnique(source.OCSPResponses, additional.OCSPResponses...)

		return source
	}

	evidence.Signer = merge(evidence.Signer, material.signer)
	evidence.TSA = merge(evidence.TSA, material.tsa)
	evidence.TSA.CRLs = appendUnique(evidence.TSA.CRLs, material.signer.CRLs...)
	evidence.TSA.OCSPResponses = appendUnique(evidence.TSA.OCSPResponses, material.signer.OCSPResponses...)

	return &local, evidence, true, nil
}
