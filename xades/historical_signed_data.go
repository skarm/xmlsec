package xades

import (
	"context"

	"github.com/skarm/xmlsec/evidence/ers"
	"github.com/skarm/xmlsec/internal/nilcheck"
	"github.com/skarm/xmlsec/pki"
	"github.com/skarm/xmlsec/timestamp"
)

func hasSealingData(m ValidationMaterial) bool {
	return len(m.Certificates)+len(m.CRLs)+len(m.OCSPResponses) != 0
}

func sealingMaterial(m ValidationMaterial) pki.Evidence {
	return pki.Evidence{Intermediates: m.Certificates, CRLs: m.CRLs, OCSPResponses: m.OCSPResponses}
}

func checkSignedData(ctx context.Context, options ers.VerifyOptions, m ValidationMaterial) error {
	if !options.UseSignedDataRevocation {
		return ers.ErrPolicy
	}

	if err := checkRawMaterial(ctx, m); err != nil {
		return err
	}

	return checkDeltaBases(ctx, m.CRLs)
}

func sealingIssuer(ctx context.Context, issuer ers.TokenIssuer, options ers.VerifyOptions, material ValidationMaterial) (ers.TokenIssuer, error) {
	if !hasSealingData(material) {
		return issuer, nil
	}

	if nilcheck.IsNil(issuer) {
		return nil, ers.ErrPolicy
	}

	if err := checkSignedData(ctx, options, material); err != nil {
		return nil, err
	}

	// Freeze the selected objects before invoking an external issuer.
	data := sealingMaterial(cloneMaterial(material))

	return ers.TokenIssuerFunc(func(ctx context.Context, imprint timestamp.Imprint) ([]byte, error) {
		raw, err := issuer.Issue(ctx, imprint)
		if err != nil {
			return nil, err
		}

		token, err := timestamp.ParseToken(ctx, raw)
		if err != nil {
			return nil, err
		}

		next, err := token.WithValidationData(ctx, data)
		if err != nil {
			return nil, err
		}

		return next.DER(), nil
	}), nil
}
