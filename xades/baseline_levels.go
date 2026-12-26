package xades

import (
	"context"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/timestamp"
)

// BaselineServices supplies the complete DER sets selected by an independent
// path and status decision. For LT and LTA each active role needs certificate
// and status material. Timestamp material covers all applicable tokens.
// TSA trust, revocation decisions, proof chronology and algorithm suitability
// are outside the table check and must be established separately.
type BaselineServices struct {
	// Signer must include the authenticated signer certificate itself.
	Signer     ValidationMaterial
	Attribute  ValidationMaterial
	Timestamps ValidationMaterial
	// Renewals supplies one replacement policy per RenewedDigestsV2 in order.
	Renewals []DigestRenewal
	// Limits bounds replay of timestamp input and the aggregate token count.
	Limits DataTimestampLimits
}

// CheckBaselineRequirements checks the selected column of EN 319 132-1
// table 2 against a direct verified baseline and caller-selected services.
// It returns the properties marked * in that column as recommendations,
// not violations. It never substitutes another level. Success proves only
// property, imprint and service-material constraints, not evidence trust.
func CheckBaselineRequirements(ctx context.Context, base *BaselineResult, level Level, services BaselineServices) ([]document.Element, error) {
	if ctx == nil || base == nil || base.Basic() == nil || base.indirect != nil || base.Basic().Signature() == nil || len(base.Basic().Signature().References()) < 2 {
		return nil, ErrProfile
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	if level != LevelBB && level != LevelBT && level != LevelLT && level != LevelLTA {
		return nil, ErrLevel
	}

	limits, err := normalizeDataTimestampLimits(services.Limits)
	if err != nil {
		return nil, err
	}

	state := baselineColumn{level: level, base: base, limits: limits, counts: make(map[document.Name]int), renewals: services.Renewals}
	if err := state.collect(ctx); err != nil {
		return nil, err
	}

	if err := state.require(ctx, services); err != nil {
		return nil, err
	}

	return state.discouraged, nil
}

type baselineColumn struct {
	level       Level
	base        *BaselineResult
	limits      DataTimestampLimits
	counts      map[document.Name]int
	discouraged []document.Element
	any, tsa    ValidationMaterial
	renewals    []DigestRenewal
	tokens      int
	authorize   func(context.Context, document.Element, *timestamp.Token) error
}

func (c *baselineColumn) longTerm() bool { return c.level == LevelLT || c.level == LevelLTA }

func (c *baselineColumn) collect(ctx context.Context) error {
	entries := c.base.UnsignedSignatureProperties()
	if len(entries) > maximumPreservationProperties {
		return ErrProfile
	}

	seen := make(map[document.Element]bool)

	for _, claim := range c.base.DataTimestamps() {
		prop := claim.Element()
		if !seen[prop] {
			if err := c.stamp(ctx, prop); err != nil {
				return err
			}

			seen[prop] = true
		}
	}

	for _, prop := range entries {
		if err := ctx.Err(); err != nil {
			return err
		}

		if err := c.accept(ctx, prop); err != nil {
			return err
		}
	}

	if len(c.renewals) != 0 {
		return ErrLevel
	}

	return nil
}

func (c *baselineColumn) accept(ctx context.Context, prop document.Element) error {
	n := prop.Name()

	c.counts[n]++
	switch n {
	case name(nameCounterSignature), name141(namePolicyStore):
		return nil
	case name(nameSignatureTimeStamp):
		if c.level == LevelBB {
			c.discouraged = append(c.discouraged, prop)
		}
	case name141(completeCertificateRefs), name141(attributeCertificateRefs), name(completeRevocationRefs), name(attributeRevocationRefs), name141(sigAndRefsTime), name141(refsOnlyTime):
		if c.longTerm() || !unsignedTimestamp(n) && c.counts[n] > 1 {
			return ErrLevel
		}

		c.discouraged = append(c.discouraged, prop)
	case name141(nameArchiveTimeStamp), name141(renewedV2):
		if c.level != LevelLTA {
			c.discouraged = append(c.discouraged, prop)
		}

		if n == name141(renewedV2) {
			if len(c.renewals) == 0 {
				return ErrLevel
			}

			policy := c.renewals[0]
			c.renewals = c.renewals[1:]

			return CheckRenewedDigests(ctx, c.base, prop, policy)
		}
	case name(nameCertificateValues), name(nameRevocationValues), name(nameAttributeAuthorities), name(nameAttributeRevocation), name141(nameAnyValidationData), name141(nameTimeStampValidationData):
		if !c.longTerm() {
			c.discouraged = append(c.discouraged, prop)
		}

		if n == name141(nameAnyValidationData) || n == name141(nameTimeStampValidationData) {
			data, err := ReadValidationData(ctx, prop, ValidationDataOptions{Generating: true})
			if err != nil {
				return err
			}

			if n == name141(nameAnyValidationData) {
				return mergeBaselineData(&c.any, data.Material)
			}

			return mergeBaselineData(&c.tsa, data.Material)
		}

		if c.counts[n] > 1 {
			return ErrLevel
		}
	default:
		return ErrProfile
	}

	if unsignedTimestamp(n) {
		return c.stamp(ctx, prop)
	}

	return nil
}

func (c *baselineColumn) stamp(ctx context.Context, prop document.Element) error {
	inputs := TimestampInputs{Includes: IncludeOptions{Signature: c.base.Basic().Signature()}, Limits: c.limits}
	if err := CheckTimestampImprints(ctx, prop, inputs); err != nil {
		return err
	}

	for _, child := range prop.Children() {
		if child.Name() != name(nameEncapsulatedTimeStamp) {
			continue
		}

		c.tokens++
		if c.tokens > c.limits.MaxTimestamps {
			return ErrProfile
		}

		token, err := parseDataTimestampToken(ctx, child, c.limits)
		if err != nil {
			return err
		}

		if c.authorize != nil {
			if err := c.authorize(ctx, prop, token); err != nil {
				return err
			}
		}

		if err := mergeBaselineData(&c.tsa, ValidationMaterial{Certificates: token.Certificates()}); err != nil {
			return err
		}
	}

	return nil
}

func mergeBaselineData(dst *ValidationMaterial, m ValidationMaterial) error {
	dst.Certificates = appendUnique(dst.Certificates, m.Certificates...)
	dst.CRLs = appendUnique(dst.CRLs, m.CRLs...)

	dst.OCSPResponses = appendUnique(dst.OCSPResponses, m.OCSPResponses...)
	if len(dst.Certificates) > maximumMaterialCertificates || len(dst.CRLs) > maximumMaterialCRLs || len(dst.OCSPResponses) > maximumMaterialOCSPResponses {
		return ErrProfile
	}

	return nil
}

func (c *baselineColumn) require(ctx context.Context, services BaselineServices) error {
	if c.level != LevelBB && c.counts[name(nameSignatureTimeStamp)] == 0 || c.level == LevelLTA && c.counts[name141(nameArchiveTimeStamp)] == 0 {
		return ErrLevel
	}

	if !c.longTerm() {
		return nil
	}

	leaf := c.base.Basic().CertificateDER()
	if !containsDER(services.Signer.Certificates, leaf) {
		return ErrCertificate
	}

	certs, err := baselineEmbeddedCertificates(ctx, c.base.Basic().Signature().Signature(), leaf)
	if err != nil {
		return err
	}

	signer := c.base.SignerValidation()
	if err := mergeBaselineData(&signer, ValidationMaterial{Certificates: certs}); err != nil {
		return err
	}

	if err := requireBaselineMaterial(ctx, services.Signer, signer, c.any); err != nil {
		return err
	}

	if len(c.base.assertions)+len(c.base.certifiedRoles) > 0 {
		if err := requireBaselineMaterial(ctx, services.Attribute, c.base.AttributeValidation(), c.any); err != nil {
			return err
		}
	}

	return requireBaselineMaterial(ctx, services.Timestamps, c.tsa, c.any)
}

func requireBaselineMaterial(ctx context.Context, want, have, anyData ValidationMaterial) error {
	if len(want.Certificates) == 0 || len(want.CRLs)+len(want.OCSPResponses) == 0 {
		return ErrLevel
	}

	if err := checkRawMaterial(ctx, want); err != nil {
		return err
	}

	if err := checkDeltaBases(ctx, want.CRLs); err != nil {
		return err
	}

	if err := mergeBaselineData(&have, anyData); err != nil {
		return err
	}

	for _, der := range want.Certificates {
		if !containsDER(have.Certificates, der) {
			return ErrLevel
		}
	}

	if err := (revGroup{data: want}).present(have); err != nil {
		return ErrLevel
	}

	return nil
}
