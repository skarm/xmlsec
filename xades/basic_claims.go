package xades

import (
	"context"
	"crypto/x509"
	"errors"
	"strings"
	"time"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/xmldsig"
)

// ErrClaimedSigningTime identifies a signed time outside the configured interval.
var ErrClaimedSigningTime = errors.New("xades: claimed signing time outside accepted interval")

// ErrDataObjectFormat identifies a signed data format or Reference mismatch.
var ErrDataObjectFormat = errors.New("xades: signed data object format mismatch")

// ErrProductionPlace identifies a missing or mismatched signed place claim.
var ErrProductionPlace = errors.New("xades: production place mismatch")

// BasicClaimConstraints restricts the claims in a closed
// enveloped signature. Time and format restrictions are optional.
// Claims supply no independent evidence of time, location or content type.
type BasicClaimConstraints struct {
	// AllowProductionPlace permits disclosure of an optional signed claim
	// without requiring a particular place.
	AllowProductionPlace bool
	// ProductionPlace requires the exact signed place when set. Setting this
	// also permits the place property.
	ProductionPlace ProductionPlace
	// SigningTimeFrom is an inclusive lower bound on the signed UTC instant.
	SigningTimeFrom time.Time
	// SigningTimeThrough is an inclusive upper bound on the signed UTC instant.
	SigningTimeThrough time.Time
	// ObjectReference optionally requires the exact fragment URI of the signed data Reference.
	ObjectReference string
	// MIMEType optionally requires this exact signed media type, including parameters.
	MIMEType string
}

func (c BasicClaimConstraints) validate() error {
	if !c.SigningTimeFrom.IsZero() && !c.SigningTimeThrough.IsZero() && c.SigningTimeFrom.UTC().After(c.SigningTimeThrough.UTC()) {
		return ErrProfile
	}

	if c.ObjectReference != "" && (!strings.HasPrefix(c.ObjectReference, "#") || !tree.NCName(c.ObjectReference[1:])) {
		return ErrProfile
	}

	if c.MIMEType != "" && !validMime(c.MIMEType) {
		return ErrProfile
	}

	return nil
}

func (c BasicClaimConstraints) check(claimed time.Time, ref, mimeType string, place ProductionPlace) error {
	if err := c.validate(); err != nil {
		return err
	}

	var failure error
	if !c.SigningTimeFrom.IsZero() && claimed.Before(c.SigningTimeFrom) || !c.SigningTimeThrough.IsZero() && claimed.After(c.SigningTimeThrough) {
		failure = ErrClaimedSigningTime
	}

	if c.ObjectReference != "" && c.ObjectReference != ref || c.MIMEType != "" && c.MIMEType != mimeType {
		failure = errors.Join(failure, ErrDataObjectFormat)
	}

	if c.ProductionPlace != (ProductionPlace{}) && c.ProductionPlace != place {
		failure = errors.Join(failure, ErrProductionPlace)
	}

	return failure
}

// ClaimedProductionPlace returns the authenticated place claim, or zero when absent.
func (r *BasicResult) ClaimedProductionPlace() ProductionPlace {
	if r == nil {
		return ProductionPlace{}
	}

	return r.place
}

func addBasicClaims(ctx context.Context, ssp *tree.Node, c *x509.Certificate, o SignOptions) error {
	if err := addBasicReferences(ssp, c, o.AdditionalCertificateDigests); err != nil {
		return err
	}

	if source := o.SignaturePolicy; source != nil {
		policy := SignaturePolicy{Implied: source.ID == (CreationPolicyID{}), Identifier: ObjectIdentifier{Identifier: source.ID.Identifier, Qualifier: source.ID.Qualifier}}
		if policy.Implied && source.Document != nil {
			return ErrProfile
		}

		value, err := buildBaselinePolicy(ctx, policy, BaselineVerifyOptions{PolicyDocument: source.Document})
		if err != nil {
			return err
		}

		add(ssp, value)
	}

	if o.ProductionPlace != (ProductionPlace{}) {
		place, err := buildProductionPlace(o.ProductionPlace)
		if err != nil {
			return err
		}

		add(ssp, place)
	}

	return nil
}

type basicSignedClaims struct {
	claimed  time.Time
	place    ProductionPlace
	policy   document.Element
	policyID CreationPolicyID
}

func parseBasicClaims(ctx context.Context, signature document.Element, certificate *x509.Certificate, o VerifyOptions) (basicSignedClaims, error) {
	var claims basicSignedClaims

	fields := signature.Children()

	names := []document.Name{name(nameSigningTime), name(nameSigningCertificateV2)}
	if len(fields) > len(names) && o.AllowSignaturePolicy && fields[len(names)].Name() == name(nameSignaturePolicyIdentifier) {
		claims.policy = fields[len(names)]
		names = append(names, name(nameSignaturePolicyIdentifier))
	}

	if len(fields) > len(names) && (o.Claims.AllowProductionPlace || o.Claims.ProductionPlace != (ProductionPlace{})) {
		names = append(names, name(nameSignatureProductionPlaceV2))
	}

	ssp, err := children(signature, names...)
	if err != nil {
		return claims, err
	}

	claims.claimed, err = parseClaimedSigningTime(ssp[0])
	if err != nil {
		return claims, err
	}

	if err := verifySigningCertificate(ctx, ssp[1], certificate, o.AdditionalCertificateDigests); err != nil {
		return claims, err
	}

	if last := ssp[len(ssp)-1]; last.Name() == name(nameSignatureProductionPlaceV2) {
		place, err := parseProductionPlace(last)
		if err != nil {
			return claims, err
		}

		claims.place = *place
	}

	return claims, nil
}

func (c *basicSignedClaims) check(ctx context.Context, o VerifyOptions, ref, mimeType string) error {
	if c.policy.Valid() {
		// Do not run transforms from a policy outside the basic profile.
		if values := c.policy.Children(); len(values) == 1 && values[0].Name() == name(nameSignaturePolicyID) {
			parts := values[0].Children()
			if len(parts) != 2 || parts[1].Name() != name(nameSigPolicyHash) {
				return ErrPolicyProcessing
			}
		}

		policy, err := parseBaselinePolicy(ctx, c.policy, BaselineVerifyOptions{PolicyDocument: o.PolicyDocument})
		if err != nil {
			return err
		}

		if !policy.Implied && (policy.DigestMethod != xmldsig.SHA256 || len(policy.Transforms) != 0 || len(policy.Qualifiers) != 0) {
			return ErrPolicyProcessing
		}

		c.policyID = CreationPolicyID{Identifier: policy.Identifier.Identifier, Qualifier: policy.Identifier.Qualifier}
	}

	return o.Claims.check(c.claimed, ref, mimeType, c.place)
}
