package xades

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/pki"
)

// ValidationPath is a successful offline PKIX decision for one exact signer.
// StatusSigners supplies paths for delegated CRL or OCSP signers outside the
// primary chain. Every supplied path must match an authenticated evidence
// signer. Decisions remain scoped to their original policy and time.
type ValidationPath struct {
	Result        *pki.Result
	StatusSigners []*pki.Result
}

func pathFingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

// Material extracts the chain (including its anchor), status signer paths
// and original DER evidence used by a successful revocation decision.
// A negative, absent or incomplete decision is never converted into values.
func (v ValidationPath) Material(ctx context.Context, leaf []byte) (ValidationMaterial, error) {
	var empty, values ValidationMaterial
	if ctx == nil || v.Result.RevocationStatus() != pki.Valid || len(v.StatusSigners) > maximumMaterialCertificates {
		return empty, ErrProfile
	}

	if err := ctx.Err(); err != nil {
		return empty, err
	}

	chain := v.Result.ChainDER()
	if len(chain) < 2 || !bytes.Equal(chain[0], leaf) {
		return empty, ErrCertificate
	}

	values.Certificates = chain
	used := map[string]bool{}
	targets := map[string]bool{}
	sources := map[string]bool{}

	facts := v.Result.Evidence()
	for _, fact := range facts {
		if err := ctx.Err(); err != nil {
			return empty, err
		}

		if fact.AuthenticationStatus() != pki.Valid || fact.TargetCertificateSHA256() == pathFingerprint(chain[len(chain)-1]) {
			return empty, ErrProfile
		}

		targets[fact.TargetCertificateSHA256()] = true
		used[fact.SignerCertificateSHA256()] = true

		sources[fact.FingerprintSHA256()] = true
		switch fact.Kind() {
		case pki.EvidenceCRL:
			values.CRLs = appendUnique(values.CRLs, fact.DER())
		case pki.EvidenceOCSP:
			values.OCSPResponses = appendUnique(values.OCSPResponses, fact.DER())
		default:
			return empty, ErrProfile
		}
	}

	for _, fact := range facts {
		for _, dependency := range fact.Dependencies() {
			if !sources[dependency] {
				return empty, ErrProfile
			}
		}
	}

	for _, der := range chain[:len(chain)-1] {
		if !targets[pathFingerprint(der)] {
			return empty, ErrLevel
		}
	}

	if err := v.addStatusSigners(&values, used); err != nil {
		return empty, err
	}

	if err := checkRawMaterial(ctx, values); err != nil {
		return empty, err
	}

	if err := checkDeltaBases(ctx, values.CRLs); err != nil {
		return empty, err
	}

	return values, nil
}

// CounterPath binds an authenticated child XAdES signature to a path for
// its exact signer. The enclosing signature must be from the same snapshot.
type CounterPath struct {
	Signature *BaselineResult
	Path      ValidationPath
}

// SignerValues constructs the nonduplicating CertificateValues and
// RevocationValues of EN 319 132-1 §§5.4.2 and 5.4.3. Countersignature
// evidence is optional. Only explicitly verified children may contribute.
// The baseline profile carries status values outside KeyInfo.
func SignerValues(ctx context.Context, base *BaselineResult, signer ValidationPath, counters []CounterPath) (ValidationMaterial, error) {
	var empty ValidationMaterial
	if ctx == nil || base == nil || base.Basic() == nil || base.Basic().Signature() == nil || len(counters) > maximumMaterialCertificates {
		return empty, ErrProfile
	}

	values, err := signer.Material(ctx, base.Basic().CertificateDER())
	if err != nil {
		return empty, err
	}

	present, err := baselineEmbeddedCertificates(ctx, base.Basic().Signature().Signature(), base.Basic().CertificateDER())
	if err != nil {
		return empty, err
	}

	values.Certificates = subtractDER(values.Certificates, present...)

	for _, counter := range counters {
		child := counter.Signature.Basic()
		if child == nil || VerifyCounterSignature(ctx, base.Basic(), child.Signature()) != nil {
			return empty, ErrProfile
		}

		material, err := counter.Path.Material(ctx, child.CertificateDER())
		if err != nil {
			return empty, err
		}

		embedded, err := baselineEmbeddedCertificates(ctx, child.Signature().Signature(), child.CertificateDER())
		if err != nil {
			return empty, err
		}

		existing := counter.Signature.SignerValidation()
		material.Certificates = subtractDER(material.Certificates, present...)
		material.Certificates = subtractDER(material.Certificates, embedded...)
		material.Certificates = subtractDER(material.Certificates, existing.Certificates...)
		material.CRLs = subtractDER(material.CRLs, existing.CRLs...)

		material.OCSPResponses = subtractDER(material.OCSPResponses, existing.OCSPResponses...)
		if err := mergeBaselineData(&values, material); err != nil {
			return empty, err
		}
	}

	if err := checkDeltaBases(ctx, values.CRLs); err != nil {
		return empty, err
	}

	return values, nil
}

// CheckSignerValues requires exact set equality with the selected paths.
// Unrelated certificates or status values, including those solely for
// timestamp or attribute authorities, fail even if all required values exist.
func CheckSignerValues(ctx context.Context, base *BaselineResult, signer ValidationPath, counters []CounterPath) error {
	want, err := SignerValues(ctx, base, signer, counters)
	if err != nil {
		return err
	}

	got := base.SignerValidation()
	if len(want.Certificates) != len(got.Certificates) || len(want.CRLs) != len(got.CRLs) || len(want.OCSPResponses) != len(got.OCSPResponses) {
		return ErrLevel
	}

	for _, cert := range want.Certificates {
		if !containsDER(got.Certificates, cert) {
			return ErrCertificate
		}
	}

	return (revGroup{data: want}).present(got)
}

// AddSignerValues appends both properties to a new direct signature snapshot.
// Existing values cannot be overwritten. If other signatures must survive,
// callers must also verify them against the returned document.
func AddSignerValues(ctx context.Context, base *BaselineResult, verify BaselineVerifyOptions, signer ValidationPath, counters []CounterPath) (*document.Document, *BaselineResult, error) {
	values, err := SignerValues(ctx, base, signer, counters)
	if err != nil {
		return nil, nil, err
	}

	return augmentBaseline(ctx, base, verify, func(parent *tree.Node) error {
		return appendRoleValidation(ctx, parent, values, nameCertificateValues, nameRevocationValues)
	})
}

func (v ValidationPath) addStatusSigners(values *ValidationMaterial, used map[string]bool) error {
	for _, path := range v.StatusSigners {
		extra := path.ChainDER()
		if len(extra) == 0 || !used[pathFingerprint(extra[0])] {
			return ErrProfile
		}

		if err := mergeBaselineData(values, ValidationMaterial{Certificates: extra}); err != nil {
			return err
		}
	}

	for _, der := range values.Certificates {
		delete(used, pathFingerprint(der))
	}

	if len(used) != 0 {
		return ErrCertificate
	}

	return nil
}
