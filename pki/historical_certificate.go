package pki

import (
	"context"
	"crypto/sha256"
	"errors"
	"time"

	"github.com/skarm/xmlsec/internal/lexicon"
)

// CertificateAssessment describes the EN 319 102-1 certificate check before
// any past validation. A path or status assertion on failure is diagnostic
// only. Trust requires a nonnil Result and a nil error.
type CertificateAssessment struct {
	// At is the session's explicit evaluation instant.
	At time.Time
	// FreshnessAt is the proof time used for a separate freshness retry.
	// Zero indicates the ordinary evaluation at At.
	FreshnessAt time.Time
	// Path is the successful path or the last prospective chain evaluated.
	Path *HistoricalPath
	// SubIndication is empty on success.
	SubIndication string
	// Evidence contains selected authenticated status assertions, including
	// stale assertions and certificate holds. Callers own the returned slice.
	Evidence []*VerifiedEvidence
	// StaleEvidence identifies the authenticated assertion that failed the
	// freshness check. Holds and missing status information leave it nil.
	StaleEvidence *VerifiedEvidence
	// RetryAt is nextUpdate when the failing status suggested a retry time.
	RetryAt time.Time
}

// ValidateCurrentCertificate requires both ordinary PKI acceptance and the
// session's temporal constraints. It retains diagnostics when the ordinary
// validity check fails before revocation processing. No proof is inferred.
func (s *HistoricalSession) ValidateCurrentCertificate(ctx context.Context, targetDER []byte) (*Result, CertificateAssessment, error) {
	return s.validateCertificate(ctx, targetDER, time.Time{})
}

// ValidateCertificateFreshnessAt repeats current path validation with an
// independently authenticated signature proof time for §5.5.4(6). Only
// revocation freshness on the main path uses proof. Certificate validity,
// status selection, authorization paths and revocation remain current.
// Never supply an unauthenticated signing-time claim.
func (s *HistoricalSession) ValidateCertificateFreshnessAt(ctx context.Context, targetDER []byte, proof time.Time) (*Result, CertificateAssessment, error) {
	if s == nil || proof.IsZero() || proof.After(s.now) {
		return nil, CertificateAssessment{}, ErrPolicy
	}

	return s.validateCertificate(ctx, targetDER, proof)
}

func (s *HistoricalSession) validateCertificate(ctx context.Context, targetDER []byte, proof time.Time) (*Result, CertificateAssessment, error) {
	if err := s.request(ctx); err != nil {
		return nil, CertificateAssessment{}, err
	}

	report := CertificateAssessment{At: s.now, SubIndication: "NO_CERTIFICATE_CHAIN_FOUND"}

	paths, err := s.Paths(ctx, targetDER)
	if err != nil || len(paths) == 0 {
		if _, ok := errors.AsType[historicalConstraintFailure](err); ok {
			report.SubIndication = lexicon.HistoricalCodeChainConstraintsFailure
		}

		return nil, report, errors.Join(ErrCertificate, err)
	}

	var fatal error

	check := func(raw [][]byte) error {
		if fatal != nil {
			return fatal
		}

		for _, path := range paths {
			if !historicalResultPath(&Result{chain: raw}, path) {
				continue
			}

			var cause error

			report, cause = s.assessPath(ctx, path, proof)
			if errors.Is(cause, ErrLimit) || report.finalStatus(cause) {
				fatal = cause
			}

			return cause
		}

		return ErrCertificate
	}

	result, _, verifyErr := s.verifier.VerifyWithPathCheck(ctx, targetDER, s.now, s.evidence, check)
	if ctx.Err() != nil || errors.Is(verifyErr, ErrLimit) || fatal != nil {
		return nil, report, errors.Join(ctx.Err(), verifyErr, fatal)
	}

	if verifyErr == nil {
		return result, report, nil
	}

	// Ordinary PKIX can fail the signer calendar check before considering
	// a path. Run source authentication separately, without granting trust.
	if report.Path == nil {
		for _, path := range paths {
			report, err = s.assessPath(ctx, path, proof)
			if ctx.Err() != nil || errors.Is(err, ErrLimit) || report.finalStatus(err) || report.SubIndication == "OUT_OF_BOUNDS_NOT_REVOKED" {
				break
			}
		}
	}

	if report.SubIndication == "" {
		report.SubIndication = historicalChainFailure
	}

	return nil, report, errors.Join(verifyErr, err)
}

func (a *CertificateAssessment) finalStatus(err error) bool {
	return a.SubIndication == codeRevokedNoPoe || a.SubIndication == historicalTryLater && errors.Is(err, ErrRevoked)
}

func (s *HistoricalSession) assessPath(ctx context.Context, path *HistoricalPath, proof time.Time) (CertificateAssessment, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	report := CertificateAssessment{At: s.now, Path: path, FreshnessAt: proof}
	evaluation := currentPolicyEvaluation{session: s, active: make(map[[sha256.Size]byte]struct{}), report: &report, freshnessAt: proof}

	sub, cause := evaluation.check(ctx, path, false, false)
	report.SubIndication = sub

	if report.classifyBounds(path, cause) {
		cause = errors.Join(ErrCertificate, cause)
	}

	return report, cause
}

// A stale assertion, an entry issued before expiry or a post-expiry
// not-listed assertion without retention cannot establish known good status.
// selectHistoricalStatusFor already enforces the signed retention cutoff.
func (a *CertificateAssessment) classifyBounds(path *HistoricalPath, err error) bool {
	leaf := path.chain[0]
	if !a.At.Before(leaf.NotBefore) && !a.At.After(leaf.NotAfter) {
		return false
	}

	// §5.2.6.4(4a) precedes the calendar check in step 7. Preserve the
	// freshness failure and the assertion needed by §5.6.2.4(5).
	if a.StaleEvidence != nil {
		return false
	}

	if err != nil && (a.SubIndication != historicalTryLater || errors.Is(err, ErrRevoked)) {
		return false
	}

	a.SubIndication = "OUT_OF_BOUNDS_NO_POE"
	if err == nil && a.At.After(leaf.NotAfter) && a.retainedGood(path) {
		a.SubIndication = "OUT_OF_BOUNDS_NOT_REVOKED"
	}

	return true
}

func (a *CertificateAssessment) retainedGood(path *HistoricalPath) bool {
	leaf := path.chain[0]
	digest := sha256.Sum256(leaf.Raw)
	found := false

	for _, fact := range a.Evidence {
		if fact.target != digest {
			continue
		}

		if !fact.ThisUpdate().After(leaf.NotAfter) {
			return false
		}

		found = true
	}

	return found
}

func (a *CertificateAssessment) record(status historicalStatus) {
	if a == nil {
		return
	}

	for _, claim := range status.claims {
		a.Evidence = append(a.Evidence, claim.fact)
	}

	if status.revoked && status.reason == lexicon.RevocationReasonCertificateHold {
		a.RetryAt = status.next
	}
}
