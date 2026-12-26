package ocsphttp

import (
	"context"
	"crypto/tls"
	"sync"
	"time"

	"github.com/skarm/xmlsec/pki"
)

// StapleRefresher maintains one server identity's verified staple. Do not copy
// it. Run performs all network I/O. GetCertificate may run concurrently.
type StapleRefresher struct {
	client   *Client
	cert     tls.Certificate
	plan     fetchPlan
	now      func() time.Time
	interval time.Duration

	mu      sync.Mutex
	run     context.Context
	latest  time.Time
	current *pki.OCSPResult
	err     error

	// Only the single writer in Run accesses these signed time bounds.
	thisUpdate, producedAt time.Time
	blocked                bool
}

// NewStapleRefresher prepares a nonce-free request without performing I/O.
// The RFC 9919 client supplies the explicit endpoint and signer restrictions.
// Keep cert, issuerDER and policy immutable. ClockSkew must be zero. The
// interval between a completed attempt and the next must be at least one second.
func NewStapleRefresher(client *Client, cert tls.Certificate, issuerDER []byte, policy StaplePolicy, interval time.Duration) (*StapleRefresher, error) {
	if client == nil || client.profile != pki.OCSPRFC9919 || len(cert.Certificate) == 0 ||
		policy.Options.ClockSkew != 0 || interval < time.Second {
		return nil, pki.ErrPolicy
	}

	target := pki.OCSPTarget{CertificateDER: cert.Certificate[0], IssuerDER: issuerDER}
	ctx := context.Background()

	msg, err := stapleRequest(ctx, target)
	if err != nil {
		return nil, err
	}

	if policy.Options.MaxBytes == 0 {
		policy.Options.MaxBytes = defaultResponseLimit
	}

	plan, err := client.planFetch(ctx, msg, []pki.OCSPTarget{target}, time.Time{}, policy.Options)
	if err != nil {
		return nil, err
	}

	if policy.Now == nil {
		policy.Now = time.Now
	}

	return &StapleRefresher{
		client: client, cert: cert, plan: plan, now: policy.Now, interval: interval, err: pki.ErrUnavailable,
	}, nil
}

// Run refreshes immediately and then serially until cancellation. It returns
// ctx.Err() after clearing the staple. A second call returns pki.ErrPolicy.
func (s *StapleRefresher) Run(ctx context.Context) error {
	if s == nil || s.client == nil || ctx == nil {
		return pki.ErrPolicy
	}

	s.mu.Lock()
	if s.run != nil {
		s.mu.Unlock()
		return pki.ErrPolicy
	}

	s.run = ctx
	s.mu.Unlock()

	for ctx.Err() == nil {
		result, err := s.refresh(ctx)
		s.publish(result, err)

		select {
		case <-ctx.Done():
		case <-time.After(s.interval):
		}
	}

	s.publish(nil, ctx.Err())

	return ctx.Err()
}

func (s *StapleRefresher) publish(result *pki.OCSPResult, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if err == nil {
		err = s.checkTime(result)
		if err != nil {
			result = nil
		}
	}

	s.current, s.err = result, err
}

// LastError reports the most recent refresh failure, or pki.ErrUnavailable
// before the first attempt. Only GetCertificate checks current freshness.
func (s *StapleRefresher) LastError() error {
	if s == nil || s.client == nil {
		return pki.ErrPolicy
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	return s.err
}

// checkTime requires the lock. The refresher uses an exclusive nextUpdate.
func (s *StapleRefresher) checkTime(result *pki.OCSPResult) error {
	now := s.now().Round(0)
	if now.IsZero() || now.Before(s.latest) {
		return pki.ErrUnavailable
	}

	s.latest = now

	if result != nil {
		report := result.Report()
		if !now.Before(report.NextUpdate) {
			return pki.ErrOCSPExpired
		}

		if age := s.plan.options.MaxAge; age > 0 && now.After(report.ThisUpdate.Add(age)) {
			return pki.ErrUnavailable
		}
	}

	return nil
}

// snapshot samples wall time in lock order. A backward jump discards the
// staple even if the clock subsequently recovers between refreshes.
func (s *StapleRefresher) snapshot(refresh bool) (fetchPlan, *pki.OCSPResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	plan := s.plan

	current := s.current
	if refresh {
		current = nil
	}

	if err := s.checkTime(current); err != nil {
		s.current, s.err = nil, err
		return plan, nil, err
	}

	plan.at = s.latest

	if refresh {
		return plan, nil, nil
	}

	return plan, current, s.err
}

func (s *StapleRefresher) refresh(ctx context.Context) (*pki.OCSPResult, error) {
	ctx, cancel := context.WithTimeout(ctx, s.client.timeout)
	defer cancel()

	// Use Fetch's bounded exchange and verification without reading or
	// populating the client's independent HTTP cache. Verify at receipt.
	record, err := s.client.exchange(ctx, s.plan.der, s.plan.maxBytes, true)
	if err != nil {
		return nil, err
	}

	plan, _, err := s.snapshot(true)
	if err != nil {
		return nil, err
	}

	results, err := plan.verify(ctx, record.der)
	if err != nil {
		return nil, err
	}

	result, err := s.accept(results[0])

	if failure := ctx.Err(); failure != nil {
		return nil, failure
	}

	return result, err
}

// Remember both signed time bounds across failures. Even a negative assertion
// that advances only one bound prevents replay of the preceding GOOD.
func (s *StapleRefresher) accept(result *pki.OCSPResult) (*pki.OCSPResult, error) {
	report := result.Report()
	if report.Status != pki.OCSPGood {
		s.blocked = true

		if report.ThisUpdate.After(s.thisUpdate) {
			s.thisUpdate = report.ThisUpdate
		}

		if report.ProducedAt.After(s.producedAt) {
			s.producedAt = report.ProducedAt
		}

		return goodStaple(result)
	}

	if report.ThisUpdate.Before(s.thisUpdate) || report.ProducedAt.Before(s.producedAt) ||
		s.blocked && (report.ThisUpdate.Equal(s.thisUpdate) || report.ProducedAt.Equal(s.producedAt)) {
		return nil, pki.ErrUnavailable
	}

	s.thisUpdate, s.producedAt, s.blocked = report.ThisUpdate, report.ProducedAt, false

	return result, nil
}

// GetCertificate is a tls.Config.GetCertificate callback. Leave Certificates
// empty. Every invocation revalidates the signed response without network I/O.
func (s *StapleRefresher) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	if s == nil || s.client == nil || hello == nil {
		return nil, pki.ErrPolicy
	}

	plan, current, err := s.snapshot(false)
	if err != nil {
		return nil, err
	}

	der := current.DER()
	if _, err := plan.verify(hello.Context(), der); err != nil {
		return nil, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.current != current || s.run.Err() != nil {
		return nil, pki.ErrUnavailable
	}

	if err := s.checkTime(current); err != nil {
		s.current, s.err = nil, err
		return nil, err
	}

	selected := s.cert
	selected.OCSPStaple = der

	return &selected, nil
}
