package timestamp

import (
	"context"
	"crypto/sha256"
	"math/big"
	"time"

	"github.com/skarm/xmlsec/internal/nilcheck"
	"github.com/skarm/xmlsec/pki"
)

// AuthorityClock obtains one authenticated upstream time sample per issuance.
// The upstream TSA must be independent of this issuer. Its dedicated signing
// certificate is pinned in addition to normal chain and status verification.
// All callbacks must support concurrent calls and honor cancellation.
type AuthorityClock struct {
	Verifier          *Verifier
	Transport         Transport
	CertificateSHA256 [sha256.Size]byte
	// Now supplies a coarse local reference for certificate and synchronization
	// checks. Its value is never substituted for the upstream signed time.
	Now func() time.Time
	// Evidence supplies fresh offline status information for the upstream TSA.
	Evidence func(context.Context) (pki.Evidence, error)
	// Record must persist the upstream request and validated token before
	// issuance. The request binds the local serial and original request digest.
	Record func(context.Context, *big.Int, *Request, *Result) error
}

func (c *AuthorityClock) valid(accuracy *time.Duration) bool {
	return c != nil && c.Verifier != nil && c.Verifier.trust != nil && !c.Verifier.allowUnchecked && !nilcheck.IsNil(c.Transport) && c.Now != nil && c.Evidence != nil && c.Record != nil && c.CertificateSHA256 != ([sha256.Size]byte{}) && accuracy != nil && *accuracy > 0 && *accuracy <= maximumClockSkew
}

func (c *AuthorityClock) sample(ctx context.Context, serial *big.Int, request *Request, accuracy time.Duration) (time.Time, error) {
	evidence, err := c.Evidence(ctx)
	if err != nil {
		return time.Time{}, err
	}

	digest := sha256.Sum256(request.raw)
	challenge := append([]byte("RFC3161 issuer clock/v1\x00"), digest[:]...)
	challenge = append(challenge, serial.Bytes()...)

	q, err := CreateRequest(ctx, challenge, RequestOptions{})
	if err != nil {
		return time.Time{}, err
	}

	start := time.Now()

	before := c.Now().UTC()
	if before.IsZero() {
		return time.Time{}, ErrPolicy
	}

	result, err := c.Verifier.Fetch(ctx, c.Transport, q, before, evidence)
	if err != nil {
		return time.Time{}, err
	}

	info := result.Info()

	uncertainty, present := info.Accuracy()
	if !present || uncertainty > accuracy || sha256.Sum256(result.tsa) != c.CertificateSHA256 {
		return time.Time{}, ErrTrust
	}

	remaining := accuracy - uncertainty
	if !synchronized(start, before, c.Now().UTC(), info.GenTime(), remaining) {
		return time.Time{}, ErrPolicy
	}

	if err := c.Record(ctx, new(big.Int).Set(serial), q, result); err != nil {
		return time.Time{}, err
	}

	if err := ctx.Err(); err != nil {
		return time.Time{}, err
	}

	if !synchronized(start, before, c.Now().UTC(), info.GenTime(), remaining) {
		return time.Time{}, ErrPolicy
	}

	return info.GenTime(), nil
}

func synchronized(start, before, after, at time.Time, budget time.Duration) bool {
	return !after.Before(before) && after.Sub(before) <= budget && time.Since(start) <= budget &&
		!at.Before(after.Add(-budget)) && !at.After(before.Add(budget))
}
