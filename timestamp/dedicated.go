package timestamp

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
)

// NewEphemeralTSA generates a fresh P-256 key exclusively for this issuer.
// enroll receives only the DER SubjectPublicKeyInfo and must return the
// matching DER timestamp-only leaf certificate. No private key or generic
// signing handle is exported. A restart requires enrollment of a fresh key.
// This provides process isolation from other APIs, not hardware custody.
func NewEphemeralTSA(ctx context.Context, c TSAConfig, enroll func(context.Context, []byte) ([]byte, error)) (*TSA, error) {
	if ctx == nil || enroll == nil || c.Signer != nil || c.CertificateDER != nil || c.DedicatedSigningKey || c.RSAPSS {
		return nil, ErrPolicy
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}

	public, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		return nil, err
	}

	cert, err := enroll(ctx, public)
	if err != nil {
		return nil, err
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	c.Signer, c.CertificateDER, c.DedicatedSigningKey = key, cert, true

	return NewTSA(c)
}
