package pki

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
)

// normalizedCertificate is private lookup metadata for crypto/x509's exact-name
// indexes. Signatures still cover original RawTBSCertificate. Returned chains
// are restored to original parsed certificates before any CertID or CRL work.
func normalizedCertificate(ctx context.Context, original *x509.Certificate) (*x509.Certificate, error) {
	if err := certificateProfile(ctx, original); err != nil {
		return nil, err
	}

	subject, err := canonicalNameKey(ctx, original.RawSubject)
	if err != nil {
		return nil, err
	}

	issuer, err := canonicalNameKey(ctx, original.RawIssuer)
	if err != nil {
		return nil, err
	}

	view := *original
	view.RawSubject = []byte(subject)
	view.RawIssuer = []byte(issuer)

	return &view, nil
}

func originalCertificateChains(ctx context.Context, chains [][]*x509.Certificate, originals map[[sha256.Size]byte]*x509.Certificate) ([][]*x509.Certificate, error) {
	out := make([][]*x509.Certificate, 0, len(chains))
	for _, chain := range chains {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		restored := make([]*x509.Certificate, 0, len(chain))
		for _, view := range chain {
			original := originals[sha256.Sum256(view.Raw)]
			if original == nil {
				return nil, ErrCertificate
			}

			restored = append(restored, original)
		}

		out = append(out, restored)
	}

	return out, nil
}

// addPathCertificate installs a private lookup view. crypto/x509 counts
// every intermediate for pathLenConstraint. RFC 5280 section 6.1.4 counts
// only non-self-issued intermediates. Enforce that count when adding each
// candidate issuer, using the normalized names of the chain below it.
func addPathCertificate(pool *x509.CertPool, view *x509.Certificate) {
	if !view.BasicConstraintsValid || view.MaxPathLen < 0 {
		pool.AddCert(view)
		return
	}

	limit := view.MaxPathLen
	copyView := *view
	copyView.MaxPathLen = -1
	copyView.MaxPathLenZero = false
	pool.AddCertWithConstraint(&copyView, func(chain []*x509.Certificate) error {
		count := 0

		for i, c := range chain {
			if i == 0 || bytes.Equal(c.RawSubject, c.RawIssuer) {
				continue
			}

			count++
			if count > limit {
				return x509.CertificateInvalidError{Cert: view, Reason: x509.TooManyIntermediates}
			}
		}

		return nil
	})
}
