package ocsphttp

import (
	"bytes"
	"context"
	"crypto/tls"
	"time"

	"github.com/skarm/xmlsec/pki"
)

// StaplePolicy requires a fresh, authenticated RFC 9919 GOOD assertion for
// the TLS leaf. The zero value uses time.Now and the default OCSP limits.
// Options must remain immutable and Now must be safe for concurrent calls.
// TLS does not carry an expected request nonce in this adapter.
type StaplePolicy struct {
	Options pki.OCSPBatchVerifyOptions
	Now     func() time.Time
}

// GetCertificate builds a tls.Config.GetCertificate callback for one server
// identity. Leave tls.Config.Certificates empty so every full handshake uses
// the callback. issuerDER is the trusted direct issuer. load returns immutable
// cached DER (nil if unavailable) and must be safe for concurrent calls.
// The certificate and issuer must remain immutable. No network I/O is needed.
func (p StaplePolicy) GetCertificate(cert tls.Certificate, issuerDER []byte, load func() []byte) func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	return func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		if hello == nil || load == nil || len(cert.Certificate) == 0 {
			return nil, pki.ErrPolicy
		}

		target := pki.OCSPTarget{CertificateDER: cert.Certificate[0], IssuerDER: issuerDER}

		result, err := p.verify(hello.Context(), target, load())
		if err != nil {
			return nil, err
		}

		selected := cert
		selected.OCSPStaple = result.DER()

		return &selected, nil
	}
}

// VerifyConnection is a tls.Config.VerifyConnection callback for clients.
// It requires normal TLS chain verification, including on resumed sessions.
// Only the direct issuer on the first verified chain can authorize the staple.
func (p StaplePolicy) VerifyConnection(state tls.ConnectionState) error {
	if len(state.PeerCertificates) == 0 || len(state.VerifiedChains) == 0 || len(state.VerifiedChains[0]) < 2 {
		return pki.ErrCertificate
	}

	chain := state.VerifiedChains[0]
	if chain[0] == nil || chain[1] == nil || state.PeerCertificates[0] == nil || !bytes.Equal(chain[0].Raw, state.PeerCertificates[0].Raw) {
		return pki.ErrCertificate
	}

	_, err := p.verify(context.Background(), pki.OCSPTarget{CertificateDER: chain[0].Raw, IssuerDER: chain[1].Raw}, state.OCSPResponse)

	return err
}

func (p StaplePolicy) verify(ctx context.Context, target pki.OCSPTarget, raw []byte) (*pki.OCSPResult, error) {
	if len(raw) == 0 {
		return nil, pki.ErrUnavailable
	}

	opts := p.Options
	if opts.Profile != pki.OCSPRFC6960 && opts.Profile != pki.OCSPRFC9919 || opts.RequireNonce || len(opts.ExpectedNonce) != 0 {
		return nil, pki.ErrPolicy
	}

	opts.Profile = pki.OCSPRFC9919

	request, err := stapleRequest(ctx, target)
	if err != nil {
		return nil, err
	}

	now := p.Now
	if now == nil {
		now = time.Now
	}

	results, err := pki.VerifyOCSPBatch(ctx, request, raw, []pki.OCSPTarget{target}, now(), opts)
	if err != nil {
		return nil, err
	}

	return goodStaple(results[0])
}

func stapleRequest(ctx context.Context, target pki.OCSPTarget) (*pki.OCSPRequestMessage, error) {
	// Reconstruct the nonce-free SHA-256 CertID locally, without contacting AIA.
	der, err := pki.CreateOCSPRequestMessage(ctx, []pki.OCSPTarget{target}, pki.OCSPRequestOptions{})
	if err != nil {
		return nil, err
	}

	return pki.ParseOCSPRequestMessage(der)
}

func goodStaple(result *pki.OCSPResult) (*pki.OCSPResult, error) {
	switch result.Report().Status {
	case pki.OCSPGood:
		return result, nil
	case pki.OCSPRevoked:
		return nil, pki.ErrRevoked
	default:
		return nil, pki.ErrUnavailable
	}
}
