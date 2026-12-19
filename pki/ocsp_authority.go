package pki

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"fmt"

	"github.com/skarm/xmlsec/internal/x509cert"
)

const (
	// Caps explicitly configured issuer-scoped OCSP signing authorities.
	maxOCSPAuthorities        = 8
	maximumOCSPAuthorityBytes = 8 << 20
)

// OCSPAuthority pins one OCSP signing certificate for one exact issuer certificate.
// The application establishes this trust out of band and must remove the pin
// when the responder is no longer trusted. Verification checks the responder's
// certificate validity and signing usage when present. An exact configured pin
// replaces separate responder path and revocation checks. Received names or
// certificates cannot create a pin.
type OCSPAuthority struct {
	// ResponderCertificateDER is the exact DER certificate explicitly trusted to sign OCSP
	// responses.
	ResponderCertificateDER []byte
	// IssuerCertificateDER is the exact DER issuer certificate to which this signing grant
	// is restricted.
	IssuerCertificateDER []byte
}

func normalizeOCSPAuthorities(input []OCSPAuthority, legacy bool) ([]OCSPAuthority, error) {
	if len(input) > maxOCSPAuthorities {
		return nil, ErrPolicy
	}

	remaining := maximumOCSPAuthorityBytes
	seen := make(map[[2][sha256.Size]byte]struct{})

	output := make([]OCSPAuthority, 0, len(input))
	for _, authority := range input {
		for _, raw := range [][]byte{authority.ResponderCertificateDER, authority.IssuerCertificateDER} {
			if len(raw) < 1 || len(raw) > certificateDERBytes || len(raw) > remaining {
				return nil, ErrPolicy
			}

			remaining -= len(raw)
		}

		identity := [2][sha256.Size]byte{sha256.Sum256(authority.ResponderCertificateDER), sha256.Sum256(authority.IssuerCertificateDER)}
		if _, exists := seen[identity]; exists {
			return nil, ErrPolicy
		}

		seen[identity] = struct{}{}

		responder, err := x509cert.ParseDefault(authority.ResponderCertificateDER)
		if err != nil || allowedPublicKey(responder.PublicKey) != nil && !(legacy && legacyDSAKey(responder.PublicKey)) || len(responder.UnhandledCriticalExtensions) != 0 || responder.KeyUsage != 0 && responder.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
			return nil, fmt.Errorf("%w: OCSP authority certificate", ErrPolicy)
		}

		issuer, err := x509cert.ParseDefault(authority.IssuerCertificateDER)
		if err != nil || !issuer.IsCA || !issuer.BasicConstraintsValid || issuer.KeyUsage&x509.KeyUsageCertSign == 0 || allowedPublicKey(issuer.PublicKey) != nil {
			return nil, fmt.Errorf("%w: OCSP authority issuer scope", ErrPolicy)
		}

		authority.ResponderCertificateDER = bytes.Clone(authority.ResponderCertificateDER)
		authority.IssuerCertificateDER = bytes.Clone(authority.IssuerCertificateDER)
		output = append(output, authority)
	}

	return output, nil
}

func configuredOCSPAuthority(authorities []OCSPAuthority, responder, issuer *x509.Certificate) bool {
	for _, authority := range authorities {
		if bytes.Equal(authority.ResponderCertificateDER, responder.Raw) && bytes.Equal(authority.IssuerCertificateDER, issuer.Raw) {
			return true
		}
	}

	return false
}
