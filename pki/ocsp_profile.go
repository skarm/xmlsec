package pki

import (
	"crypto"
	"crypto/fips140"
	"crypto/sha1" // #nosec G505 -- RFC 6960 fixes the ResponderID byKey identifier to SHA-1.
	"crypto/subtle"
	"crypto/x509"
	"errors"
	"fmt"
	"time"

	"github.com/skarm/xmlsec/internal/der"
	"github.com/skarm/xmlsec/internal/signature"
)

// OCSPProfile selects the protocol rules for an OCSP operation.
type OCSPProfile uint8

const (
	// OCSPRFC6960 selects the general OCSP protocol.
	OCSPRFC6960 OCSPProfile = iota
	// OCSPRFC9919 selects the lightweight OCSP profile. Its byKey responder
	// identifier uses SHA-1 and is unavailable when Go FIPS mode forbids SHA-1.
	OCSPRFC9919
)

// ErrOCSPExpired reports that an authenticated lightweight OCSP response is past
// its signed nextUpdate, including any allowed clock tolerance.
var ErrOCSPExpired = errors.New("OCSP response expired")

func validateOCSPProfileRequest(profile OCSPProfile, request *OCSPRequestMessage, issuing bool) error {
	if request == nil || len(request.ids) == 0 {
		return ErrPolicy
	}

	if !issuing && len(request.nonce) != 0 && len(request.nonce) < minimumOCSPRequestNonceBytes {
		return fmt.Errorf("%w: OCSP requester nonce length", ErrPolicy)
	}

	switch profile {
	case OCSPRFC6960:
		return nil
	case OCSPRFC9919:
		if len(request.ids) != 1 {
			return fmt.Errorf("%w: lightweight OCSP requires one certificate", ErrPolicy)
		}

		hash, err := signature.Hash(request.ids[0].alg, true)
		if err != nil || hash != crypto.SHA256 && !(issuing && hash == crypto.SHA1) {
			return fmt.Errorf("%w: lightweight OCSP CertID hash", ErrPolicy)
		}

		// RFC 9919 constrains what the client sends. Responders can ignore
		// unsupported noncritical extensions and unsigned requestorName.
		if !issuing && request.singleRequestExtensions {
			return fmt.Errorf("%w: lightweight OCSP singleRequestExtensions", ErrPolicy)
		}

		return nil
	default:
		return ErrPolicy
	}
}

func profileOCSPResponderID(profile OCSPProfile, responder *x509.Certificate) ([]byte, error) {
	switch profile {
	case OCSPRFC6960:
		return der.Ctx(1, responder.RawSubject), nil
	case OCSPRFC9919:
		if fips140.Enabled() {
			return nil, fmt.Errorf("%w: lightweight OCSP byKey requires SHA-1", ErrPolicy)
		}

		bits, err := publicBits(responder)
		if err != nil {
			return nil, err
		}

		hash := sha1.Sum(bits) // #nosec G401 -- this identifies the responder key and never authenticates the response.

		return der.Ctx(2, der.Octets(hash[:])), nil
	default:
		return nil, ErrPolicy
	}
}

func checkOCSPProfileNonce(profile OCSPProfile, expected, actual []byte, require bool) error {
	if profile != OCSPRFC6960 && profile != OCSPRFC9919 {
		return ErrPolicy
	}

	if len(expected) == 0 {
		if require {
			return fmt.Errorf("%w: missing configured OCSP nonce", ErrPolicy)
		}

		return nil
	}

	// RFC 9919 uses signed times if an expected nonce is absent, unless the
	// caller knows the responder supports nonces. A mismatch always fails.
	if profile == OCSPRFC9919 && !require && len(actual) == 0 {
		return nil
	}

	if subtle.ConstantTimeCompare(expected, actual) != 1 {
		return fmt.Errorf("%w: OCSP nonce", ErrEvidence)
	}

	return nil
}

func validateOCSPProfileEntry(produced, at time.Time, entry *singleResponse, options OCSPBatchVerifyOptions) error {
	if entry.next.IsZero() {
		return fmt.Errorf("%w: lightweight OCSP requires nextUpdate", ErrUnavailable)
	}

	if !entry.next.After(entry.this) || entry.this.After(at) || produced.After(at.Add(options.ClockSkew)) {
		return fmt.Errorf("%w: invalid or future lightweight OCSP times", ErrUnavailable)
	}

	if at.After(entry.next.Add(options.ClockSkew)) {
		return fmt.Errorf("%w: %w", ErrUnavailable, ErrOCSPExpired)
	}

	if options.MaxAge > 0 && entry.this.Before(at.Add(-options.MaxAge-options.ClockSkew)) {
		return fmt.Errorf("%w: lightweight OCSP status exceeds maximum age", ErrUnavailable)
	}

	return nil
}
