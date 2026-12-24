package xades

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/skarm/xmlsec/cms"
	"github.com/skarm/xmlsec/pki"
	"github.com/skarm/xmlsec/timestamp"
)

// TimestampValidationError identifies a rejected RFC 3161 token. Its
// indication describes the token only, independently of the XML signature.
type TimestampValidationError struct {
	token      [sha256.Size]byte
	archive    bool
	indication Indication
	sub        string
	cause      error
}

func (e *TimestampValidationError) Error() string {
	return fmt.Sprintf("%v: token %x: %v", ErrTimestamp, e.token, e.cause)
}

// Unwrap retains the original TSA and certificate diagnostics.
func (e *TimestampValidationError) Unwrap() []error { return []error{ErrTimestamp, e.cause} }

// TokenSHA256 identifies the exact rejected token by SHA-256 in hexadecimal.
func (e *TimestampValidationError) TokenSHA256() string { return hex.EncodeToString(e.token[:]) }

// Archive indicates whether the token was an archive timestamp.
func (e *TimestampValidationError) Archive() bool { return e.archive }

// Indication is the validation outcome of the token.
func (e *TimestampValidationError) Indication() Indication { return e.indication }

// SubIndication is empty when a more specific cause is not established.
func (e *TimestampValidationError) SubIndication() string { return e.sub }

func timestampFailure(raw []byte, token *timestamp.Token, want timestamp.Imprint, archive bool, err error) error {
	e := &TimestampValidationError{token: sha256.Sum256(raw), archive: archive, cause: err, indication: Indeterminate}

	switch {
	case errors.Is(err, cms.ErrSignature):
		e.indication, e.sub = Failed, subSignatureFailure
	case errors.Is(err, timestamp.ErrBinding) && !bytes.Equal(token.UnverifiedInfo().Imprint().Digest, want.Digest):
		e.indication, e.sub = Failed, subHashFailure
	case errors.Is(err, pki.ErrRevoked):
		// ErrRevoked alone does not distinguish an issuing CA from the TSA.
		return e
	case errors.Is(err, pki.ErrUnavailable):
		e.sub = codeTryLater
	}

	return e
}
