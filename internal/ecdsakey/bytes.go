// Package ecdsakey encodes caller-supplied ECDSA keys without panicking on
// malformed key values.
package ecdsakey

import (
	"bytes"
	"crypto/ecdsa"
	"errors"
)

// ErrInvalid reports an incomplete ECDSA key that cannot be encoded.
var ErrInvalid = errors.New("invalid ECDSA key")

// Check before calling Bytes. A nil dereference can be fatal on Windows
// before a deferred recover has a chance to run.
func incomplete(key *ecdsa.PublicKey) bool {
	return key == nil || key.Curve == nil || key.X == nil || key.Y == nil //nolint:staticcheck // Bytes requires both legacy coordinates.
}

// PublicBytes returns the uncompressed encoding of key, or an error for an
// invalid key, including a nil key or missing coordinates.
func PublicBytes(key *ecdsa.PublicKey) (raw []byte, err error) {
	if incomplete(key) {
		return nil, ErrInvalid
	}

	// Confine recovery to this standard-library encoding call.
	defer func() {
		if recover() != nil {
			raw, err = nil, ErrInvalid
		}
	}()

	return key.Bytes()
}

// PrivateBytes returns an owned raw scalar encoding of key, or an error for an
// invalid key, including a nil key or missing coordinates or scalar. The caller
// may clear the encoding without changing the key or another caller's encoding.
func PrivateBytes(key *ecdsa.PrivateKey) (raw []byte, err error) {
	if key == nil || incomplete(&key.PublicKey) || key.D == nil { //nolint:staticcheck // Bytes requires the legacy scalar.
		return nil, ErrInvalid
	}

	// Confine recovery to this standard-library encoding call.
	defer func() {
		if recover() != nil {
			raw, err = nil, ErrInvalid
		}
	}()

	// Go 1.27 may return the internal cached encoding. Callers clear secret
	// snapshots, so never return that borrowed storage.
	encoded, err := key.Bytes()

	return bytes.Clone(encoded), err
}
