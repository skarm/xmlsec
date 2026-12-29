package idp

import (
	"context"
	"crypto"
	"time"

	"github.com/skarm/xmlsec/saml/protocol"
)

func (i *IdentityProvider) signingKey() protocol.SigningKey {
	if i.active == nil {
		return i.c.Signing
	}

	return i.active.Load()
}

// RotateSigningKey switches response signing to a matching certificate and
// signer of the same key family. It requires AllowSigningKeyRotation and a
// current signing pin in the local IdP metadata. Signature policy is unchanged.
// A competing successful rotation during validation returns ErrPolicy.
//
// Keep both signers usable during the handover. An issuance already in
// progress may complete with its original signer. The caller owns the signer
// and must keep it immutable. The certificate bytes are copied.
func (i *IdentityProvider) RotateSigningKey(ctx context.Context, key crypto.Signer, certificateDER []byte, at time.Time) error {
	if i == nil || i.active == nil {
		return ErrPolicy
	}

	return i.active.Rotate(ctx, key, certificateDER, at)
}

// RotateDecryptionKeys replaces the entire ordered RSA provider list. Enable
// AllowDecryptionKeyRotation and publish all keys for encryption first. Install
// both providers during overlap, then only the new one. Keep providers usable
// for exchanges in flight. Algorithm policy and attempt limits stay fixed.
func (i *IdentityProvider) RotateDecryptionKeys(ctx context.Context, keys []crypto.Decrypter, at time.Time) error {
	if i == nil || i.decryption == nil {
		return ErrPolicy
	}

	return i.decryption.Rotate(ctx, keys, at)
}
