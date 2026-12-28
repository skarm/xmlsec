package idp

import (
	"bytes"
	"context"
	"crypto"
	"reflect"
	"time"

	"github.com/skarm/xmlsec/internal/signature"
	"github.com/skarm/xmlsec/internal/x509cert"
	"github.com/skarm/xmlsec/saml/metadata"
	"github.com/skarm/xmlsec/saml/protocol"
)

func (i *IdentityProvider) signingKey() protocol.SigningKey {
	if i.active == nil {
		return i.c.Signing
	}

	return *i.active.Load()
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
	if i == nil || i.active == nil || ctx == nil || at.IsZero() {
		return ErrPolicy
	}

	if err := ctx.Err(); err != nil {
		return err
	}

	current := i.active.Load()

	cert, err := x509cert.ParseDefault(certificateDER)
	if err != nil || signature.MatchCertificate(key, cert) != nil ||
		reflect.TypeOf(cert.PublicKey) != reflect.TypeOf(signature.SignerPublic(current.Key)) {
		return ErrPolicy
	}

	entity, err := i.c.Metadata.Lookup(ctx, i.c.EntityID, at)
	if err != nil {
		return err
	}

	own, err := entity.Role(metadata.IdentityProvider, at)
	if err != nil {
		return err
	}

	if entity.ID() != i.c.EntityID || !keyAllowed(cert.PublicKey, own) {
		return ErrPolicy
	}

	if err := ctx.Err(); err != nil {
		return err
	}

	next := *current
	next.Key = key
	next.CertificateDER = bytes.Clone(certificateDER)

	if !i.active.CompareAndSwap(current, &next) {
		return ErrPolicy
	}

	return nil
}
