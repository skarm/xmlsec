package authority

import (
	"bytes"
	"context"
	"crypto"
	"slices"
	"time"

	"github.com/skarm/xmlsec/internal/nilcheck"
	"github.com/skarm/xmlsec/internal/signature"
	"github.com/skarm/xmlsec/internal/x509cert"
	"github.com/skarm/xmlsec/saml/internal/rotation"
	"github.com/skarm/xmlsec/saml/internal/xmlsig"
	"github.com/skarm/xmlsec/saml/metadata"
	"github.com/skarm/xmlsec/saml/protocol"
)

func (s *Service) enableRotation() error {
	c := s.c
	if nilcheck.IsNil(c.Metadata) {
		return ErrDenied
	}

	var pins []rotation.Pin

	if c.Query != nil || c.QueryAssertions != nil {
		for _, kind := range []protocol.QueryKind{protocol.AuthenticationQuery, protocol.AttributeQuery, protocol.AuthorizationQuery, protocol.AssertionRequest} {
			if !s.kinds[kind] {
				continue
			}

			role := authorityRole(kind, c.AssertionRequestRole)
			if role == "" {
				return ErrDenied
			}

			pins = append(pins, rotation.Pin{Role: role, Service: queryService(kind), Endpoint: c.Endpoint})
		}
	}

	if c.AssertionSigning != nil {
		key := *c.AssertionSigning
		if key.Secret != nil || signature.Key(signature.SignerPublic(key.Key)) != nil {
			return ErrDenied
		}

		if len(key.CertificateDER) != 0 {
			cert, err := x509cert.ParseDefault(key.CertificateDER)
			if err != nil || signature.MatchCertificate(key.Key, cert) != nil {
				return ErrDenied
			}
		}

		key.CertificateDER = bytes.Clone(key.CertificateDER)
		key.InclusivePrefixes = slices.Clone(key.InclusivePrefixes)
		key.Policy = xmlsig.ClonePolicy(key.Policy)
		s.assertions = rotation.New(key, c.Metadata, c.EntityID, ErrDenied, pins...)
		s.c.AssertionSigning = nil
	}

	if c.Mapping != nil {
		pins = append(pins, rotation.Pin{Role: metadata.IdentityProvider, Service: metadata.NameIDMappingService, Endpoint: c.Endpoint})
	}

	if c.AllowDecryptionKeyRotation {
		if c.Options.Decryption == nil {
			return ErrDenied
		}

		s.decryption = rotation.NewDecryption(c.Options.Decryption, c.Metadata, c.EntityID, ErrDenied, pins...)
		s.c.Options.Decryption = nil
	}

	if c.AllowSigningKeyRotation {
		if c.Signing.Secret != nil || signature.Key(signature.SignerPublic(c.Signing.Key)) != nil {
			return ErrDenied
		}

		s.active = rotation.New(c.Signing, c.Metadata, c.EntityID, ErrDenied, pins...)
		s.c.Signing = protocol.SigningKey{}
	}

	return nil
}

func authorityRole(kind protocol.QueryKind, assertionRole metadata.RoleType) metadata.RoleType {
	switch kind {
	case protocol.AuthenticationQuery:
		return metadata.AuthenticationAuthority
	case protocol.AttributeQuery:
		return metadata.AttributeAuthority
	case protocol.AuthorizationQuery:
		return metadata.PolicyDecisionPoint
	case protocol.AssertionRequest:
		switch assertionRole {
		case metadata.IdentityProvider, metadata.AuthenticationAuthority, metadata.AttributeAuthority, metadata.PolicyDecisionPoint:
			return assertionRole
		}
	}

	return ""
}

// RotateSigningKey switches response signing to a matching signer and
// certificate of the same key family. Enable AllowSigningKeyRotation and
// publish the signing key for every enabled role at this endpoint first.
// A concurrent replacement during validation returns ErrDenied. Keep the
// previous signer usable for calls in progress. Query backends own their assertion
// signing keys and may use AssertionTrust to authorize overlapping keys.
func (s *Service) RotateSigningKey(ctx context.Context, key crypto.Signer, certificateDER []byte, at time.Time) error {
	if s == nil || s.active == nil {
		return ErrDenied
	}

	return s.active.Rotate(ctx, key, certificateDER, at)
}

// RotateDecryptionKeys replaces all RSA providers with the ordered list
// published for encryption by every enabled role. Include both keys during
// overlap. Keep old providers available to requests in progress.
func (s *Service) RotateDecryptionKeys(ctx context.Context, keys []crypto.Decrypter, at time.Time) error {
	if s == nil || s.decryption == nil {
		return ErrDenied
	}

	return s.decryption.Rotate(ctx, keys, at)
}

// RotateAssertionSigningKey switches QueryAssertions to a same-family signer
// published for every enabled query role. It leaves SOAP signing unchanged.
func (s *Service) RotateAssertionSigningKey(ctx context.Context, key crypto.Signer, certificateDER []byte, at time.Time) error {
	if s == nil || s.assertions == nil {
		return ErrDenied
	}

	return s.assertions.Rotate(ctx, key, certificateDER, at)
}

// Pin all credentials to a single local publication before replay or callbacks.
func (s *Service) snapshot(ctx context.Context, at time.Time, mapping bool) (*Service, error) {
	if s.active == nil && s.decryption == nil && (s.assertions == nil || mapping) {
		return s, nil
	}

	entity, err := s.c.Metadata.Lookup(ctx, s.c.EntityID, at)
	if err != nil {
		return nil, err
	}

	next := *s
	if s.active != nil {
		next.c.Signing = s.active.Load()
		if err := s.active.Check(entity, signature.SignerPublic(next.c.Signing.Key), at); err != nil {
			return nil, err
		}
	}

	if !mapping && s.assertions != nil {
		key := s.assertions.Load()
		if err := s.assertions.Check(entity, signature.SignerPublic(key.Key), at); err != nil {
			return nil, err
		}

		next.c.AssertionSigning = &key
	}

	if s.decryption != nil {
		next.c.Options.Decryption, err = s.decryption.ForEntity(entity, at)
		if err != nil {
			return nil, err
		}
	}

	return &next, ctx.Err()
}
