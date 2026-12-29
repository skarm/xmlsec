// Package rotation coordinates local SAML key handovers.
package rotation

import (
	"bytes"
	"context"
	"crypto"
	"crypto/x509"
	"reflect"
	"sync/atomic"
	"time"

	"github.com/skarm/xmlsec/internal/signature"
	"github.com/skarm/xmlsec/internal/x509cert"
	"github.com/skarm/xmlsec/saml/metadata"
	"github.com/skarm/xmlsec/saml/protocol"
)

// Pin requires the key for Role and, when specified, its exact SOAP endpoint.
type Pin struct {
	Role              metadata.RoleType
	Service, Endpoint string
}

// Store publishes immutable key snapshots without holding a lock across
// metadata calls, signer operations or application callbacks.
type Store struct {
	active atomic.Pointer[protocol.SigningKey]
	scope
}

type scope struct {
	resolver metadata.Resolver
	entity   string
	pins     []Pin
	denied   error
}

// New takes ownership of the role pins and an already snapshotted signing key.
func New(key protocol.SigningKey, resolver metadata.Resolver, entity string, denied error, pins ...Pin) *Store {
	s := &Store{resolver: resolver, entity: entity, pins: pins, denied: denied}
	s.active.Store(&key)

	return s
}

// Load takes one snapshot for the entire message.
func (s *Store) Load() protocol.SigningKey {
	return *s.active.Load()
}

// Allowed checks public key identity against signing descriptors only.
func Allowed(key crypto.PublicKey, role *metadata.Role) bool {
	b, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		return false
	}

	for _, candidate := range role.SigningKeys() {
		v, err := x509.MarshalPKIXPublicKey(candidate)
		if err == nil && bytes.Equal(b, v) {
			return true
		}
	}

	return false
}

// Check requires every enabled role to authorize the same key in one publication.
func (s *Store) Check(entity *metadata.Entity, key crypto.PublicKey, at time.Time) error {
	return s.check(entity, at, func(role *metadata.Role) bool { return Allowed(key, role) })
}

func (s *scope) check(entity *metadata.Entity, at time.Time, allowed func(*metadata.Role) bool) error {
	if entity == nil || entity.ID() != s.entity || len(s.pins) == 0 {
		return s.denied
	}

	for _, pin := range s.pins {
		role, err := entity.Role(pin.Role, at)
		if err != nil {
			return err
		}

		if !allowed(role) || !pin.hasEndpoint(role) {
			return s.denied
		}
	}

	return nil
}

func (p Pin) hasEndpoint(role *metadata.Role) bool {
	if p.Service == "" {
		return p.Endpoint == ""
	}

	for _, ep := range role.Endpoints(p.Service) {
		if ep.Binding == metadata.SOAP && ep.Location == p.Endpoint {
			return true
		}
	}

	return false
}

// Rotate publishes the key only if the previous snapshot is still active.
func (s *Store) Rotate(ctx context.Context, key crypto.Signer, certificateDER []byte, at time.Time) error {
	if ctx == nil || at.IsZero() {
		return s.denied
	}

	if err := ctx.Err(); err != nil {
		return err
	}

	current := s.active.Load()

	cert, err := x509cert.ParseDefault(certificateDER)
	if err != nil || signature.MatchCertificate(key, cert) != nil ||
		reflect.TypeOf(cert.PublicKey) != reflect.TypeOf(signature.SignerPublic(current.Key)) {
		return s.denied
	}

	next := *current
	next.Key = key
	next.CertificateDER = bytes.Clone(certificateDER)

	entity, err := s.resolver.Lookup(ctx, s.entity, at)
	if err != nil {
		return err
	}

	if err := s.Check(entity, cert.PublicKey, at); err != nil {
		return err
	}

	if err := ctx.Err(); err != nil {
		return err
	}

	if !s.active.CompareAndSwap(current, &next) {
		return s.denied
	}

	return nil
}
