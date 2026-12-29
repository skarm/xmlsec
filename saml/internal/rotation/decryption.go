package rotation

import (
	"context"
	"crypto"
	"crypto/rsa"
	"slices"
	"sync/atomic"
	"time"

	"github.com/skarm/xmlsec/saml/metadata"
	"github.com/skarm/xmlsec/saml/protocol"
)

// Decryption publishes one complete, ordered provider list per handover.
type Decryption struct {
	scope
	active atomic.Pointer[protocol.DecryptionOptions]
}

// NewDecryption takes ownership of an already cloned, non-nil policy.
func NewDecryption(o *protocol.DecryptionOptions, resolver metadata.Resolver, entity string, denied error, pins ...Pin) *Decryption {
	s := &Decryption{resolver: resolver, entity: entity, denied: denied, pins: pins}
	s.active.Store(o)

	return s
}

// Filter removes retired providers without changing algorithm or attempt limits.
func Filter(o *protocol.DecryptionOptions, role *metadata.Role) *protocol.DecryptionOptions {
	if o == nil {
		return nil
	}

	next := *o
	next.Keys = nil
	published := role.EncryptionKeys()

	for _, provider := range o.Keys {
		key, ok := provider.Public().(*rsa.PublicKey)
		if !ok || key == nil || key.N == nil {
			continue
		}

		if slices.ContainsFunc(published, key.Equal) {
			next.Keys = append(next.Keys, provider)
		}
	}

	if len(next.Keys) == 0 {
		return nil
	}

	return &next
}

// ForRole reuses the authenticated local role for the current exchange.
func (s *Decryption) ForRole(role *metadata.Role) (*protocol.DecryptionOptions, error) {
	o := Filter(s.active.Load(), role)
	if o == nil {
		return nil, s.denied
	}

	return o, nil
}

// ForEntity intersects the active list with every pinned role of one publication.
func (s *Decryption) ForEntity(entity *metadata.Entity, at time.Time) (*protocol.DecryptionOptions, error) {
	o := s.active.Load()

	err := s.check(entity, at, func(role *metadata.Role) bool {
		o = Filter(o, role)
		return o != nil
	})
	if err != nil {
		return nil, err
	}

	return o, nil
}

// Rotate installs the entire replacement only when every key is published
// for encryption in every pinned role and no other handover won the race.
func (s *Decryption) Rotate(ctx context.Context, keys []crypto.Decrypter, at time.Time) error {
	if ctx == nil || at.IsZero() {
		return s.denied
	}

	if err := ctx.Err(); err != nil {
		return err
	}

	current := s.active.Load()
	next := *current
	next.Keys = keys

	cloned, err := protocol.CloneDecryption(&next)
	if err != nil {
		return s.denied
	}

	for i, provider := range cloned.Keys {
		key, ok := provider.Public().(*rsa.PublicKey)
		if !ok || key == nil || key.N == nil {
			return s.denied
		}

		for _, previous := range cloned.Keys[:i] {
			if key.Equal(previous.Public()) {
				return s.denied
			}
		}
	}

	entity, err := s.resolver.Lookup(ctx, s.entity, at)
	if err != nil {
		return err
	}

	err = s.check(entity, at, func(role *metadata.Role) bool {
		allowed := Filter(cloned, role)
		return allowed != nil && len(allowed.Keys) == len(cloned.Keys)
	})
	if err != nil {
		return err
	}

	if err := ctx.Err(); err != nil {
		return err
	}

	if !s.active.CompareAndSwap(current, cloned) {
		return s.denied
	}

	return nil
}
