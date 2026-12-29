package metadata

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"github.com/skarm/xmlsec/internal/nilcheck"
)

// RefreshSet routes each configured entity to its own independently refreshed
// publication. The shared fallback handles only IDs outside this fixed set.
// Do not copy a set after construction.
type RefreshSet struct {
	peers    map[string]*RefreshingResolver
	fallback Resolver
	running  atomic.Bool
}

// NewRefreshSet validates 1..4096 distinct publications without starting I/O.
// Pass a single fallback here and leave each peer's Fallback nil. parallel
// bounds concurrent attempts (including manual refreshes) across the set.
// Time waiting for a slot counts against the configured attempt timeout.
func NewRefreshSet(configs []RefreshConfig, fallback Resolver, parallel int) (*RefreshSet, error) {
	if len(configs) == 0 || len(configs) > 4096 || parallel < 1 || fallback != nil && nilcheck.IsNil(fallback) {
		return nil, ErrMetadata
	}

	slots := make(chan struct{}, min(len(configs), parallel))

	set := &RefreshSet{peers: make(map[string]*RefreshingResolver, len(configs)), fallback: fallback}
	for _, cfg := range configs {
		id := cfg.Source.EntityID
		if cfg.Fallback != nil || set.peers[id] != nil {
			return nil, ErrMetadata
		}

		peer, err := NewRefreshingResolver(cfg)
		if err != nil {
			return nil, err
		}

		peer.slots = slots
		set.peers[id] = peer
	}

	return set, nil
}

func (s *RefreshSet) peer(id string) *RefreshingResolver {
	if s == nil {
		return nil
	}

	return s.peers[id]
}

// Lookup never calls the fallback for a managed peer, even on failure.
func (s *RefreshSet) Lookup(ctx context.Context, id string, at time.Time) (*Entity, error) {
	if ctx == nil || at.IsZero() || s == nil {
		return nil, ErrMetadata
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	if peer := s.peer(id); peer != nil {
		return peer.Lookup(ctx, id, at)
	}

	if s.fallback == nil {
		return nil, ErrMetadata
	}

	return s.fallback.Lookup(ctx, id, at)
}

// Refresh performs one immediate attempt for a configured peer.
func (s *RefreshSet) Refresh(ctx context.Context, id string) error {
	return s.peer(id).Refresh(ctx)
}

// LastError reports the last attempt for this peer.
func (s *RefreshSet) LastError(id string) error { return s.peer(id).LastError() }

// CurrentVersion reports the live version of a managed, versioned peer.
func (s *RefreshSet) CurrentVersion(id string) (PublicationVersion, error) {
	return s.peer(id).CurrentVersion()
}

// Run starts one independent schedule per peer and waits for all attempts
// to stop on cancellation. Observe failures through LastError.
func (s *RefreshSet) Run(ctx context.Context) error {
	if s == nil || len(s.peers) == 0 || ctx == nil || !s.running.CompareAndSwap(false, true) {
		return ErrMetadata
	}
	defer s.running.Store(false)

	var workers sync.WaitGroup
	for _, peer := range s.peers {
		workers.Go(func() { _ = peer.Run(ctx) })
	}

	workers.Wait()

	return ctx.Err()
}

// RefreshReplicas refreshes one entity on each distinct local replica and
// verifies that all report the expected live version before a key switch.
// Applications must keep that publication stable throughout the switch.
// A failure leaves successful refreshes in place. Retry before switching.
// This is a local readiness check, not a distributed transaction.
func RefreshReplicas(ctx context.Context, id string, want PublicationVersion, replicas ...*RefreshSet) error {
	if ctx == nil || !want.valid() || len(replicas) == 0 {
		return ErrMetadata
	}

	seen := make(map[*RefreshSet]bool, len(replicas))
	for _, s := range replicas {
		peer := s.peer(id)
		if seen[s] || peer == nil || peer.config.Publication == nil {
			return ErrMetadata
		}

		seen[s] = true
	}

	var failures []error

	for _, s := range replicas {
		if err := ctx.Err(); err != nil {
			return err
		}

		if err := s.Refresh(ctx, id); err != nil {
			failures = append(failures, err)
		}
	}

	if len(failures) > 0 {
		return errors.Join(failures...)
	}

	for _, s := range replicas {
		got, err := s.CurrentVersion(id)
		if err != nil {
			return err
		}

		if got != want {
			return ErrMetadata
		}
	}

	return ctx.Err()
}
