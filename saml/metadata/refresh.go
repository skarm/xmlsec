package metadata

import (
	"context"
	"slices"
	"sync"
	"time"

	"github.com/skarm/xmlsec/internal/nilcheck"
	"github.com/skarm/xmlsec/saml/internal/profile"
)

// RefreshConfig pins a signed publication for one entity.
type RefreshConfig struct {
	// Source supplies the expected entity ID, publisher keys, TLS client and
	// allowed redirects. Keep its verifier and HTTP transport immutable.
	Source WellKnownResolver
	// Publication optionally replaces Source.Verifier with an independently
	// trusted version and publisher verifier. Consulted before and after each
	// download. Return immutable policy for each generation, honor cancellation
	// and persist the generation floor across restarts outside this resolver.
	Publication func(ctx context.Context, entityID string) (Publication, error)
	// Store selects persistent publisher policy instead of Publication or Source.Verifier.
	Store *PublicationStore
	// URL is the trusted HTTPS publication endpoint. Empty uses Source.EntityID.
	URL string
	// Fallback optionally resolves other entities, such as the local provider.
	// It is never consulted for Source.EntityID.
	Fallback Resolver
	// Interval bounds the delay after each attempt. Minimum one second.
	Interval time.Duration
	// Timeout bounds a complete attempt, including redirects. Zero selects 30s.
	Timeout time.Duration
	// Now is a concurrency-safe clock. Nil selects time.Now.
	Now func() time.Time
}

// RefreshingResolver publishes authenticated replacements as a unit. Lookups
// of the configured peer never wait for network I/O. Do not copy a resolver.
type RefreshingResolver struct {
	slots   chan struct{}
	config  RefreshConfig
	writer  chan struct{}
	changed chan struct{}

	mu             sync.Mutex
	running        bool
	current        *Entity
	lastErr        error
	currentVersion PublicationVersion
	// Only the serialized writer accesses floor, even on failed downloads.
	floor PublicationVersion
}

// NewRefreshingResolver validates the configuration without starting a goroutine
// or performing I/O. Call Refresh or Run to make the peer available.
func NewRefreshingResolver(c RefreshConfig) (*RefreshingResolver, error) {
	if c.Store != nil {
		if c.Publication != nil || c.Store.Root == nil {
			return nil, ErrMetadata
		}

		store := *c.Store

		options, err := normalize(store.Options)
		if err != nil {
			return nil, err
		}

		store.Options = options
		c.Store = &store
		c.Publication = store.Read
	}

	if c.URL == "" {
		c.URL = c.Source.EntityID
	}

	if !validEntityID(c.Source.EntityID) || !profile.Endpoint(c.URL, false) ||
		(c.Publication == nil) == (c.Source.Verifier == nil) ||
		c.Source.Verifier != nil && len(c.Source.Verifier.keys) == 0 ||
		c.Interval < time.Second || c.Timeout < 0 ||
		c.Fallback != nil && nilcheck.IsNil(c.Fallback) {
		return nil, ErrMetadata
	}

	if c.Now == nil {
		c.Now = time.Now
	}

	if c.Timeout == 0 {
		c.Timeout = 30 * time.Second
	}

	c.Source.Redirects = slices.Clone(c.Source.Redirects)

	return &RefreshingResolver{
		config:  c,
		writer:  make(chan struct{}, 1),
		changed: make(chan struct{}, 1),
		lastErr: ErrExpired,
	}, nil
}

// Lookup implements Resolver. A failed refresh never extends the previous
// publication. Role-specific expiration is checked by Entity.Role.
func (r *RefreshingResolver) Lookup(ctx context.Context, id string, at time.Time) (*Entity, error) {
	if r == nil || r.writer == nil || ctx == nil || at.IsZero() {
		return nil, ErrMetadata
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	if id != r.config.Source.EntityID {
		if r.config.Fallback == nil {
			return nil, ErrMetadata
		}

		return r.config.Fallback.Lookup(ctx, id, at)
	}

	now := r.config.Now()
	r.mu.Lock()
	defer r.mu.Unlock()

	if now.IsZero() || !now.Before(r.current.ExpiresAt()) {
		r.current = nil
		return nil, ErrExpired
	}

	if !at.Before(r.current.ExpiresAt()) {
		return nil, ErrExpired
	}

	return r.current, nil
}

// Refresh fetches a single signed EntityDescriptor with explicit validUntil.
// Concurrent attempts are serialized, including attempts started by Run.
// Key removal takes effect for subsequent lookups without an implicit grace period.
func (r *RefreshingResolver) Refresh(ctx context.Context) error {
	if r == nil || r.writer == nil || ctx == nil {
		return ErrMetadata
	}

	ctx, cancel := context.WithTimeout(ctx, r.config.Timeout)
	defer cancel()

	select {
	case r.writer <- struct{}{}:
		defer func() { <-r.writer }()
	case <-ctx.Done():
		return ctx.Err()
	}

	if err := ctx.Err(); err != nil {
		return err
	}

	entity, version, err := r.attempt(ctx)

	r.mu.Lock()
	defer r.mu.Unlock()

	if err == nil {
		err = ctx.Err()
	}

	if err == nil {
		r.current = entity
		r.currentVersion = version
		// An explicit refresh can shorten the next polling deadline.
		select {
		case r.changed <- struct{}{}:
		default:
		}
	}

	r.lastErr = err

	return err
}

func (r *RefreshingResolver) attempt(ctx context.Context) (*Entity, PublicationVersion, error) {
	if r.slots != nil {
		select {
		case r.slots <- struct{}{}:
			defer func() { <-r.slots }()
		case <-ctx.Done():
			return nil, PublicationVersion{}, ctx.Err()
		}
	}

	return r.fetch(ctx)
}

func (r *RefreshingResolver) fetch(ctx context.Context) (*Entity, PublicationVersion, error) {
	var zero PublicationVersion

	start := r.config.Now()
	if start.IsZero() {
		return nil, zero, ErrMetadata
	}

	source := r.config.Source

	var digest *[32]byte

	if r.config.Publication != nil {
		publication, err := r.readPolicy(ctx)
		if err != nil {
			return nil, zero, err
		}

		source.Verifier = publication.Verifier
		digest = &publication.Version.SHA256
	}

	version := r.floor

	entity, err := source.retrievePinned(ctx, r.config.URL, start, false, digest)
	if err != nil {
		return nil, zero, err
	}

	if !entity.hasValidUntil {
		return nil, zero, ErrMetadata
	}

	if digest != nil {
		if _, err := r.readPolicy(ctx); err != nil {
			return nil, zero, err
		}

		if r.floor != version {
			return nil, zero, ErrMetadata
		}
	}

	now := r.config.Now()
	if now.Before(start) || !now.Before(entity.refreshDeadline()) {
		return nil, zero, ErrExpired
	}

	return entity, version, nil
}

// refreshDeadline accounts for shorter role and affiliation lifetimes when
// checking a newly fetched document and scheduling the next attempt.
func (e *Entity) refreshDeadline() time.Time {
	end := e.expires
	for _, role := range e.roles {
		if role.expires.Before(end) {
			end = role.expires
		}
	}

	if e.affiliation != nil && e.affiliation.ExpiresAt().Before(end) {
		end = e.affiliation.ExpiresAt()
	}

	return end
}

// LastError reports the most recently completed attempt or ErrExpired before
// any attempt. Use Lookup to check current availability.
func (r *RefreshingResolver) LastError() error {
	if r == nil || r.writer == nil {
		return ErrMetadata
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	return r.lastErr
}

// Run refreshes immediately and retries until cancellation, returning ctx.Err().
// Only one Run may be active. Stopping leaves the current snapshot usable
// until its normal expiry. Use LastError to monitor failed attempts.
func (r *RefreshingResolver) Run(ctx context.Context) error {
	if r == nil || r.writer == nil || ctx == nil {
		return ErrMetadata
	}

	r.mu.Lock()
	if r.running {
		r.mu.Unlock()
		return ErrMetadata
	}

	r.running = true

	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		r.running = false
		r.mu.Unlock()
	}()

	for ctx.Err() == nil {
		_ = r.Refresh(ctx)
		r.wait(ctx)
	}

	return ctx.Err()
}

func (r *RefreshingResolver) wait(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-r.changed:
			continue
		case <-time.After(r.delay()):
			return
		}
	}
}

func (r *RefreshingResolver) delay() time.Duration {
	now := r.config.Now()
	r.mu.Lock()
	defer r.mu.Unlock()

	delay := r.config.Interval
	if r.current != nil {
		if left := r.current.refreshDeadline().Sub(now); left > 0 {
			delay = min(delay, max(time.Second, left/2))
		}
	}

	return delay
}
