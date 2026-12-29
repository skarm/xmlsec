package metadata_test

import (
	"context"
	"crypto"
	"crypto/sha256"
	"errors"
	"net/http"
	"testing"
	"testing/synctest"
	"time"

	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/saml/metadata"
)

func refreshVerifier(t *testing.T, c testcert.Chain) *metadata.Verifier {
	t.Helper()
	v, err := metadata.NewVerifier(metadata.Config{TrustedKeys: []crypto.PublicKey{c.RootKey.Public()}})
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func (p *publication) requests() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.calls
}

func TestRefreshSetScheduling(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		const second = "urn:test:second"
		chain := testcert.New(t)
		v := refreshVerifier(t, chain)
		first := &publication{raw: refreshWire(t, chain, chain.Leaf.Raw, true), delay: time.Second}
		other := &publication{raw: refreshEntityWire(t, second, chain, chain.Responder.Raw, true), delay: time.Second}
		cfg := func(id string, server *publication) metadata.RefreshConfig {
			return metadata.RefreshConfig{URL: refreshID, Source: metadata.WellKnownResolver{EntityID: id, Verifier: v, Client: &http.Client{Transport: server}}, Interval: time.Minute}
		}
		configs := []metadata.RefreshConfig{cfg(refreshID, first), cfg(second, other)}
		fallback, err := metadata.ParseTrusted(ctx, first.raw, time.Now(), metadata.Options{})
		if err != nil {
			t.Fatal(err)
		}
		set, err := metadata.NewRefreshSet(configs, fallback, 1)
		if err != nil {
			t.Fatal(err)
		}
		configs[0] = configs[1]
		if _, err := set.Lookup(ctx, refreshID, time.Now()); !errors.Is(err, metadata.ErrExpired) {
			t.Fatal("managed peer used fallback", err)
		}
		done := make(chan error, 1)
		go func() { done <- set.Run(ctx) }()
		synctest.Wait()
		if first.requests()+other.requests() != 1 {
			t.Fatal("parallelism not enforced")
		}
		if err := set.Run(ctx); !errors.Is(err, metadata.ErrMetadata) {
			t.Fatal("second scheduler", err)
		}
		time.Sleep(2 * time.Second)
		synctest.Wait()
		lookup := func(id string, cert []byte) {
			t.Helper()
			e, err := set.Lookup(ctx, id, time.Now())
			if err != nil || e.ID() != id {
				t.Fatal(id, err)
			}
			role, err := e.Role(metadata.IdentityProvider, time.Now())
			if err != nil || !role.MatchesTLSKey(cert) {
				t.Fatal(id, err)
			}
		}
		lookup(refreshID, chain.Leaf.Raw)
		lookup(second, chain.Responder.Raw)
		first.serve(nil, 0)
		other.serve(refreshEntityWire(t, second, chain, chain.Leaf.Raw, true), 0)
		time.Sleep(3 * time.Second)
		synctest.Wait()
		if set.LastError(refreshID) == nil || set.LastError(second) != nil {
			t.Fatal("peer failure not isolated")
		}
		lookup(second, chain.Leaf.Raw)
		if err := set.Refresh(ctx, "urn:test:unknown"); !errors.Is(err, metadata.ErrMetadata) {
			t.Fatal(err)
		}
		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	})
}

func TestPublicationUpdates(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := t.Context()
		a, b := testcert.New(t), testcert.New(t)
		old := refreshWire(t, a, a.Leaf.Raw, true)
		next := refreshWire(t, b, b.Leaf.Raw, true)
		p := &publication{raw: old}
		v1 := metadata.PublicationVersion{Generation: 1, SHA256: sha256.Sum256(old)}
		v2 := metadata.PublicationVersion{Generation: 2, SHA256: sha256.Sum256(next)}
		va, vb := refreshVerifier(t, a), refreshVerifier(t, b)
		policy := metadata.Publication{Version: v1, Verifier: va}
		var after *metadata.Publication
		cfg := metadata.RefreshConfig{
			Source: metadata.WellKnownResolver{EntityID: refreshID, Client: &http.Client{Transport: p}}, Interval: time.Minute,
			Publication: func(_ context.Context, id string) (metadata.Publication, error) {
				if id != refreshID {
					t.Fatal(id)
				}
				got := policy
				if after != nil {
					policy = *after
					after = nil
				}
				return got, nil
			},
		}
		r, err := metadata.NewRefreshingResolver(cfg)
		if err != nil {
			t.Fatal(err)
		}
		check := func(success bool, current metadata.PublicationVersion) {
			t.Helper()
			err := r.Refresh(ctx)
			if (err == nil) != success {
				t.Fatalf("expected success %v, got %v", success, err)
			}
			if got, err := r.CurrentVersion(); err != nil || got != current {
				t.Fatal(got, err)
			}
		}
		check(true, v1)
		// The signature remains valid with trailing whitespace, but the bytes changed.
		p.serve(append(append([]byte{}, old...), '\n'), 0)
		check(false, v1)
		p.serve(old, 0)
		after = &metadata.Publication{Version: v2, Verifier: vb}
		check(false, v1)
		check(false, v1)
		// Even after a failed download, the trusted generation cannot go backwards.
		policy = metadata.Publication{Version: v1, Verifier: va}
		check(false, v1)
		policy.Version.Generation = 2
		check(false, v1)
		p.serve(next, 0)
		policy = metadata.Publication{Version: v2, Verifier: vb}
		check(true, v2)
		e, err := r.Lookup(ctx, refreshID, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		role, err := e.Role(metadata.IdentityProvider, time.Now())
		if err != nil || !role.MatchesTLSKey(b.Leaf.Raw) || role.MatchesTLSKey(a.Leaf.Raw) {
			t.Fatal(err)
		}
		policy = metadata.Publication{Version: metadata.PublicationVersion{Generation: 3, SHA256: v2.SHA256}, Verifier: va}
		check(false, v2)
		time.Sleep(6 * time.Second)
		if _, err := r.CurrentVersion(); !errors.Is(err, metadata.ErrExpired) {
			t.Fatal("expired role marked current", err)
		}
	})
}

func TestRefreshSetConfiguration(t *testing.T) {
	c := testcert.New(t)
	cfg := metadata.RefreshConfig{Source: metadata.WellKnownResolver{EntityID: refreshID, Verifier: refreshVerifier(t, c)}, Interval: time.Minute}
	ambiguous := cfg
	ambiguous.Publication = func(context.Context, string) (metadata.Publication, error) { return metadata.Publication{}, nil }
	nested := cfg
	nested.Fallback = &metadata.Snapshot{}
	for _, configs := range [][]metadata.RefreshConfig{nil, {cfg, cfg}, {nested}, {ambiguous}} {
		if _, err := metadata.NewRefreshSet(configs, nil, 2); !errors.Is(err, metadata.ErrMetadata) {
			t.Fatal(err)
		}
	}
	if _, err := metadata.NewRefreshSet([]metadata.RefreshConfig{cfg}, nil, 0); !errors.Is(err, metadata.ErrMetadata) {
		t.Fatal(err)
	}
}

func TestRefreshSetAdmission(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := testcert.New(t)
		v := refreshVerifier(t, c)
		p := &publication{delay: time.Minute}
		first := metadata.RefreshConfig{
			Source:   metadata.WellKnownResolver{EntityID: refreshID, Verifier: v, Client: &http.Client{Transport: p}},
			Interval: time.Minute, URL: refreshID,
		}
		second := first
		second.Source.EntityID = "urn:test:other"
		second.Timeout = time.Second
		set, err := metadata.NewRefreshSet([]metadata.RefreshConfig{first, second}, nil, 1)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- set.Refresh(ctx, refreshID) }()
		synctest.Wait()
		if err := set.Refresh(ctx, second.Source.EntityID); !errors.Is(err, context.DeadlineExceeded) || p.requests() != 1 {
			t.Fatal("attempt escaped queue", err)
		}
		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
		p.serve(refreshEntityWire(t, second.Source.EntityID, c, c.Leaf.Raw, true), 0)
		if err := set.Refresh(t.Context(), second.Source.EntityID); err != nil {
			t.Fatal(err)
		}
	})
}
