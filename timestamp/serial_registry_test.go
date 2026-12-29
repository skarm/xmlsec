//go:build darwin || linux

package timestamp_test

import (
	"context"
	"crypto/tls"
	"errors"
	"math/big"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/timestamp"
)

func remoteGeneration(t *testing.T, registry timestamp.AnchoredSerialStore, issuer [32]byte) timestamp.GenerationClient {
	t.Helper()
	dial, pin := testcert.MutualTLS(t, func(conn *tls.Conn, client [32]byte) {
		_ = registry.ServeGeneration(t.Context(), conn, issuer, client, 5*time.Second)
	})
	return timestamp.GenerationClient{RegistryID: registry.ID, Dial: dial, ServerCertificateSHA256: pin, Timeout: 5 * time.Second}
}

func generationRegistry(t *testing.T) timestamp.AnchoredSerialStore {
	t.Helper()
	local := timestamp.LocalSerialStore{Root: journal(t)}
	if err := local.Initialize(t.Context(), nil, nil); err != nil {
		t.Fatal(err)
	}
	s := timestamp.AnchoredSerialStore{ID: [32]byte{22}, Root: local.Root, Anchor: journal(t)}
	if err := s.Bind(t.Context()); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestRemoteGeneration(t *testing.T) {
	registry := generationRegistry(t)
	const count = 4
	client := remoteGeneration(t, registry, [32]byte{17})
	var wg sync.WaitGroup
	results := make(chan *timestamp.SerialRangeAuthority, count)
	for range count {
		store := anchoredFixture(t)
		wg.Go(func() {
			a, err := client.Start(t.Context(), store)
			if err != nil {
				t.Error(err)
				return
			}
			results <- a
		})
	}
	wg.Wait()
	close(results)
	seen := map[uint64]bool{}
	for a := range results {
		next, err := remoteClient(t, a, [32]byte{17}, false).Reserve(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		n, err := next(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		g := new(big.Int).Rsh(n, 96).Uint64()
		if g != a.Generation() || g < 1 || g > count || seen[g] {
			t.Fatal(n)
		}
		seen[g] = true
	}
	if len(seen) != count {
		t.Fatal(seen)
	}
	registry.Root = journal(t)
	if _, err := remoteGeneration(t, registry, [32]byte{17}).Start(t.Context(), anchoredFixture(t)); err == nil {
		t.Fatal("unreconciled registry accepted")
	}
	if err := registry.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	after, err := remoteGeneration(t, registry, [32]byte{17}).Start(t.Context(), anchoredFixture(t))
	if err != nil || after.Generation() != count+1 {
		t.Fatal("registry recovery", err)
	}
}

func TestRemoteGenerationPolicy(t *testing.T) {
	registry, store := generationRegistry(t), anchoredFixture(t)
	good := remoteGeneration(t, registry, store.ID)
	wrongID, wrongPin := good, good
	wrongID.RegistryID[0]++
	wrongPin.ServerCertificateSHA256[0]++
	for _, c := range []timestamp.GenerationClient{wrongID, wrongPin, remoteGeneration(t, registry, [32]byte{19})} {
		if a, err := c.Start(t.Context(), store); err == nil || a != nil {
			t.Fatal("mismatched allocation")
		}
	}
	ordinary := timestamp.SerialRangeClient{ID: store.ID, Generation: 1, ServerCertificateSHA256: good.ServerCertificateSHA256, Dial: good.Dial, Timeout: good.Timeout}
	if next, err := ordinary.Reserve(t.Context()); err == nil || next != nil {
		t.Fatal("worker used registry as range server")
	}
	a, err := good.Start(t.Context(), store)
	if err != nil || a.Generation() != 1 {
		t.Fatal("unexpected allocation", err)
	}
}

func TestGenerationRouteRecovery(t *testing.T) {
	ctx := t.Context()
	registry, store := generationRegistry(t), anchoredFixture(t)
	primary := remoteGeneration(t, registry, store.ID)
	backup := remoteGeneration(t, registry, store.ID)
	wrong := backup
	wrong.RegistryID[0]++
	if a, err := primary.StartWithFallback(ctx, store, wrong); a != nil || !errors.Is(err, timestamp.ErrPolicy) {
		t.Fatal("mixed registries", err)
	}
	offline := primary
	offline.Dial = func(context.Context) (*tls.Conn, error) { return nil, net.ErrClosed }
	if a, err := offline.StartWithFallback(ctx, store, offline); a != nil || !errors.Is(err, net.ErrClosed) {
		t.Fatal("partition", err)
	}
	lost := primary
	lost.Dial = func(ctx context.Context) (*tls.Conn, error) {
		// Simulate a completed reservation whose result never reached the caller.
		a, err := primary.Start(ctx, store)
		if err != nil || a.Generation() != 1 {
			t.Fatal("unexpected generation", err)
		}
		return nil, net.ErrClosed
	}
	a, err := offline.StartWithFallback(ctx, store, lost, backup)
	if err != nil || a.Generation() != 2 {
		t.Fatal("reused lost generation", err)
	}
	next, err := primary.Start(ctx, store)
	if err != nil || next.Generation() != 3 {
		t.Fatal("rejoined route", err)
	}
}
