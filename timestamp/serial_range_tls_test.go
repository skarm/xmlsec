//go:build darwin || linux

package timestamp_test

import (
	"context"
	"crypto/tls"
	"errors"
	"math/big"
	"sync"
	"testing"
	"time"

	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/timestamp"
)

func remoteClient(t *testing.T, a *timestamp.SerialRangeAuthority, id [32]byte, wrongClient bool) timestamp.SerialRangeClient {
	t.Helper()
	dial, pin := testcert.MutualTLS(t, func(conn *tls.Conn, client [32]byte) {
		if wrongClient {
			client[0] ^= 1
		}
		_ = a.Serve(t.Context(), conn, client, 5*time.Second)
	})
	return timestamp.SerialRangeClient{ID: id, Generation: a.Generation(), ServerCertificateSHA256: pin, Dial: dial, Timeout: 5 * time.Second}
}

func TestRemoteSerialRecovery(t *testing.T) {
	registry := anchoredFixture(t)
	start := func() timestamp.SerialRangeClient {
		t.Helper()
		store := anchoredFixture(t)
		authority, err := timestamp.NewSerialRangeAuthority(t.Context(), registry, store)
		if err != nil {
			t.Fatal(err)
		}
		return remoteClient(t, authority, store.ID, false)
	}
	c := start()
	const workers = 6
	var wg sync.WaitGroup
	values := make(chan *big.Int, workers)
	for range workers {
		wg.Go(func() {
			next, err := c.Reserve(t.Context())
			if err != nil {
				t.Error(err)
				return
			}
			first, err := next(t.Context())
			if err != nil {
				t.Error(err)
				return
			}
			second, err := next(t.Context())
			if err != nil || new(big.Int).Sub(second, first).Cmp(big.NewInt(1)) != 0 {
				t.Error("wrong serial range", err)
				return
			}
			values <- first
		})
	}
	wg.Wait()
	close(values)
	seen := map[uint64]bool{}
	for n := range values {
		generation := new(big.Int).Rsh(n, 96).Uint64()
		epoch := new(big.Int).Rsh(n, 32).Uint64()
		if generation != c.Generation || n.Uint64()&0xffffffff != 0 || epoch < 2 || epoch > workers+1 || seen[epoch] {
			t.Fatal(n)
		}
		seen[epoch] = true
	}
	if len(seen) != workers {
		t.Fatal(seen)
	}
	// Replace both local journals and the allocator's anchor. An independent
	// registry allocates a different high word even though epochs start over.
	replacement := start()
	next, err := replacement.Reserve(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	n, err := next(t.Context())
	if err != nil || replacement.Generation != c.Generation+1 || new(big.Int).Rsh(n, 96).Uint64() != replacement.Generation || n.Uint64() != 2<<32 {
		t.Fatal(n, err)
	}
}

func TestRemoteSerialRejections(t *testing.T) {
	store := anchoredFixture(t)
	if _, err := timestamp.NewSerialRangeAuthority(t.Context(), store, store); err == nil {
		t.Fatal("overlapping registry")
	}
	a, err := timestamp.NewSerialRangeAuthority(t.Context(), anchoredFixture(t), store)
	if err != nil {
		t.Fatal(err)
	}
	c := remoteClient(t, a, store.ID, false)
	reject := func(bad timestamp.SerialRangeClient) {
		t.Helper()
		if next, err := bad.Reserve(t.Context()); err == nil || next != nil {
			t.Fatal("unexpected allocation")
		}
	}
	bad := c
	bad.Generation++
	reject(bad)
	bad = c
	bad.ID[1] ^= 1
	reject(bad)
	bad = c
	bad.ServerCertificateSHA256[0] ^= 1
	reject(bad)
	reject(remoteClient(t, a, store.ID, true))
	bad = c
	bad.Generation = 0
	reject(bad)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if next, err := c.Reserve(ctx); next != nil || !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	checkEpoch(t, store, 2)
}
