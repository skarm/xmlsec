//go:build darwin || linux

package metadata_test

import (
	"crypto"
	"crypto/sha256"
	"crypto/tls"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/saml/metadata"
)

func openPublication(t *testing.T, path string) metadata.PublicationStore {
	t.Helper()
	if err := os.Chmod(path, 0o700); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	return metadata.PublicationStore{Root: root}
}

func TestPublicationStore(t *testing.T) {
	ctx := t.Context()
	path := t.TempDir()
	store := openPublication(t, path)
	keys := []crypto.PublicKey{testcert.Key(t).Public()}
	a := metadata.PublicationVersion{Generation: 1, SHA256: sha256.Sum256([]byte("first"))}
	if err := store.Initialize(ctx, refreshID, a, keys); err != nil {
		t.Fatal(err)
	}
	if store.Initialize(ctx, refreshID, a, keys) == nil {
		t.Fatal("reinitialized")
	}
	if _, err := store.Read(ctx, "https://other.example.test"); err == nil {
		t.Fatal("wrong entity")
	}
	results := make(chan error, 2)
	for _, n := range []uint64{2, 3} {
		s := openPublication(t, path)
		go func() {
			v := a
			v.Generation = n
			results <- s.Advance(ctx, refreshID, a, v, keys)
		}()
	}
	first, second := <-results, <-results
	if (first == nil) == (second == nil) {
		t.Fatalf("expected one winner: %v %v", first, second)
	}
	p, err := openPublication(t, path).Read(ctx, refreshID)
	if err != nil || p.Version.Generation < 2 || store.Advance(ctx, refreshID, p.Version, a, keys) == nil {
		t.Fatalf("version %v: %v", p.Version, err)
	}
	if err = store.Root.WriteFile("publication.v1", []byte("truncated"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err = store.Read(ctx, refreshID); err == nil || store.Initialize(ctx, refreshID, a, keys) == nil {
		t.Fatal("corrupt store accepted")
	}
}

func TestRemotePublication(t *testing.T) {
	ctx := t.Context()
	old, next := testcert.New(t), testcert.New(t)
	before := refreshWire(t, old, old.Leaf.Raw, true)
	after := refreshWire(t, next, next.Leaf.Raw, true)
	a := metadata.PublicationVersion{Generation: 1, SHA256: sha256.Sum256(before)}
	b := metadata.PublicationVersion{Generation: 2, SHA256: sha256.Sum256(after)}
	newStore := func() metadata.PublicationStore {
		s := openPublication(t, t.TempDir())
		if err := s.Initialize(ctx, refreshID, a, []crypto.PublicKey{old.RootKey.Public()}); err != nil {
			t.Fatal(err)
		}
		return s
	}
	controller := newStore()
	if err := controller.Advance(ctx, refreshID, a, b, []crypto.PublicKey{next.RootKey.Public()}); err != nil {
		t.Fatal(err)
	}
	const timeout = 5 * time.Second
	replicas := make([]metadata.PublicationReplica, 0, 2)
	sets := make([]*metadata.RefreshSet, 0, 2)
	sources := make([]*publication, 0, 2)
	for range 2 {
		s := newStore()
		p := &publication{raw: before}
		cfg := metadata.RefreshConfig{Store: &s, Interval: time.Minute, Source: metadata.WellKnownResolver{EntityID: refreshID, Client: &http.Client{Transport: p}}}
		set, err := metadata.NewRefreshSet([]metadata.RefreshConfig{cfg}, nil, 1)
		if err != nil {
			t.Fatal(err)
		}
		if err = set.Refresh(ctx, refreshID); err != nil {
			t.Fatal(err)
		}
		dial, pin := testcert.MutualTLS(t, func(conn *tls.Conn, pin [32]byte) { _ = set.ServePublication(ctx, refreshID, conn, pin, timeout) })
		replicas = append(replicas, metadata.PublicationReplica{Dial: dial, CertificateSHA256: pin})
		sources = append(sources, p)
		sets = append(sets, set)
	}
	bad := replicas[0]
	bad.CertificateSHA256[0] ^= 1
	if controller.Publish(ctx, refreshID, b, timeout, bad) == nil || controller.Publish(ctx, refreshID, b, timeout, replicas[0], replicas[0]) == nil {
		t.Fatal("invalid replica accepted")
	}
	sources[0].serve(after, 0)
	if controller.Publish(ctx, refreshID, b, timeout, replicas...) == nil {
		t.Fatal("premature readiness")
	}
	for i, v := range []metadata.PublicationVersion{b, a} {
		if got, err := sets[i].CurrentVersion(refreshID); err != nil || got != v {
			t.Fatalf("replica %d got %v: %v", i, got, err)
		}
	}
	stale := newStore()
	if stale.Publish(ctx, refreshID, a, timeout, replicas[1]) == nil {
		t.Fatal("rolled back after failed download")
	}
	if err := stale.Advance(ctx, refreshID, a, b, []crypto.PublicKey{next.RootKey.Public(), old.RootKey.Public()}); err != nil {
		t.Fatal(err)
	}
	if stale.Publish(ctx, refreshID, b, timeout, replicas[0]) == nil {
		t.Fatal("same generation accepted different publisher trust")
	}
	sources[1].serve(after, 0)
	if err := controller.Publish(ctx, refreshID, b, timeout, replicas...); err != nil {
		t.Fatal(err)
	}
	for i, set := range sets {
		if got, err := set.CurrentVersion(refreshID); err != nil || got != b {
			t.Fatalf("replica %d got %v: %v", i, got, err)
		}
	}
}
