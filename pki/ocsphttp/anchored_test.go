//go:build darwin || linux

package ocsphttp_test

import (
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/skarm/xmlsec/internal/dirlock"
	"github.com/skarm/xmlsec/pki/ocsphttp"
)

func TestBudgetVolumeRecovery(t *testing.T) {
	store := ocsphttp.AnchoredBudgetStore{ID: [32]byte{3}, Anchor: privateDir(t), Working: privateDir(t)}
	limits := ocsphttp.RequestLimits{Window: time.Minute, MaxRequests: 3, MaxConcurrent: 1, MaxPerIP: 1}
	const ttl = 3 * time.Second
	b, err := store.Create(limits, ttl)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	backup := store
	backup.Working = privateDir(t)
	if _, err = backup.Open(limits, ttl); !errors.Is(err, dirlock.ErrBusy) {
		t.Fatal("second owner", err)
	}
	const peer = "192.0.2.1:1234"
	if got := persistentWorker(t, b, ttl)(peer); got != http.StatusOK {
		t.Fatal(got)
	}
	if err = b.Close(); err != nil {
		t.Fatal(err)
	}
	if owner, err := ocsphttp.OpenPersistentBudget(store.Working, limits, ttl); err == nil || owner != nil {
		t.Fatal("standalone mirror opened")
	}
	for _, s := range []ocsphttp.AnchoredBudgetStore{backup, store} {
		owner, err := s.Open(limits, ttl)
		if err != nil {
			t.Fatal(err)
		}
		if got := persistentWorker(t, owner, ttl)(peer); got != http.StatusTooManyRequests || owner.Stats().Accepted != 1 {
			t.Fatal(got, owner.Stats())
		}
		if err = owner.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestBudgetAnchorFailure(t *testing.T) {
	s := ocsphttp.AnchoredBudgetStore{ID: [32]byte{1}, Anchor: privateDir(t), Working: privateDir(t)}
	limits := ocsphttp.RequestLimits{Window: time.Minute, MaxRequests: 3, MaxConcurrent: 1, MaxPerIP: 1}
	const ttl = 3 * time.Second
	b, err := s.Create(limits, ttl)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	anchor := filepath.Join(s.Anchor, "anchor.v1")
	before, err := os.ReadFile(anchor)
	if err != nil {
		t.Fatal(err)
	}
	// Interrupt the mirror write after the anchor has accepted a request.
	blocker := filepath.Join(s.Working, "mirror.v1.tmp")
	if err = os.Mkdir(blocker, 0o700); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(blocker, "hold"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := persistentWorker(t, b, ttl)("192.0.2.1:4567"); got != http.StatusServiceUnavailable || b.Err() == nil || b.Close() == nil {
		t.Fatal(got, b.Err())
	}
	s.Working = privateDir(t)
	recovered, err := s.Open(limits, ttl)
	if err != nil {
		t.Fatal(err)
	}
	if got := recovered.Stats(); got.Accepted != 1 || got.InFlight != 1 {
		t.Fatal(got)
	}
	if err = recovered.Close(); err != nil {
		t.Fatal(err)
	}
	wrong := s
	wrong.ID[0]++
	if _, err = wrong.Open(limits, ttl); err == nil {
		t.Fatal("wrong budget")
	}
	for _, raw := range [][]byte{before, []byte("damaged")} {
		if err = os.WriteFile(anchor, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err = s.Open(limits, ttl); err == nil {
			t.Fatal("corrupt or stale anchor accepted")
		}
	}
}

func TestBudgetWitnessRecovery(t *testing.T) {
	store := ocsphttp.AnchoredBudgetStore{ID: [32]byte{7}, Anchor: privateDir(t), Working: privateDir(t)}
	witness := privateDir(t)
	limits := ocsphttp.RequestLimits{Window: time.Minute, MaxRequests: 2, MaxConcurrent: 1, MaxPerIP: 1}
	const ttl = 3 * time.Second
	owner, err := store.CreateWitnessed(witness, limits, ttl)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close()
	const peer = "192.0.2.11:1234"
	if got := persistentWorker(t, owner, ttl)(peer); got != http.StatusOK {
		t.Fatal(got)
	}
	next := store
	next.Working, next.Anchor = privateDir(t), privateDir(t)
	if _, err = next.OpenWitnessed(witness, limits, ttl); !errors.Is(err, dirlock.ErrBusy) {
		t.Fatal("two owners", err)
	}
	if err = owner.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err = store.Open(limits, ttl); err == nil {
		t.Fatal("standalone downgrade")
	}
	if _, err = store.OpenWitnessed(privateDir(t), limits, ttl); err == nil {
		t.Fatal("missing witness")
	}
	for _, s := range []ocsphttp.AnchoredBudgetStore{next, store} {
		b, err := s.OpenWitnessed(witness, limits, ttl)
		if err != nil {
			t.Fatal(err)
		}
		if got := persistentWorker(t, b, ttl)(peer); got != http.StatusTooManyRequests || b.Stats().Accepted != 1 {
			t.Fatal(got, b.Stats())
		}
		if err = b.Close(); err != nil {
			t.Fatal(err)
		}
	}
}
