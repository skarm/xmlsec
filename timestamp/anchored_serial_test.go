//go:build darwin || linux

package timestamp_test

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/skarm/xmlsec/timestamp"
)

func anchoredFixture(t *testing.T) timestamp.AnchoredSerialStore {
	t.Helper()
	local := timestamp.LocalSerialStore{Root: journal(t)}
	if err := local.Initialize(t.Context(), nil, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := local.Reserve(t.Context()); err != nil {
		t.Fatal(err)
	}
	s := timestamp.AnchoredSerialStore{Root: local.Root, Anchor: journal(t), ID: [32]byte{17}}
	if err := s.Bind(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := local.Reserve(t.Context()); !errors.Is(err, timestamp.ErrPolicy) {
		t.Fatal("unanchored reservation", err)
	}
	return s
}

func checkEpoch(t *testing.T, s timestamp.AnchoredSerialStore, n uint64) {
	t.Helper()
	next, err := s.Reserve(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	serial, err := next(t.Context())
	if err != nil || serial.Uint64() != n<<32 {
		t.Fatal(serial, err)
	}
}

func TestAnchoredSerialRecovery(t *testing.T) {
	s := anchoredFixture(t)
	checkEpoch(t, s, 2)
	// Simulate local rollback of all three journals, then total disk loss.
	for _, dir := range []string{"ledger", "primary", "witness"} {
		if err := s.Root.Remove(dir + "/tsa-range-2"); err != nil {
			t.Fatal(err)
		}
	}
	checkEpoch(t, s, 3)
	checkMirrors(t, s.Root, 3)
	s.Root = journal(t)
	if next, err := s.Reserve(t.Context()); err == nil || next != nil {
		t.Fatal("fresh local store used before reconciliation")
	}
	if err := s.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	checkMirrors(t, s.Root, 3)
	// A crash after the first durable claim must consume its epoch forever.
	path := "ranges-" + hex.EncodeToString(s.ID[:])
	if err := s.Anchor.WriteFile(path+"/tsa-range-4", nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.Root.Rename("ledger", "missing"); err != nil {
		t.Fatal(err)
	}
	checkEpoch(t, s, 5)
	checkMirrors(t, s.Root, 5)
	if err := s.Bind(t.Context()); err == nil {
		t.Fatal("bound a second time")
	}
}

func TestAnchoredSerialRejections(t *testing.T) {
	s := anchoredFixture(t)
	reject := func(bad timestamp.AnchoredSerialStore) {
		t.Helper()
		if next, err := bad.Reserve(t.Context()); err == nil || next != nil {
			t.Fatal("untrusted history accepted")
		}
		if err := bad.Reconcile(t.Context()); err == nil {
			t.Fatal("reconciled untrusted history")
		}
	}
	bad := s
	bad.ID = [32]byte{}
	reject(bad)
	bad.ID[1] = 87
	reject(bad)
	bad = s
	bad.Anchor = s.Root
	reject(bad)
	bad.Anchor = journal(t)
	reject(bad)
	if err := bad.Bind(t.Context()); err == nil {
		t.Fatal("replaced lost anchor")
	}
	if err := s.Maintain(t.Context(), 0); !errors.Is(err, timestamp.ErrPolicy) {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := s.Maintain(ctx, time.Second); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	path := "ranges-" + hex.EncodeToString(s.ID[:])
	if err := s.Anchor.Remove(path + "/tsa-range-1"); err != nil {
		t.Fatal(err)
	}
	reject(s)
	if err := s.Anchor.WriteFile(path+"/tsa-range-1", []byte("bad"), 0o600); err != nil {
		t.Fatal(err)
	}
	reject(s)
}

func TestAnchoredSerialSharedAuthority(t *testing.T) {
	s := anchoredFixture(t)
	const workers = 6
	var wg sync.WaitGroup
	epochs := make(chan uint64, workers)
	for range workers {
		instance := s
		instance.Root = journal(t)
		wg.Go(func() {
			if err := instance.Reconcile(t.Context()); err != nil {
				t.Error(err)
				return
			}
			next, err := instance.Reserve(t.Context())
			if err != nil {
				t.Error(err)
				return
			}
			value, err := next(t.Context())
			if err != nil {
				t.Error(err)
				return
			}
			epochs <- value.Uint64() >> 32
		})
	}
	wg.Wait()
	close(epochs)
	seen := map[uint64]bool{}
	for n := range epochs {
		if n < 2 || n > workers+1 || seen[n] {
			t.Fatal("invalid epoch", n)
		}
		seen[n] = true
	}
	if len(seen) != workers {
		t.Fatal(seen)
	}
	if err := s.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	checkMirrors(t, s.Root, workers+1)
}

func TestAnchoredSerialInterruptedBind(t *testing.T) {
	root := journal(t)
	local := timestamp.LocalSerialStore{Root: root}
	if err := local.Initialize(t.Context(), nil, nil); err != nil {
		t.Fatal(err)
	}
	s := timestamp.AnchoredSerialStore{Root: root, Anchor: journal(t), ID: [32]byte{7}}
	// Interrupted import before publication.
	if err := s.Anchor.Mkdir(fmt.Sprintf("ranges-%x", s.ID), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := s.Reconcile(t.Context()); !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	if err := s.Bind(t.Context()); err != nil {
		t.Fatal(err)
	}
	checkEpoch(t, s, 1)
}

func TestAnchoredSerialProcesses(t *testing.T) {
	const helper = "XMLSEC_TEST_SHARED_ANCHOR"
	if path := os.Getenv(helper); path != "" {
		anchor, err := os.OpenRoot(path)
		if err != nil {
			t.Fatal(err)
		}
		defer anchor.Close()
		store := timestamp.AnchoredSerialStore{Root: journal(t), Anchor: anchor, ID: [32]byte{17}}
		if err := store.Reconcile(t.Context()); err != nil {
			t.Fatal(err)
		}
		next, err := store.Reserve(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		id, err := next(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		// An exclusive marker in the result directory detects duplicate serials.
		results, err := os.OpenRoot(os.Getenv("XMLSEC_TEST_SERIAL_RESULTS"))
		if err != nil {
			t.Fatal(err)
		}
		defer results.Close()
		if err := results.Mkdir(id.String(), 0o700); err != nil {
			t.Fatal(err)
		}
		return
	}
	s := anchoredFixture(t)
	results := journal(t)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	const workers = 4
	for range workers {
		wg.Go(func() {
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestAnchoredSerialProcesses$")
			cmd.Env = append(os.Environ(), helper+"="+s.Anchor.Name(), "XMLSEC_TEST_SERIAL_RESULTS="+results.Name())
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Errorf("%v %s", err, out)
			}
		})
	}
	wg.Wait()
	for epoch := 2; epoch <= workers+1; epoch++ {
		if _, err := results.Stat(strconv.FormatUint(uint64(epoch)<<32, 10)); err != nil {
			t.Fatal(err)
		}
	}
	checkEpoch(t, s, workers+2)
}

func TestAnchoredSerialBindPreflight(t *testing.T) {
	s := timestamp.AnchoredSerialStore{Root: journal(t), Anchor: journal(t), ID: [32]byte{25}}
	check := func() {
		t.Helper()
		if err := s.Bind(t.Context()); err == nil {
			t.Fatal("bound an invalid ledger")
		}
		if _, err := s.Root.Lstat("anchored"); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("failed bind marked the local store", err)
		}
		entries, err := os.ReadDir(s.Anchor.Name())
		if err != nil || len(entries) != 0 {
			t.Fatal("failed bind modified the anchor", entries, err)
		}
	}
	check()
	if err := s.Root.WriteFile("ledger", nil, 0o600); err != nil {
		t.Fatal(err)
	}
	check()
	if err := s.Root.Remove("ledger"); err != nil {
		t.Fatal(err)
	}
	local := timestamp.LocalSerialStore{Root: s.Root}
	if err := local.Initialize(t.Context(), nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.Bind(t.Context()); err != nil {
		t.Fatal(err)
	}
	checkEpoch(t, s, 1)
}
