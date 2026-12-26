//go:build darwin || linux

package timestamp_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/skarm/xmlsec/internal/dirlock"
	"github.com/skarm/xmlsec/timestamp"
)

func checkMirrors(t *testing.T, root *os.Root, count int) {
	t.Helper()
	for _, name := range []string{"ledger", "primary", "witness"} {
		for i := 1; i <= count; i++ {
			if _, err := root.Stat(fmt.Sprintf("%s/tsa-range-%d", name, i)); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func TestLocalSerialRecovery(t *testing.T) {
	ctx := t.Context()
	a, b := journal(t), journal(t)
	old, err := timestamp.ReserveSerialRange(ctx, a, b)
	if err != nil {
		t.Fatal(err)
	}
	for i, replica := range []*os.Root{a, b} {
		if err := replica.WriteFile(fmt.Sprintf("tsa-range-%d", 2+i), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	store := timestamp.LocalSerialStore{Root: journal(t)}
	if err := store.Initialize(ctx, a, b); err != nil {
		t.Fatal(err)
	}
	checkMirrors(t, store.Root, 3)
	for i, replica := range []string{"primary", "witness", "primary", "witness"} {
		if err := store.Root.Rename(replica, fmt.Sprintf("lost-%d", i)); err != nil {
			t.Fatal(err)
		}
		if i%2 == 0 {
			continue
		}
		next, err := store.Reserve(ctx)
		if err != nil {
			t.Fatal(err)
		}
		epoch := 4 + i/2
		if id, err := next(ctx); err != nil || id.Uint64() != uint64(epoch)<<32 {
			t.Fatal(id, err)
		}
		checkMirrors(t, store.Root, epoch)
	}
	if id, err := old(ctx); err != nil || id.Uint64() != 1<<32 {
		t.Fatal(id, err)
	}

	// Idle replicas heal without another reservation.
	run, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	done := make(chan error, 1)
	for _, side := range []string{"primary", "witness"} {
		if err := store.Root.Remove(side + "/tsa-range-3"); err != nil {
			t.Fatal(err)
		}
	}
	go func() { done <- store.Maintain(run, 5*time.Millisecond) }()
	for _, side := range []string{"primary", "witness"} {
		name := side + "/tsa-range-3"
		for {
			if _, err := store.Root.Stat(name); err == nil {
				break
			}
			select {
			case err := <-done:
				t.Fatal(err)
			case <-time.After(5 * time.Millisecond):
			}
		}
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	checkMirrors(t, store.Root, 5)
}

func TestLocalSerialRejections(t *testing.T) {
	ctx := t.Context()
	store := timestamp.LocalSerialStore{Root: journal(t)}
	reject := func() {
		t.Helper()
		if next, err := store.Reserve(ctx); err == nil || next != nil {
			t.Fatal("returned a range")
		}
		if err := store.Reconcile(ctx); err == nil {
			t.Fatal("unsafe reconciliation")
		}
	}
	reject()
	if err := store.Initialize(ctx, journal(t), journal(t)); !errors.Is(err, timestamp.ErrPolicy) {
		t.Fatal(err)
	}
	reject()
	if err := store.Initialize(ctx, nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := store.Initialize(ctx, nil, nil); !errors.Is(err, timestamp.ErrPolicy) {
		t.Fatal(err)
	}
	if err := store.Maintain(ctx, 0); !errors.Is(err, timestamp.ErrPolicy) {
		t.Fatal(err)
	}
	if err := store.Root.WriteFile("primary/tsa-range-1", []byte("bad"), 0o600); err != nil {
		t.Fatal(err)
	}
	reject()
	if err := store.Root.Rename("primary", "lost"); err != nil {
		t.Fatal(err)
	}
	if err := store.Root.Symlink("witness", "primary"); err != nil {
		t.Fatal(err)
	}
	reject()
	if err := store.Root.Remove("primary"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Reserve(ctx); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"ledger", "primary", "witness"} {
		if err := store.Root.Rename(name, "missing-"+name); err != nil {
			t.Fatal(err)
		}
	}
	reject()
	if err := store.Initialize(ctx, nil, nil); !errors.Is(err, timestamp.ErrPolicy) {
		t.Fatal(err)
	}
	if err := store.Root.Mkdir("ledger", 0o700); err != nil {
		t.Fatal(err)
	}
	reject()
}

func TestLocalSerialProcesses(t *testing.T) {
	const helper = "XMLSEC_TEST_LOCAL_SERIAL"
	if path := os.Getenv(helper); path != "" {
		ctx := t.Context()
		root, err := os.OpenRoot(path)
		if err != nil {
			t.Fatal(err)
		}
		store := timestamp.LocalSerialStore{Root: root}
		if os.Getenv("XMLSEC_TEST_CRASH") == "1" {
			dir, err := root.Open(".")
			if err != nil {
				t.Fatal(err)
			}

			if err := dirlock.TryAcquire(dir); err != nil {
				t.Fatal(err)
			}
			if err := root.WriteFile("ledger/tsa-range-2", nil, 0o600); err != nil {
				t.Fatal(err)
			}
			runtime.KeepAlive(dir)
			// Exit while holding the lock after a ledger-only claim.
			os.Exit(37)
		}
		if err := store.Reconcile(ctx); err != nil {
			t.Fatal(err)
		}
		next, err := store.Reserve(ctx)
		if err != nil {
			t.Fatal(err)
		}
		id, err := next(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stdout.WriteString(id.String()); err != nil {
			t.Fatal(err)
		}
		os.Exit(37)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	store := timestamp.LocalSerialStore{Root: journal(t)}
	if err := store.Initialize(ctx, nil, nil); err != nil {
		t.Fatal(err)
	}
	live, err := store.Reserve(ctx)
	if err != nil {
		t.Fatal(err)
	}

	child := func(crash bool) string {
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestLocalSerialProcesses$")
		cmd.Env = append(os.Environ(), helper+"="+store.Root.Name(), "XMLSEC_TEST_CRASH=0")
		if crash {
			cmd.Env = append(cmd.Env, "XMLSEC_TEST_CRASH=1")
		}
		out, err := cmd.CombinedOutput()
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != 37 {
			t.Errorf("%v %s", err, out)
		}
		return string(out)
	}
	child(true)
	if err := store.Root.Rename("primary", "lost"); err != nil {
		t.Fatal(err)
	}

	dir, err := store.Root.Open(".")
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	if err := dirlock.TryAcquire(dir); err != nil {
		t.Fatal(err)
	}
	wait, stop := context.WithTimeout(ctx, 50*time.Millisecond)
	defer stop()
	if err := store.Reconcile(wait); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}

	const replicas = 4
	ids := make(chan string, replicas)
	var wg sync.WaitGroup
	for range replicas {
		wg.Go(func() { ids <- child(false) })
	}
	if id, err := live(ctx); err != nil || id.Uint64() != 1<<32 {
		t.Fatal(id, err)
	}
	if err := dir.Close(); err != nil {
		t.Fatal(err)
	}
	wg.Wait()
	close(ids)
	seen := map[string]bool{}
	for id := range ids {
		seen[id] = true
	}
	for epoch := 3; epoch <= 2+replicas; epoch++ {
		if !seen[strconv.FormatUint(uint64(epoch)<<32, 10)] {
			t.Fatalf("missing epoch %d in %v", epoch, seen)
		}
	}
	checkMirrors(t, store.Root, 2+replicas)
}
