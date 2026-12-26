//go:build darwin || linux

package ocsphttp_test

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	"github.com/skarm/xmlsec/internal/dirlock"
	"github.com/skarm/xmlsec/pki"
	"github.com/skarm/xmlsec/pki/ocsphttp"
)

func persistentWorker(t *testing.T, b *ocsphttp.PersistentBudget, timeout time.Duration) func(string) int {
	t.Helper()
	r, der := brokerResponder(t, func(context.Context) {})
	h, err := ocsphttp.LimitWithBroker(r, func(context.Context) (net.Conn, error) {
		c, s := net.Pipe()
		go b.ServeAdmission(s, timeout)
		return c, nil
	}, timeout/2)
	if err != nil {
		t.Fatal(err)
	}
	return func(addr string) int { return brokerRequest(t.Context(), h, addr, der).Code }
}

func TestPersistentBrokerProcess(t *testing.T) {
	const env = "XMLSEC_TEST_PERSISTENT_OWNER"
	const reservation = 2 * time.Second
	limits := ocsphttp.RequestLimits{Window: time.Minute, MaxRequests: 2, MaxPerIP: 1, MaxConcurrent: 1}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	if dir := os.Getenv(env); dir != "" {
		b, err := ocsphttp.CreatePersistentBudget(dir, limits, reservation)
		if err != nil {
			t.Fatal(err)
		}
		ln, err := new(net.ListenConfig).Listen(ctx, "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		fmt.Println(ln.Addr())
		for {
			conn, err := ln.Accept()
			if err != nil {
				t.Fatal(err)
			}
			go b.ServeAdmission(conn, reservation)
		}
	}
	dir := privateDir(t)
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestPersistentBrokerProcess$")
	cmd.Env = append(os.Environ(), env+"="+dir)
	cmd.Stderr = os.Stderr
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cmd.ProcessState == nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}()
	scanner := bufio.NewScanner(out)
	if !scanner.Scan() {
		t.Fatal("owner failed to start", scanner.Err())
	}
	address := scanner.Text()
	if other, err := ocsphttp.OpenPersistentBudget(dir, limits, reservation); !errors.Is(err, dirlock.ErrBusy) || other != nil {
		t.Fatalf("concurrent owner: %v %v", other, err)
	}
	r, der := brokerResponder(t, func(context.Context) {
		if err := cmd.Process.Kill(); err != nil {
			t.Fatal(err)
		}
		// Kill only sends the signal. Wait for process exit before the
		// lookup returns so no confirmation can race the shutdown.
		if err := cmd.Wait(); err == nil {
			t.Fatal("owner exited normally")
		}
	})
	h, err := ocsphttp.LimitWithBroker(r, func(ctx context.Context) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, "tcp", address)
	}, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if rec := brokerRequest(ctx, h, "192.0.2.1:1234", der); rec.Code != http.StatusServiceUnavailable {
		t.Fatal(rec.Code)
	}
	b, err := ocsphttp.OpenPersistentBudget(dir, limits, reservation)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if got := b.Stats(); got != (ocsphttp.RequestStats{Accepted: 1, InFlight: 1}) {
		t.Fatal(got)
	}
	request := persistentWorker(t, b, reservation)
	if got := request("[::ffff:192.0.2.1]:4567"); got != http.StatusTooManyRequests {
		t.Fatal(got)
	}
	if got := request("192.0.2.2:4567"); got != http.StatusServiceUnavailable {
		t.Fatal(got)
	}
	time.Sleep(reservation)
	if got := request("192.0.2.2:4567"); got != http.StatusOK {
		t.Fatal(got)
	}
	if err = b.Close(); err != nil {
		t.Fatal(err)
	}
	if got := request("192.0.2.3:4567"); got != http.StatusServiceUnavailable {
		t.Fatal(got)
	}
	next, err := ocsphttp.OpenPersistentBudget(dir, limits, reservation)
	if err != nil {
		t.Fatal(err)
	}
	defer next.Close()
	if got := next.Stats(); got != (ocsphttp.RequestStats{Accepted: 2, RateLimited: 1, Busy: 1}) {
		t.Fatal(got)
	}
	if got := persistentWorker(t, next, reservation)("192.0.2.3:4567"); got != http.StatusTooManyRequests {
		t.Fatal(got)
	}
}

func TestPersistentBudgetFailures(t *testing.T) {
	dir := privateDir(t)
	limits := ocsphttp.RequestLimits{Window: time.Minute, MaxRequests: 2, MaxPerIP: 1, MaxConcurrent: 1}
	if _, err := ocsphttp.OpenPersistentBudget(dir, limits, time.Second); !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	b, err := ocsphttp.CreatePersistentBudget(dir, limits, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	request := persistentWorker(t, b, time.Second)
	const peer = "192.0.2.1:4567"
	if got := persistentWorker(t, b, time.Second+1)(peer); got != http.StatusServiceUnavailable || b.Stats().Accepted != 0 {
		t.Fatal(got)
	}
	if got := request(peer); got != http.StatusOK {
		t.Fatal(got)
	}
	// Prevent publishing the next snapshot, even when running as root.
	tmp := filepath.Join(dir, "budget.v1.tmp")
	if err = os.MkdirAll(filepath.Join(tmp, "occupied"), 0o700); err != nil {
		t.Fatal(err)
	}
	if got := request("192.0.2.2:4567"); got != http.StatusServiceUnavailable || b.Err() == nil {
		t.Fatalf("status %d err %v", got, b.Err())
	}
	if err = os.RemoveAll(tmp); err != nil {
		t.Fatal(err)
	}
	if got := request(peer); got != http.StatusServiceUnavailable || b.Close() == nil {
		t.Fatal(got)
	}
	if _, err = ocsphttp.CreatePersistentBudget(dir, limits, time.Second); !errors.Is(err, os.ErrExist) {
		t.Fatal(err)
	}
	if _, err = ocsphttp.OpenPersistentBudget(dir, limits, 2*time.Second); !errors.Is(err, pki.ErrPolicy) {
		t.Fatal(err)
	}
	if err = os.WriteFile(tmp, []byte("partial"), 0o600); err != nil {
		t.Fatal(err)
	}
	b, err = ocsphttp.OpenPersistentBudget(dir, limits, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if got := persistentWorker(t, b, time.Second)(peer); got != http.StatusTooManyRequests {
		t.Fatal(got)
	}
	if err = b.Close(); err != nil {
		t.Fatal(err)
	}
	name := filepath.Join(dir, "budget.v1")
	data, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	data[0] ^= 1
	if err = os.WriteFile(name, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err = ocsphttp.OpenPersistentBudget(dir, limits, time.Second); !errors.Is(err, pki.ErrPolicy) {
		t.Fatal(err)
	}
}

func privateDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestPersistentDirectoryPolicy(t *testing.T) {
	dir := privateDir(t)
	limits := ocsphttp.RequestLimits{Window: time.Minute, MaxRequests: 2, MaxPerIP: 1, MaxConcurrent: 1}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := ocsphttp.CreatePersistentBudget(dir, limits, time.Second); !errors.Is(err, pki.ErrPolicy) {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	b, err := ocsphttp.CreatePersistentBudget(dir, limits, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err = b.Close(); err != nil {
		t.Fatal(err)
	}
	if err = os.Chmod(filepath.Join(dir, "budget.v1"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err = ocsphttp.OpenPersistentBudget(dir, limits, time.Second); !errors.Is(err, pki.ErrPolicy) {
		t.Fatal(err)
	}
}

func TestPersistentWorkerLoss(t *testing.T) {
	const reservation = time.Second
	dir := privateDir(t)
	limits := ocsphttp.RequestLimits{Window: time.Minute, MaxRequests: 2, MaxPerIP: 1, MaxConcurrent: 1}
	b, err := ocsphttp.CreatePersistentBudget(dir, limits, reservation)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	client, server := net.Pipe()
	done := make(chan struct{})
	go func() { b.ServeAdmission(server, reservation); close(done) }()
	r, der := brokerResponder(t, func(ctx context.Context) {
		client.Close()
		<-ctx.Done()
	})
	h, err := ocsphttp.LimitWithBroker(r, func(context.Context) (net.Conn, error) { return client, nil }, reservation/2)
	if err != nil {
		t.Fatal(err)
	}
	if got := brokerRequest(t.Context(), h, "192.0.2.1:1234", der).Code; got != http.StatusServiceUnavailable {
		t.Fatal(got)
	}
	request := persistentWorker(t, b, reservation)
	if got := request("192.0.2.2:4567"); got != http.StatusServiceUnavailable {
		t.Fatal(got)
	}
	select {
	case <-done:
	case <-time.After(3 * reservation):
		t.Fatal("worker slot did not expire")
	}
	if got := request("192.0.2.2:4567"); got != http.StatusOK {
		t.Fatal(got)
	}
}

func TestPersistentWindow(t *testing.T) {
	dir := privateDir(t)
	synctest.Test(t, func(t *testing.T) {
		limits := ocsphttp.RequestLimits{Window: time.Minute, MaxRequests: 1, MaxPerIP: 1, MaxConcurrent: 1}
		b, err := ocsphttp.CreatePersistentBudget(dir, limits, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		const peer = "[2001:db8::1]:8000"
		if got := persistentWorker(t, b, time.Second)(peer); got != http.StatusOK {
			t.Fatal(got)
		}
		time.Sleep(40 * time.Second)
		if err = b.Close(); err != nil {
			t.Fatal(err)
		}
		time.Sleep(2 * time.Hour)
		next, err := ocsphttp.OpenPersistentBudget(dir, limits, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer next.Close()
		request := persistentWorker(t, next, time.Second)
		time.Sleep(20*time.Second - time.Nanosecond)
		if got := request(peer); got != http.StatusTooManyRequests {
			t.Fatal(got)
		}
		time.Sleep(time.Nanosecond)
		if got := request(peer); got != http.StatusOK {
			t.Fatal(got)
		}
	})
}
