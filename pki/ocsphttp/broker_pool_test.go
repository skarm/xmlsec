package ocsphttp_test

import (
	"context"
	"errors"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/skarm/xmlsec/pki"
	"github.com/skarm/xmlsec/pki/ocsphttp"
)

func TestBrokerPoolFailover(t *testing.T) {
	total := ocsphttp.RequestLimits{Window: time.Minute, MaxRequests: 9, MaxPerIP: 3, MaxConcurrent: 3}
	parts, err := ocsphttp.PartitionRequestLimits(total, 2)
	if err != nil || parts[0].MaxRequests != 5 || parts[1].MaxRequests != 4 || parts[0].MaxPerIP != 2 || parts[1].MaxPerIP != 1 || parts[0].MaxConcurrent != 2 || parts[1].MaxConcurrent != 1 {
		t.Fatal(parts, err)
	}
	for _, count := range []int{-1, 0, 4} {
		if _, err := ocsphttp.PartitionRequestLimits(total, count); !errors.Is(err, pki.ErrPolicy) {
			t.Fatal(count, err)
		}
	}
	a, err := ocsphttp.NewRequestBudget(parts[0])
	if err != nil {
		t.Fatal(err)
	}
	b, err := ocsphttp.NewRequestBudget(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	one, two := brokerTLS(t, a), brokerTLS(t, b)
	var calls, standby atomic.Int32
	r, der := brokerResponder(t, func(context.Context) { calls.Add(1) })
	offline := func(context.Context) (net.Conn, error) { return nil, net.ErrClosed }
	alternate := func(ctx context.Context) (net.Conn, error) { standby.Add(1); return two(ctx) }
	routes := [][]ocsphttp.BrokerDial{{offline}, {two, alternate}}
	h, err := ocsphttp.NewBrokerPool(r, routes, time.Second, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	routes[1][0] = nil
	check := func(want int) {
		t.Helper()
		res := brokerRequest(t.Context(), h, "192.0.2.1:8000", der)
		if res.Code != want || want != 200 && res.Header().Get("Cache-Control") != "no-store" {
			t.Fatal(res.Code, res.Header())
		}
	}
	check(http.StatusOK)
	check(http.StatusServiceUnavailable)
	if standby.Load() != 0 {
		t.Fatal("retried an explicit rate refusal")
	}
	if err := h.ReplaceRoutes(1, [][]ocsphttp.BrokerDial{{one}, {two}}); err != nil {
		t.Fatal(err)
	}
	check(http.StatusOK)
	check(http.StatusOK)
	check(http.StatusTooManyRequests)
	if err := h.ReplaceRoutes(2, [][]ocsphttp.BrokerDial{nil, nil}); err != nil {
		t.Fatal(err)
	}
	check(http.StatusServiceUnavailable)
	if calls.Load() != 3 || a.Stats().Accepted != 2 || b.Stats().Accepted != 1 || h.Generation() != 3 {
		t.Fatal(calls.Load(), a.Stats(), b.Stats())
	}
	for _, bad := range [][][]ocsphttp.BrokerDial{nil, {{one}}, {{one}, {nil}}} {
		if err := h.ReplaceRoutes(3, bad); !errors.Is(err, pki.ErrPolicy) {
			t.Fatal(err)
		}
	}
	if err := h.ReplaceRoutes(2, [][]ocsphttp.BrokerDial{{one}, {two}}); !errors.Is(err, pki.ErrPolicy) {
		t.Fatal("stale update", err)
	}
}

func TestBrokerPoolDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, der := brokerResponder(t, func(context.Context) { time.Sleep(2 * time.Second) })
		b, err := ocsphttp.NewRequestBudget(ocsphttp.RequestLimits{Window: time.Minute, MaxPerIP: 1, MaxRequests: 3, MaxConcurrent: 1})
		if err != nil {
			t.Fatal(err)
		}
		slow := func(ctx context.Context) (net.Conn, error) { <-ctx.Done(); return nil, ctx.Err() }
		dial := func(context.Context) (net.Conn, error) {
			c, s := net.Pipe()
			go b.ServeAdmission(s, 10*time.Second)
			return c, nil
		}
		h, err := ocsphttp.NewBrokerPool(r, [][]ocsphttp.BrokerDial{{slow, dial}}, time.Second, 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		res := brokerRequest(t.Context(), h, "192.0.2.1:8000", der)
		if res.Code != 200 || time.Since(start) != 3*time.Second {
			t.Fatal(res.Code, time.Since(start))
		}
		var wg sync.WaitGroup
		var won atomic.Int32
		for range 5 {
			wg.Go(func() {
				if h.ReplaceRoutes(1, [][]ocsphttp.BrokerDial{{dial}}) == nil {
					won.Add(1)
				}
			})
		}
		wg.Wait()
		if won.Load() != 1 {
			t.Fatal(won.Load())
		}
	})
}

func TestBrokerPoolDraining(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	started, resume := make(chan struct{}), make(chan struct{})
	r, der := brokerResponder(t, func(ctx context.Context) {
		close(started)
		select {
		case <-resume:
		case <-ctx.Done():
		}
	})
	b, err := ocsphttp.NewRequestBudget(ocsphttp.RequestLimits{Window: time.Minute, MaxRequests: 2, MaxConcurrent: 1, MaxPerIP: 1})
	if err != nil {
		t.Fatal(err)
	}
	dial := brokerTLS(t, b)
	pool, err := ocsphttp.NewBrokerPool(r, [][]ocsphttp.BrokerDial{{dial}}, 2*time.Second, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan int, 1)
	go func() { done <- brokerRequest(ctx, pool, "192.0.2.1:8000", der).Code }()
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if err := pool.ReplaceRoutes(1, [][]ocsphttp.BrokerDial{nil}); err != nil {
		t.Fatal(err)
	}
	if res := brokerRequest(ctx, pool, "192.0.2.2:8000", der); res.Code != http.StatusServiceUnavailable || b.Stats().InFlight != 1 {
		t.Fatal(res.Code, b.Stats())
	}
	close(resume)
	if status := <-done; status != http.StatusOK || b.Stats().InFlight != 0 {
		t.Fatal(status, b.Stats())
	}
	if err := pool.ReplaceRoutes(2, [][]ocsphttp.BrokerDial{{dial}}); err != nil {
		t.Fatal(err)
	}
	if res := brokerRequest(ctx, pool, "192.0.2.1:8000", der); res.Code != http.StatusTooManyRequests {
		t.Fatal(res.Code)
	}
}
