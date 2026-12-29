package ocsphttp

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"sync/atomic"
	"time"

	"github.com/skarm/xmlsec/pki"
)

// PartitionRequestLimits divides each fixed-window and concurrency limit
// into positive shares. Install share i on exactly one logical budget owner.
// Owners have independent window boundaries. For a single common window
// use one owner with multiple routes, or an additional common limiter.
func PartitionRequestLimits(total RequestLimits, count int) ([]RequestLimits, error) {
	if count < 1 || count > min(total.MaxRequests, total.MaxConcurrent, total.MaxPerIP) || total.Window <= 0 {
		return nil, pki.ErrPolicy
	}

	share := func(n, i int) int {
		if i < n%count {
			return n/count + 1
		}

		return n / count
	}

	limits := make([]RequestLimits, count)
	for i := range limits {
		limits[i] = RequestLimits{Window: total.Window, Now: total.Now, MaxRequests: share(total.MaxRequests, i), MaxConcurrent: share(total.MaxConcurrent, i), MaxPerIP: share(total.MaxPerIP, i)}
	}

	return limits, nil
}

type brokerRoutes struct {
	generation uint64
	shards     [][]BrokerDial
}

// BrokerPool meters each request against one available budget share.
// Each row holds alternate authenticated routes to the SAME durable owner.
// Rows never duplicate a share. Never copy a pool after construction.
type BrokerPool struct {
	routes  atomic.Pointer[brokerRoutes]
	cursor  atomic.Uint64
	handler http.Handler
	attempt time.Duration
}

// NewBrokerPool starts at routing generation 1. Configure each row with
// its own share from PartitionRequestLimits. An empty row parks the share.
// attempt bounds each dial and initial decision. timeout covers the whole
// request. All owners must use a longer reservation timeout.
func NewBrokerPool(r *Responder, routes [][]BrokerDial, attempt, timeout time.Duration) (*BrokerPool, error) {
	if r == nil || r.config.StatusSource == nil || attempt <= 0 || timeout < attempt || len(routes) == 0 {
		return nil, pki.ErrPolicy
	}

	p := &BrokerPool{attempt: attempt}

	p.handler = brokerHandler(r, timeout, p.admit)
	if err := p.ReplaceRoutes(0, routes); err != nil {
		return nil, err
	}

	return p, nil
}

// ReplaceRoutes atomically advances the expected generation by one.
// Keep row identities and their durable history across replacements.
// Ongoing requests finish on their original snapshot. Wait for them to
// drain before decommissioning routes. All rows may be parked.
func (p *BrokerPool) ReplaceRoutes(expected uint64, routes [][]BrokerDial) error {
	if p == nil || p.handler == nil || expected == ^uint64(0) || len(routes) == 0 {
		return pki.ErrPolicy
	}

	previous := p.routes.Load()
	if previous == nil && expected != 0 || previous != nil && (expected != previous.generation || len(routes) != len(previous.shards)) {
		return pki.ErrPolicy
	}

	next := &brokerRoutes{generation: expected + 1, shards: make([][]BrokerDial, len(routes))}
	for i, row := range routes {
		for _, dial := range row {
			if dial == nil {
				return pki.ErrPolicy
			}
		}

		next.shards[i] = slices.Clone(row)
	}

	if !p.routes.CompareAndSwap(previous, next) {
		return pki.ErrPolicy
	}

	return nil
}

// Generation identifies the currently installed routing snapshot.
func (p *BrokerPool) Generation() uint64 {
	if p == nil {
		return 0
	}

	if routes := p.routes.Load(); routes != nil {
		return routes.generation
	}

	return 0
}

func (p *BrokerPool) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if p == nil || p.handler == nil {
		writeHTTPError(w, http.StatusServiceUnavailable)
		return
	}

	p.handler.ServeHTTP(w, r)
}

func (p *BrokerPool) admit(ctx, transport context.Context, peer netip.Addr) ([]net.Conn, int) {
	rows := p.routes.Load().shards
	start := (p.cursor.Add(1) - 1) % uint64(len(rows))
	status := http.StatusTooManyRequests

	for i := range rows {
		if ctx.Err() != nil {
			return nil, http.StatusServiceUnavailable
		}

		row := rows[(start+uint64(i))%uint64(len(rows))]

		conn, code := p.acquire(ctx, transport, peer, row)
		if code == 0 {
			return []net.Conn{conn}, 0
		}

		if code != http.StatusTooManyRequests {
			status = http.StatusServiceUnavailable
		}
	}

	return nil, status
}

func (p *BrokerPool) acquire(ctx, transport context.Context, peer netip.Addr, row []BrokerDial) (net.Conn, int) {
	deadline, _ := ctx.Deadline()
	for _, dial := range row {
		if ctx.Err() != nil {
			break
		}

		attempt, cancel := context.WithTimeout(ctx, p.attempt)
		end, _ := attempt.Deadline()
		stream, stop := context.WithDeadline(transport, end)
		conn, status, decided := acquireBroker(attempt, stream, dial, peer)

		stop()
		cancel()

		if !decided {
			continue
		}

		if status != 0 {
			return nil, status
		}

		if ctx.Err() != nil || conn.SetDeadline(deadline) != nil {
			_ = conn.Close()
			return nil, http.StatusServiceUnavailable
		}

		return conn, 0
	}

	return nil, http.StatusServiceUnavailable
}
