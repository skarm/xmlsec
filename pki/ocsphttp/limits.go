package ocsphttp

import (
	"net/http"
	"net/netip"
	"sync"
	"time"

	"github.com/skarm/xmlsec/pki"
)

// RequestLimits defines fixed-window budgets for one or more responders.
// All limits must be positive. Now defaults to time.Now.
type RequestLimits struct {
	Window        time.Duration
	MaxRequests   int
	MaxPerIP      int
	MaxConcurrent int
	Now           func() time.Time
}

// RequestStats counts admissions and rejections over the budget lifetime.
// Accepted includes malformed requests and requests still in flight.
type RequestStats struct {
	Accepted    uint64
	RateLimited uint64
	Busy        uint64
	InvalidPeer uint64
	InFlight    int
}

// LimitedResponder meters a responder before body reads or signing.
// Use LimitResponder or RequestBudget.Limit to construct it.
type LimitedResponder struct {
	responder *Responder
	budget    *RequestBudget
}

// RequestBudget shares one window, peer map and concurrency limit across
// responders in this process. Share the pointer returned by the constructor.
// Do not copy a RequestBudget.
type RequestBudget struct {
	limits         RequestLimits
	maxReservation time.Duration
	mu             sync.Mutex
	stats          RequestStats
	start          time.Time
	elapsed        time.Duration // Window time already charged before a restart.
	used           int
	peers          map[netip.Addr]int
}

// LimitResponder applies a private process-local budget to one responder.
func LimitResponder(r *Responder, limits RequestLimits) (*LimitedResponder, error) {
	budget, err := NewRequestBudget(limits)
	if err != nil {
		return nil, err
	}

	return budget.Limit(r)
}

// NewRequestBudget creates a process-local admission budget. If supplied,
// Now must be safe for concurrent calls from all attached responders.
func NewRequestBudget(limits RequestLimits) (*RequestBudget, error) {
	if limits.Window <= 0 || limits.MaxRequests <= 0 || limits.MaxPerIP <= 0 || limits.MaxConcurrent <= 0 {
		return nil, pki.ErrPolicy
	}

	if limits.Now == nil {
		limits.Now = time.Now
	}

	return &RequestBudget{limits: limits, peers: make(map[netip.Addr]int)}, nil
}

// Limit binds r to this budget. Only RemoteAddr identifies the transport
// peer. Forwarding headers are never trusted.
func (b *RequestBudget) Limit(r *Responder) (*LimitedResponder, error) {
	if b == nil || b.peers == nil || r == nil || r.config.StatusSource == nil {
		return nil, pki.ErrPolicy
	}

	return &LimitedResponder{responder: r, budget: b}, nil
}

// Stats returns the aggregate counters across all responders bound to the budget.
func (l *LimitedResponder) Stats() RequestStats {
	if l == nil || l.budget == nil {
		return RequestStats{}
	}

	return l.budget.Stats()
}

// Stats returns a consistent snapshot without disclosing peer addresses.
func (b *RequestBudget) Stats() RequestStats {
	b.mu.Lock()
	defer b.mu.Unlock()

	return b.stats
}

// ServeHTTP returns 429 on budget exhaustion, 503 on saturation and 400
// for an invalid transport peer. Admission never queues work.
func (l *LimitedResponder) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if l == nil || l.responder == nil {
		writeHTTPError(w, http.StatusInternalServerError)
		return
	}

	budget := l.budget
	if status := budget.admit(r.RemoteAddr); status != 0 {
		writeHTTPError(w, status)
		return
	}
	defer budget.release()

	l.responder.ServeHTTP(w, r)
}

func (b *RequestBudget) release() {
	b.mu.Lock()
	b.stats.InFlight--
	b.mu.Unlock()
}

func (b *RequestBudget) admit(remote string) int {
	peer, err := netip.ParseAddrPort(remote)
	if err != nil {
		return b.admitPeer(netip.Addr{})
	}

	return b.admitPeer(peer.Addr())
}

func (b *RequestBudget) admitPeer(ip netip.Addr) int {
	now := b.limits.Now()
	b.mu.Lock()
	defer b.mu.Unlock()

	return b.admitLocked(ip, now)
}

func (b *RequestBudget) admitLocked(ip netip.Addr, now time.Time) int {
	if !ip.IsValid() {
		b.stats.InvalidPeer++
		return http.StatusBadRequest
	}
	// Never grant another window on a clock rollback. At most MaxRequests
	// distinct addresses can enter the map, even with a rotating source.
	if b.used == 0 || now.Sub(b.start) >= b.limits.Window-b.elapsed {
		b.elapsed = 0
		b.start = now
		b.used = 0
		clear(b.peers)
	}

	addr := ip.Unmap().WithZone("")
	if b.used >= b.limits.MaxRequests || b.peers[addr] >= b.limits.MaxPerIP {
		b.stats.RateLimited++
		return http.StatusTooManyRequests
	}

	if b.stats.InFlight >= b.limits.MaxConcurrent {
		b.stats.Busy++
		return http.StatusServiceUnavailable
	}

	b.used++
	b.peers[addr]++
	b.stats.InFlight++
	b.stats.Accepted++

	return 0
}
