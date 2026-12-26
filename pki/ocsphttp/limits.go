package ocsphttp

import (
	"net/http"
	"net/netip"
	"sync"
	"time"

	"github.com/skarm/xmlsec/pki"
)

// RequestLimits defines fixed-window budgets for a single responder instance.
// All limits must be positive. Now defaults to time.Now.
type RequestLimits struct {
	Window        time.Duration
	MaxRequests   int
	MaxPerIP      int
	MaxConcurrent int
	Now           func() time.Time
}

// RequestStats counts admissions and rejections since construction.
// Accepted includes malformed requests and requests still in flight.
type RequestStats struct {
	Accepted    uint64
	RateLimited uint64
	Busy        uint64
	InvalidPeer uint64
	InFlight    int
}

// LimitedResponder meters a responder before body reads or signing.
// Use LimitResponder to construct it. Do not copy it after first use.
type LimitedResponder struct {
	responder *Responder
	limits    RequestLimits
	mu        sync.Mutex
	stats     RequestStats
	start     time.Time
	used      int
	peers     map[netip.Addr]int
}

// LimitResponder applies process-local HTTP admission limits. The peer key
// comes from RemoteAddr only. Forwarding headers are never trusted.
func LimitResponder(r *Responder, limits RequestLimits) (*LimitedResponder, error) {
	if r == nil || r.config.StatusSource == nil || limits.Window <= 0 || limits.MaxRequests <= 0 || limits.MaxPerIP <= 0 || limits.MaxConcurrent <= 0 {
		return nil, pki.ErrPolicy
	}

	if limits.Now == nil {
		limits.Now = time.Now
	}

	return &LimitedResponder{responder: r, limits: limits, peers: make(map[netip.Addr]int)}, nil
}

// Stats returns a consistent snapshot without disclosing peer addresses.
func (l *LimitedResponder) Stats() RequestStats {
	l.mu.Lock()
	defer l.mu.Unlock()

	return l.stats
}

// ServeHTTP returns 429 on budget exhaustion, 503 on saturation and 400
// for an invalid transport peer. Admission never queues work.
func (l *LimitedResponder) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if l == nil || l.responder == nil {
		writeHTTPError(w, http.StatusInternalServerError)
		return
	}

	if status := l.admit(r.RemoteAddr); status != 0 {
		writeHTTPError(w, status)
		return
	}
	defer func() {
		l.mu.Lock()
		l.stats.InFlight--
		l.mu.Unlock()
	}()

	l.responder.ServeHTTP(w, r)
}

func (l *LimitedResponder) admit(remote string) int {
	peer, err := netip.ParseAddrPort(remote)
	now := l.limits.Now()
	l.mu.Lock()
	defer l.mu.Unlock()

	if err != nil {
		l.stats.InvalidPeer++
		return http.StatusBadRequest
	}
	// Never grant another window on a clock rollback. At most MaxRequests
	// distinct addresses can enter the map, even with a rotating source.
	if l.used == 0 || now.Sub(l.start) >= l.limits.Window {
		l.start = now
		l.used = 0
		clear(l.peers)
	}

	addr := peer.Addr().Unmap().WithZone("")
	if l.used >= l.limits.MaxRequests || l.peers[addr] >= l.limits.MaxPerIP {
		l.stats.RateLimited++
		return http.StatusTooManyRequests
	}

	if l.stats.InFlight >= l.limits.MaxConcurrent {
		l.stats.Busy++
		return http.StatusServiceUnavailable
	}

	l.used++
	l.peers[addr]++
	l.stats.InFlight++
	l.stats.Accepted++

	return 0
}
