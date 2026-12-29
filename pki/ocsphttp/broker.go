package ocsphttp

import (
	"context"
	"io"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/skarm/xmlsec/internal/nilcheck"
	"github.com/skarm/xmlsec/pki"
)

// One private stream per request. A versioned, fixed-width address (IPv4
// mapped into IPv6) gets a one-byte decision. Confirm before committing
// HTTP headers, then hold the slot until the worker finishes the write.
const (
	budgetVersion = 1
	grant         = 'G'
	busy          = 'B'
	throttle      = 'T'
	confirm       = 'C'
	release       = 'R'
)

// NewColdStartBudget waits out a previous owner's window and reservations
// before returning an empty budget. Stop the old owner before calling this
// on every start. Window and maxReservation must cover the previous window
// and all broker and worker timeouts respectively. The two intervals run
// concurrently. A custom Now is forbidden so elapsed time is monotonic.
// Cancellation during startup returns no budget. The context has no effect
// after startup. This does not coordinate owners or stop uncooperative workers.
func NewColdStartBudget(ctx context.Context, limits RequestLimits, maxReservation time.Duration) (*RequestBudget, error) {
	if nilcheck.IsNil(ctx) || limits.Now != nil || maxReservation <= 0 {
		return nil, pki.ErrPolicy
	}

	budget, err := NewRequestBudget(limits)
	if err != nil {
		return nil, err
	}

	budget.maxReservation = maxReservation

	timer := time.NewTimer(max(limits.Window, maxReservation))
	defer timer.Stop()

	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-timer.C:
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		return budget, nil
	}
}

// ServeAdmission owns and closes one authenticated worker connection.
// Call it concurrently on accepted streams from a private listener. The
// positive timeout caps the entire reservation, including initial reads.
// A cold-start budget rejects timeouts above its maxReservation.
// Never expose this protocol on the public OCSP listener.
func (b *RequestBudget) ServeAdmission(conn net.Conn, timeout time.Duration) {
	if nilcheck.IsNil(conn) {
		return
	}
	defer func() { _ = conn.Close() }()

	if b == nil || b.peers == nil || timeout <= 0 {
		return
	}

	if b.maxReservation > 0 && timeout > b.maxReservation {
		return
	}

	serveAdmission(conn, timeout, b.admitPeer, func(bool, time.Time) bool {
		b.release()
		return true
	})
}

func serveAdmission(conn net.Conn, timeout time.Duration, admit func(netip.Addr) int, finish func(bool, time.Time) bool) {
	deadline := time.Now().Add(timeout)
	if conn.SetDeadline(deadline) != nil {
		return
	}

	var request [17]byte
	if _, err := io.ReadFull(conn, request[:]); err != nil || request[0] != budgetVersion {
		return
	}

	switch admit(netip.AddrFrom16([16]byte(request[1:]))) {
	case http.StatusTooManyRequests:
		_, _ = conn.Write([]byte{throttle})
	case http.StatusServiceUnavailable:
		_, _ = conn.Write([]byte{busy})
	case 0:
		// Release before acknowledging completion, so a sequential
		// request never races the previous worker's normal cleanup.
		ok := holdAdmission(conn)

		if finish(ok, deadline) && ok {
			_, _ = conn.Write([]byte{release})
		}
	}
}

func holdAdmission(conn net.Conn) bool {
	if _, err := conn.Write([]byte{grant}); err != nil || readSignal(conn) != confirm {
		return false
	}

	_, err := conn.Write([]byte{confirm})

	return err == nil && readSignal(conn) == release
}

func readSignal(conn net.Conn) byte {
	var signal [1]byte
	if _, err := io.ReadFull(conn, signal[:]); err != nil {
		return 0
	}

	return signal[0]
}

// LimitWithBroker meters r against a single trusted RequestBudget owner.
// dial must honor cancellation and establish a fresh authenticated stream
// to that owner. Its context carries no HTTP values. timeout bounds the
// worker's reservation including dialing. Use a longer broker timeout.
// Hooks must honor cancellation and the HTTP server must bound body I/O.
func LimitWithBroker(r *Responder, dial func(context.Context) (net.Conn, error), timeout time.Duration) (http.Handler, error) {
	return LimitWithBrokers(r, []BrokerDial{dial}, timeout)
}

// BrokerDial opens one fresh, authenticated stream to a fixed budget owner.
// Honor cancellation and return a connection supporting concurrent I/O and deadlines.
type BrokerDial func(context.Context) (net.Conn, error)

// LimitWithBrokers requires a grant and confirmation from every configured
// owner. All workers must use the same nonempty, ordered set. The timeout
// covers the entire request, including all dials. Use longer broker deadlines.
// A partial admission consumes rate budget even if a later owner refuses.
// There is no fallback to a smaller set on failure.
func LimitWithBrokers(r *Responder, owners []BrokerDial, timeout time.Duration) (http.Handler, error) {
	if r == nil || r.config.StatusSource == nil || len(owners) == 0 || timeout <= 0 {
		return nil, pki.ErrPolicy
	}

	for _, dial := range owners {
		if dial == nil {
			return nil, pki.ErrPolicy
		}
	}

	owners = slices.Clone(owners)

	return brokerHandler(r, timeout, func(ctx, transport context.Context, peer netip.Addr) ([]net.Conn, int) {
		held := make([]net.Conn, 0, len(owners))
		for _, dial := range owners {
			conn, status, _ := acquireBroker(ctx, transport, dial, peer)
			if status != 0 {
				return held, status
			}

			held = append(held, conn)
		}

		return held, 0
	}), nil
}

type brokerAdmission func(context.Context, context.Context, netip.Addr) ([]net.Conn, int)

func brokerHandler(r *Responder, timeout time.Duration, admit brokerAdmission) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		peer, err := netip.ParseAddrPort(req.RemoteAddr)
		if err != nil {
			writeHTTPError(w, http.StatusBadRequest)
			return
		}

		ctx, cancel := context.WithTimeout(req.Context(), timeout)
		defer cancel()

		transport, stop := context.WithTimeout(context.Background(), timeout)
		defer stop()

		unlink := context.AfterFunc(ctx, stop)
		defer unlink()

		held, status := admit(ctx, transport, peer.Addr())
		defer func() {
			for _, c := range held {
				_ = c.Close()
			}
		}()

		if status != 0 {
			// No lookup started. Finish earlier grants without undoing their
			// rate charges or waiting out their crash quarantine.
			for _, c := range held {
				if _, e := c.Write([]byte{confirm}); e == nil && readSignal(c) == confirm {
					releaseBroker(c)
				}
			}

			writeHTTPError(w, status)

			return
		}

		serveReserved(ctx, cancel, held, r, w, req)
	})
}

// The final result distinguishes a broker decision from transport failure.
func acquireBroker(ctx, transport context.Context, dial BrokerDial, peer netip.Addr) (net.Conn, int, bool) {
	if ctx.Err() != nil {
		return nil, http.StatusServiceUnavailable, false
	}

	conn, err := dial(transport)
	if err != nil || nilcheck.IsNil(conn) {
		if !nilcheck.IsNil(conn) {
			_ = conn.Close()
		}

		return nil, http.StatusServiceUnavailable, false
	}

	deadline, _ := ctx.Deadline()
	if conn.SetDeadline(deadline) != nil {
		_ = conn.Close()
		return nil, http.StatusServiceUnavailable, false
	}

	interrupt := context.AfterFunc(ctx, func() { _ = conn.Close() })

	status, decided := reserve(conn, peer)
	if !interrupt() || ctx.Err() != nil {
		status, decided = http.StatusServiceUnavailable, false
	}

	if status != 0 {
		_ = conn.Close()
		return nil, status, decided
	}

	return conn, 0, true
}

func reserve(conn net.Conn, peer netip.Addr) (int, bool) {
	addr := peer.As16()
	if _, err := conn.Write(append([]byte{budgetVersion}, addr[:]...)); err != nil {
		return http.StatusServiceUnavailable, false
	}

	switch readSignal(conn) {
	case grant:
		return 0, true
	case throttle:
		return http.StatusTooManyRequests, true
	case busy:
		return http.StatusServiceUnavailable, true
	default:
		return http.StatusServiceUnavailable, false
	}
}

func serveReserved(ctx context.Context, cancel context.CancelFunc, held []net.Conn, responder *Responder, w http.ResponseWriter, req *http.Request) {
	// Monitor every owner while the status source runs. A failed
	// confirmation cancels the lookup and suppresses cache headers.
	confirmed := make(chan bool, len(held))
	for _, conn := range held {
		go func() {
			ok := readSignal(conn) == confirm
			if !ok {
				cancel()
			}

			confirmed <- ok
		}()
	}

	gate := &admissionWriter{
		ResponseWriter: w, header: w.Header().Clone(),
		check: sync.OnceValue(func() bool {
			for _, conn := range held {
				if _, err := conn.Write([]byte{confirm}); err != nil {
					return false
				}
			}

			for range held {
				if !<-confirmed {
					return false
				}
			}

			return ctx.Err() == nil
		}),
	}

	responder.serveHTTP(gate, req.WithContext(ctx), gate.check)

	if !gate.sent {
		writeHTTPError(w, http.StatusServiceUnavailable)
		return
	}

	for _, conn := range held {
		releaseBroker(conn)
	}
}

func releaseBroker(conn net.Conn) {
	if _, err := conn.Write([]byte{release}); err == nil {
		readSignal(conn)
	}
}

// Keep cache headers private until the broker confirms the reservation.
type admissionWriter struct {
	http.ResponseWriter
	header http.Header
	check  func() bool
	sent   bool
}

func (w *admissionWriter) Header() http.Header { return w.header }

func (w *admissionWriter) WriteHeader(status int) {
	if w.sent || !w.check() {
		return
	}

	header := w.ResponseWriter.Header()
	clear(header)
	maps.Copy(header, w.header)
	w.sent = true
	w.ResponseWriter.WriteHeader(status)
}

func (w *admissionWriter) Write(p []byte) (int, error) {
	if !w.sent {
		return 0, pki.ErrUnavailable
	}

	return w.ResponseWriter.Write(p)
}
