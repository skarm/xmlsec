package ocsphttp

import (
	"context"
	"io"
	"maps"
	"net"
	"net/http"
	"net/netip"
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
	if r == nil || r.config.StatusSource == nil || dial == nil || timeout <= 0 {
		return nil, pki.ErrPolicy
	}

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

		conn, err := dial(transport)
		if err != nil || nilcheck.IsNil(conn) {
			writeHTTPError(w, http.StatusServiceUnavailable)
			return
		}
		defer func() { _ = conn.Close() }()

		deadline, _ := ctx.Deadline()
		if conn.SetDeadline(deadline) != nil {
			writeHTTPError(w, http.StatusServiceUnavailable)
			return
		}

		interrupt := context.AfterFunc(ctx, func() { _ = conn.Close() })
		defer interrupt()

		if status := reserve(conn, peer.Addr()); status != 0 || ctx.Err() != nil {
			if status == 0 {
				status = http.StatusServiceUnavailable
			}

			writeHTTPError(w, status)

			return
		}

		interrupt()
		serveReserved(ctx, cancel, conn, r, w, req)
	}), nil
}

func reserve(conn net.Conn, peer netip.Addr) int {
	addr := peer.As16()
	if _, err := conn.Write(append([]byte{budgetVersion}, addr[:]...)); err != nil {
		return http.StatusServiceUnavailable
	}

	switch readSignal(conn) {
	case grant:
		return 0
	case throttle:
		return http.StatusTooManyRequests
	default:
		return http.StatusServiceUnavailable
	}
}

func serveReserved(ctx context.Context, cancel context.CancelFunc, conn net.Conn, responder *Responder, w http.ResponseWriter, req *http.Request) {
	// Detect connection loss while a status lookup is still running.
	confirmed := make(chan bool, 1)

	go func() {
		ok := readSignal(conn) == confirm
		if !ok {
			cancel()
		}

		confirmed <- ok
	}()

	gate := &admissionWriter{
		ResponseWriter: w, header: w.Header().Clone(),
		check: sync.OnceValue(func() bool {
			_, err := conn.Write([]byte{confirm})

			return err == nil && <-confirmed && ctx.Err() == nil
		}),
	}

	responder.serveHTTP(gate, req.WithContext(ctx), gate.check)

	if !gate.sent {
		writeHTTPError(w, http.StatusServiceUnavailable)
		return
	}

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
