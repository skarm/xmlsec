package ocsphttp

import (
	"errors"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"os"
	"sync"
	"time"

	"github.com/skarm/xmlsec/internal/dirlock"
	"github.com/skarm/xmlsec/internal/nilcheck"
	"github.com/skarm/xmlsec/pki"
)

// PersistentBudget owns an exclusive directory lock and a durable broker
// budget. Always call Close before replacing the owner. Workers use
// LimitWithBroker with a timeout shorter than the owner's stream timeout.
type PersistentBudget struct {
	owner *persistentOwner
}

type persistentOwner struct {
	*RequestBudget
	streams   sync.RWMutex // Close waits for every stream before unlocking.
	dir       *os.File
	root      *os.Root
	err       error
	recovered int
	reopened  time.Time
}

// CreatePersistentBudget initializes an empty, private, existing local
// directory once. Do not initialize a replacement after losing state.
func CreatePersistentBudget(dir string, limits RequestLimits, maxReservation time.Duration) (*PersistentBudget, error) {
	return openPersistent(dir, limits, maxReservation, true)
}

// OpenPersistentBudget resumes the last committed budget under an exclusive
// lock. Limits and maxReservation must match exactly. Now must be nil.
// Downtime never shortens a window. Unfinished slots remain charged for
// maxReservation after reopening. Missing or invalid state fails closed.
func OpenPersistentBudget(dir string, limits RequestLimits, maxReservation time.Duration) (*PersistentBudget, error) {
	return openPersistent(dir, limits, maxReservation, false)
}

func openPersistent(path string, limits RequestLimits, reservation time.Duration, create bool) (*PersistentBudget, error) {
	b, err := NewRequestBudget(limits)
	if err != nil || limits.Now != nil || reservation <= 0 {
		return nil, pki.ErrPolicy
	}

	b.maxReservation = reservation

	root, err := os.OpenRoot(path)
	if err != nil {
		return nil, err
	}

	dir, err := root.Open(".")
	if err != nil {
		_ = root.Close()
		return nil, err
	}

	o := &persistentOwner{RequestBudget: b, root: root, dir: dir}
	if err := o.initialize(path, create); err != nil {
		_ = root.Close()
		_ = dir.Close()

		return nil, err
	}

	return &PersistentBudget{owner: o}, nil
}

func (o *persistentOwner) initialize(path string, create bool) error {
	if err := dirlock.TryAcquire(o.dir); err != nil {
		return err
	}

	info, err := os.Lstat(path)
	if err != nil {
		return err
	}

	locked, err := o.dir.Stat()
	if err != nil {
		return err
	}

	if !info.IsDir() || !os.SameFile(info, locked) || !dirlock.Private(locked, 0o700) {
		return pki.ErrPolicy
	}

	if create {
		if _, err := o.dir.Readdirnames(1); !errors.Is(err, io.EOF) {
			if err == nil {
				return os.ErrExist
			}

			return err
		}

		return o.save()
	}

	return o.restore()
}

// ServeAdmission serves one trusted worker. A lost stream without a
// release holds its slot until the stream deadline. Bound connection
// counts separately and require all worker work to fit the timeout.
func (b *PersistentBudget) ServeAdmission(conn net.Conn, timeout time.Duration) {
	if nilcheck.IsNil(conn) {
		return
	}
	defer func() { _ = conn.Close() }()

	if b == nil || b.owner == nil || timeout <= 0 || timeout > b.owner.maxReservation {
		return
	}

	o := b.owner

	o.streams.RLock()
	defer o.streams.RUnlock()

	if o.dir == nil {
		return
	}

	serveAdmission(conn, timeout, o.admitPersistent, o.finish)
}

func (o *persistentOwner) admitPersistent(ip netip.Addr) int {
	o.mu.Lock()
	defer o.mu.Unlock()

	if o.err != nil {
		return http.StatusServiceUnavailable
	}

	o.expireRecovered()

	previous := o.stats
	if previous.Accepted == math.MaxUint64 || previous.RateLimited == math.MaxUint64 || previous.Busy == math.MaxUint64 {
		o.err = pki.ErrPolicy
		return http.StatusServiceUnavailable
	}

	status := o.admitLocked(ip, time.Now())
	if o.err = o.save(); o.err != nil {
		o.stats = previous
		return http.StatusServiceUnavailable
	}

	return status
}

func (o *persistentOwner) finish(released bool, deadline time.Time) bool {
	if !released {
		time.Sleep(time.Until(deadline))
	}

	o.mu.Lock()
	defer o.mu.Unlock()

	o.stats.InFlight--
	if o.err == nil {
		o.err = o.save()
	}

	return o.err == nil
}

func (o *persistentOwner) expireRecovered() {
	if o.recovered != 0 && time.Since(o.reopened) >= o.maxReservation {
		o.stats.InFlight -= o.recovered
		o.recovered = 0
	}
}

// Stats includes cumulative counters and any slots held across restart.
func (b *PersistentBudget) Stats() RequestStats {
	o := b.owner
	o.mu.Lock()
	defer o.mu.Unlock()

	o.expireRecovered()

	return o.stats
}

// Err reports a sticky persistence failure. The owner refuses all further
// admissions after a failure. Close and reopen to reload committed state.
func (b *PersistentBudget) Err() error {
	o := b.owner
	o.mu.Lock()
	defer o.mu.Unlock()

	return o.err
}

// Close stops admission, drains bounded streams and releases ownership.
// It returns any persistence or close error. It is safe to call repeatedly.
func (b *PersistentBudget) Close() error {
	o := b.owner
	o.streams.Lock()
	defer o.streams.Unlock()

	o.mu.Lock()
	defer o.mu.Unlock()

	if o.dir != nil {
		o.expireRecovered()

		if o.err == nil {
			o.err = o.save()
		}

		o.err = errors.Join(o.err, o.root.Close(), o.dir.Close())
		o.dir = nil
	}

	return o.err
}
