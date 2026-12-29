package timestamp

import (
	"context"
	"errors"
	"math/big"
	"os"
	"time"

	"github.com/skarm/xmlsec/internal/dirlock"
)

// LocalSerialStore manages two replaceable journals (primary and witness)
// and an append-only ledger in one stable, private directory. All processes
// must use the same Root, on a local Linux or Darwin filesystem supporting
// flock, exclusive creation, atomic rename and durable directory sync.
// The caller owns Root. Never replace Root, roll back the ledger, or use
// standalone writers on managed journals. Cooperating processes reopen both
// journals under the directory lock for each operation.
type LocalSerialStore struct {
	Root *os.Root
}

// Initialize prepares a new store with two nil arguments. To migrate an
// existing issuer, pass its two original journals, at least one complete.
// Stop standalone reservations and repairs before importing. Previously
// reserved ranges remain usable. Retry an interrupted import with the same
// sources. An existing ledger is never reset.
func (s LocalSerialStore) Initialize(ctx context.Context, primary, witness *os.Root) error {
	return s.locked(ctx, func() (err error) {
		for _, name := range []string{"ledger", "issued", "anchored"} {
			if _, err := s.Root.Lstat(name); err == nil {
				return ErrPolicy
			} else if !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}

		staging, err := s.journal("staging", true)
		if err != nil {
			return err
		}
		defer func() { err = errors.Join(err, staging.Close()) }()

		if primary != nil || witness != nil {
			if err := importJournals(ctx, staging, primary, witness); err != nil {
				return err
			}
		}

		if _, err := s.synchronize(ctx, staging, nil, false); err != nil {
			return err
		}
		// Publish only after the entire import and both mirrors are durable.
		if err := s.Root.Rename("staging", "ledger"); err != nil {
			return err
		}

		if primary != nil {
			_, err = claimRange(s.Root, "issued")
		}

		return err
	})
}

func importJournals(ctx context.Context, staging, primary, witness *os.Root) error {
	if err := checkSerialJournals(ctx, primary, witness); err != nil {
		return err
	}

	a, err := mirrorSerialRanges(ctx, primary, staging)
	if err != nil {
		return err
	}

	b, err := mirrorSerialRanges(ctx, witness, staging)
	if err != nil {
		return err
	}

	if !a && !b {
		return ErrPolicy
	}

	return nil
}

// Reserve repairs missing journals and reserves a fresh range for
// TSAConfig.NextSerial. The returned function needs no locks or disk access
// and remains valid after Root closes. Never clone a process using a range.
func (s LocalSerialStore) Reserve(ctx context.Context) (func(context.Context) (*big.Int, error), error) {
	return s.update(ctx, true)
}

// Reconcile rebuilds missing journals and copies the union of all reservations
// without interrupting issuance. Run it periodically to heal idle replicas.
func (s LocalSerialStore) Reconcile(ctx context.Context) error {
	_, err := s.update(ctx, false)
	return err
}

func (s LocalSerialStore) update(ctx context.Context, reserve bool) (func(context.Context) (*big.Int, error), error) {
	var next func(context.Context) (*big.Int, error)

	err := s.locked(ctx, func() (err error) {
		if _, err := s.Root.Lstat("anchored"); err == nil {
			return ErrPolicy
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}

		ledger, err := s.journal("ledger", false)
		if err != nil {
			return err
		}
		defer func() { err = errors.Join(err, ledger.Close()) }()

		next, err = s.synchronize(ctx, ledger, nil, reserve)

		return err
	})
	if err != nil {
		return nil, err
	}

	return next, nil
}

// Maintain periodically reconciles the journals, starting immediately.
// It returns on cancellation or the first failure so the caller can report
// storage faults and restart maintenance once the fault clears.
func (s LocalSerialStore) Maintain(ctx context.Context, interval time.Duration) error {
	return maintainSerial(ctx, interval, s.Reconcile)
}

func maintainSerial(ctx context.Context, interval time.Duration, reconcile func(context.Context) error) error {
	if interval <= 0 {
		return ErrPolicy
	}

	for {
		if err := reconcile(ctx); err != nil {
			return err
		}

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(interval):
		}
	}
}

func (s LocalSerialStore) locked(ctx context.Context, operation func() error) (err error) {
	if ctx == nil || s.Root == nil {
		return ErrPolicy
	}

	dir, err := s.Root.Open(".")
	if err != nil {
		return err
	}

	defer func() { err = errors.Join(err, dir.Close()) }()

	for {
		if err := ctx.Err(); err != nil {
			return err
		}

		err := dirlock.TryAcquire(dir)
		if err == nil {
			break
		}

		if !errors.Is(err, dirlock.ErrBusy) {
			return err
		}

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(5 * time.Millisecond):
		}
	}

	info, err := dir.Stat()
	if err != nil {
		return err
	}

	if !dirlock.Private(info, 0o700) {
		return ErrPolicy
	}

	if err := operation(); err != nil {
		return err
	}

	return errors.Join(dir.Sync(), ctx.Err())
}

func (s LocalSerialStore) journal(name string, create bool) (*os.Root, error) {
	if create {
		if err := s.Root.Mkdir(name, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
			return nil, err
		}
	}

	info, err := s.Root.Lstat(name)
	if err != nil {
		return nil, err
	}

	if !info.IsDir() || !dirlock.Private(info, 0o700) {
		return nil, ErrPolicy
	}

	return s.Root.OpenRoot(name)
}

func (s LocalSerialStore) synchronize(ctx context.Context, ledger, anchor *os.Root, reserve bool) (next func(context.Context) (*big.Int, error), err error) {
	primary, err := s.journal("primary", true)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, primary.Close()) }()

	witness, err := s.journal("witness", true)
	if err != nil {
		return nil, err
	}

	defer func() { err = errors.Join(err, witness.Close()) }()

	if err := checkSerialJournals(ctx, primary, witness); err != nil {
		return nil, err
	}

	replicas := []*os.Root{primary, witness}
	if anchor != nil {
		replicas = append(replicas, anchor)
	}

	for _, replica := range replicas {
		if err := checkSerialJournals(ctx, ledger, replica); err != nil {
			return nil, err
		}

		if _, err := mirrorSerialRanges(ctx, replica, ledger); err != nil {
			return nil, err
		}
	}

	var found bool
	for _, replica := range replicas {
		found, err = mirrorSerialRanges(ctx, ledger, replica)
		if err != nil {
			return nil, err
		}
	}
	// A previously used store must never look like a fresh installation.
	if flag, err := s.Root.Lstat("issued"); err == nil {
		if !found || !flag.Mode().IsRegular() || flag.Size() != 0 || !dirlock.Private(flag, 0o600) {
			return nil, ErrPolicy
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}

	if reserve {
		// The first durable claim consumes the range even if local
		// publication is interrupted or the local volume is lost.
		journals := []*os.Root{ledger, primary, witness}
		if anchor != nil {
			journals = []*os.Root{anchor, ledger, primary, witness}
		}

		next, err := reserveRange(ctx, journals...)
		if err != nil {
			return nil, err
		}

		_, err = claimRange(s.Root, "issued")

		return next, err
	}

	return nil, ctx.Err()
}
