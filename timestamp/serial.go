package timestamp

import (
	"context"
	"errors"
	"io"
	"math/big"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
)

// ReserveSerialRange durably claims a range of 2^32 serials for one running
// issuer. Every replica, including a replacement after a restart, must claim
// its own range in the same pair of private directories. Do not copy running
// issuers or restore both directories to earlier snapshots. The filesystems
// must support atomic exclusive creation and durable directory sync.
//
// Stop all issuers before restoring a directory. Retain the other journal
// intact in its original role. Use ReconcileSerialJournals before another
// failover. Reservations in either directory are consumed forever,
// including reservations made before a failed sync or abandoned at shutdown.
// Roots remain caller-owned and can be closed after this function returns.
func ReserveSerialRange(ctx context.Context, primary, witness *os.Root) (func(context.Context) (*big.Int, error), error) {
	if err := checkSerialJournals(ctx, primary, witness); err != nil {
		return nil, err
	}

	return reserveRange(ctx, primary, witness)
}

func reserveRange(ctx context.Context, journals ...*os.Root) (func(context.Context) (*big.Int, error), error) {
nextEpoch:
	for epoch := uint64(1); epoch != 0; epoch++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		name := "tsa-range-" + strconv.FormatUint(epoch, 10)

		for _, journal := range journals {
			claimed, err := claimRange(journal, name)
			if err != nil {
				return nil, err
			}

			if !claimed {
				continue nextEpoch
			}
		}

		return newSerialRange(epoch), nil
	}

	return nil, ErrPolicy
}

func claimRange(root *os.Root, name string) (bool, error) {
	f, err := root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if errors.Is(err, os.ErrExist) {
		return false, nil
	}

	if err != nil {
		return false, err
	}

	if err := errors.Join(f.Sync(), f.Close()); err != nil {
		return false, err
	}

	dir, err := root.Open(".")
	if err != nil {
		return false, err
	}

	if err := errors.Join(dir.Sync(), dir.Close()); err != nil {
		return false, err
	}

	return true, nil
}

func newSerialRange(epoch uint64) func(context.Context) (*big.Int, error) {
	return serialRange(0, epoch)
}

// A remote generation occupies the high 64 bits. Local reservations
// always use generation zero, including ranges issued before migration.
func serialRange(generation, epoch uint64) func(context.Context) (*big.Int, error) {
	base := new(big.Int).SetUint64(generation)
	base.Lsh(base, 64).Or(base, new(big.Int).SetUint64(epoch))
	base.Lsh(base, 32)

	var offset atomic.Uint64

	return func(ctx context.Context) (*big.Int, error) {
		if ctx == nil {
			return nil, ErrPolicy
		}

		if err := ctx.Err(); err != nil {
			return nil, err
		}

		for {
			n := offset.Load()
			if n >= 1<<32 {
				return nil, ErrPolicy
			}

			if offset.CompareAndSwap(n, n+1) {
				return new(big.Int).Add(base, new(big.Int).SetUint64(n)), nil
			}
		}
	}
}

// ReconcileSerialJournals copies missing range markers in both directions.
// Stop all issuers first. Use dedicated private directories and retain one
// complete, trusted journal. A range present in either journal is permanently
// consumed, including incomplete reservations. No marker is removed or
// overwritten. Retry after an interruption before restarting any issuer.
//
// Two empty journals cannot recover an issuer. There is no way to detect
// the loss or rollback of the same reservation in both journals.
func ReconcileSerialJournals(ctx context.Context, primary, witness *os.Root) error {
	if err := checkSerialJournals(ctx, primary, witness); err != nil {
		return err
	}

	if _, err := mirrorSerialRanges(ctx, primary, witness); err != nil {
		return err
	}

	found, err := mirrorSerialRanges(ctx, witness, primary)
	if err != nil {
		return err
	}

	if !found {
		return ErrPolicy
	}

	return ctx.Err()
}

func checkSerialJournals(ctx context.Context, primary, witness *os.Root) error {
	if ctx == nil || primary == nil || witness == nil {
		return ErrPolicy
	}

	a, err := primary.Stat(".")
	if err != nil {
		return err
	}

	b, err := witness.Stat(".")
	if err != nil {
		return err
	}

	if os.SameFile(a, b) || a.Mode().Perm()&0o077 != 0 || b.Mode().Perm()&0o077 != 0 {
		return ErrPolicy
	}

	return ctx.Err()
}

func mirrorSerialRanges(ctx context.Context, from, to *os.Root) (bool, error) {
	dir, err := from.Open(".")
	if err != nil {
		return false, err
	}

	found, scanErr := copySerialMarkers(ctx, dir, from, to)

	return found, errors.Join(scanErr, dir.Close())
}

func copySerialMarkers(ctx context.Context, dir *os.File, from, to *os.Root) (bool, error) {
	found := false

	for {
		names, err := dir.Readdirnames(128)
		if errors.Is(err, io.EOF) {
			// A retry after a failed sync can encounter existing markers.
			// Both directories must be synchronized even in that case.
			return found, dir.Sync()
		}

		if err != nil {
			return false, err
		}

		for _, name := range names {
			if err := ctx.Err(); err != nil {
				return false, err
			}

			if err := checkRangeMarker(from, name); err != nil {
				return false, err
			}

			if _, err := claimRange(to, name); err != nil {
				return false, err
			}

			found = true
		}
	}
}

func checkRangeMarker(root *os.Root, name string) error {
	suffix, ok := strings.CutPrefix(name, "tsa-range-")

	n, err := strconv.ParseUint(suffix, 10, 64)
	if !ok || err != nil || n == 0 || suffix != strconv.FormatUint(n, 10) {
		return ErrPolicy
	}

	info, err := root.Lstat(name)
	if err != nil {
		return err
	}

	if !info.Mode().IsRegular() || info.Size() != 0 || info.Mode().Perm()&0o077 != 0 {
		return ErrPolicy
	}

	return nil
}
