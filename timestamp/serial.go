package timestamp

import (
	"context"
	"errors"
	"math/big"
	"os"
	"strconv"
	"sync/atomic"
)

// ReserveSerialRange durably claims a range of 2^32 serials for one running
// issuer. Every replica, including a replacement after a restart, must claim
// its own range in the same pair of private directories. Do not copy running
// issuers or restore both directories to earlier snapshots. The filesystems
// must support atomic exclusive creation and durable directory sync.
//
// Stop all issuers before restoring a directory. Retain the other journal
// intact in its original role. Restore the full contents of the surviving
// journal to the other before another failover. Existing reservations in either directory are consumed forever,
// including reservations made before a failed sync or abandoned at shutdown.
// Roots remain caller-owned and can be closed after this function returns.
func ReserveSerialRange(ctx context.Context, primary, witness *os.Root) (func(context.Context) (*big.Int, error), error) {
	if ctx == nil || primary == nil || witness == nil {
		return nil, ErrPolicy
	}

	a, err := primary.Stat(".")
	if err != nil {
		return nil, err
	}

	b, err := witness.Stat(".")
	if err != nil {
		return nil, err
	}

	if os.SameFile(a, b) || a.Mode().Perm()&0o077 != 0 || b.Mode().Perm()&0o077 != 0 {
		return nil, ErrPolicy
	}

	for epoch := uint64(1); epoch != 0; epoch++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		name := "tsa-range-" + strconv.FormatUint(epoch, 10)

		first, err := claimRange(primary, name)
		if err != nil {
			return nil, err
		}

		if !first {
			continue
		}

		second, err := claimRange(witness, name)
		if err != nil {
			return nil, err
		}

		if second {
			return newSerialRange(epoch), nil
		}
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
	const shift = 32

	base := new(big.Int).Lsh(new(big.Int).SetUint64(epoch), shift)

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
			if n >= 1<<shift {
				return nil, ErrPolicy
			}

			if offset.CompareAndSwap(n, n+1) {
				return new(big.Int).Add(base, new(big.Int).SetUint64(n)), nil
			}
		}
	}
}
