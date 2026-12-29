package timestamp

import (
	"context"
	"encoding/hex"
	"errors"
	"io"
	"math/big"
	"os"
	"time"

	"github.com/skarm/xmlsec/internal/dirlock"
)

// AnchoredSerialStore reserves ranges in an independent append-only journal
// before publishing them in a LocalSerialStore. Keep Anchor on separately
// protected storage and pin a unique, stable nonzero ID for this issuer.
// Both private directories must support the LocalSerialStore operations.
// The caller owns both roots. Never roll back or recreate the anchor.
type AnchoredSerialStore struct {
	Root, Anchor *os.Root
	ID           [32]byte
}

// Bind upgrades a complete initialized local store. Stop standalone writers
// first. Use an empty Anchor. Retry interrupted binding with the same roots
// and ID. Completed binding disables ordinary LocalSerialStore operations.
func (s AnchoredSerialStore) Bind(ctx context.Context) error {
	_, err := s.update(ctx, true, false)
	return err
}

// Reserve reconciles the complete history and commits a new range on both
// stores before returning it. Missing local journals are recreated.
func (s AnchoredSerialStore) Reserve(ctx context.Context) (func(context.Context) (*big.Int, error), error) {
	return s.update(ctx, false, true)
}

// Reconcile restores the union of the pinned anchor and local history.
// After complete local loss, supply a fresh private Root and the original
// Anchor and ID. Never initialize a new anchor as a recovery measure.
func (s AnchoredSerialStore) Reconcile(ctx context.Context) error {
	_, err := s.update(ctx, false, false)
	return err
}

// Maintain reconciles immediately and periodically until failure or cancellation.
func (s AnchoredSerialStore) Maintain(ctx context.Context, interval time.Duration) error {
	return maintainSerial(ctx, interval, s.Reconcile)
}

func (s AnchoredSerialStore) update(ctx context.Context, bind, reserve bool) (func(context.Context) (*big.Int, error), error) {
	if s.ID == [32]byte{} {
		return nil, ErrPolicy
	}

	if err := checkSerialJournals(ctx, s.Root, s.Anchor); err != nil {
		return nil, err
	}

	local := LocalSerialStore{Root: s.Root}
	remote := LocalSerialStore{Root: s.Anchor}

	var next func(context.Context) (*big.Int, error)
	// Lock the independent journal first. It serializes recovery even when
	// multiple processes use different local directories.
	err := remote.locked(ctx, func() error {
		err := local.locked(ctx, func() error {
			var err error

			next, err = s.updateLocked(ctx, local, remote, bind, reserve)

			return err
		})
		if err != nil {
			return err
		}

		if bind {
			_, err = claimRange(s.Anchor, "ready")
		}

		return err
	})
	if err != nil {
		return nil, err
	}

	return next, nil
}

// The anchor and local directory locks must be held in that order.
func (s AnchoredSerialStore) updateLocked(ctx context.Context, local, remote LocalSerialStore, bind, reserve bool) (next func(context.Context) (*big.Int, error), err error) {
	// Validate the existing ledger before creating either binding marker.
	var ledger *os.Root
	if bind {
		ledger, err = local.journal("ledger", false)
		if err != nil {
			return nil, err
		}
		defer func() { err = errors.Join(err, ledger.Close()) }()
	}

	anchor, err := s.openAnchor(remote, bind)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, anchor.Close()) }()

	if err := s.markHistory(anchor); err != nil {
		return nil, err
	}

	if err := s.pinLocal(local, bind, reserve); err != nil {
		return nil, err
	}

	if !bind {
		ledger, err = local.journal("ledger", true)
		if err != nil {
			return nil, err
		}
		defer func() { err = errors.Join(err, ledger.Close()) }()
	}

	next, err = local.synchronize(ctx, ledger, anchor, reserve)
	if err != nil {
		return nil, err
	}

	return next, s.markHistory(anchor)
}

// A missing ready marker cannot turn an ordinary reopen into initialization.
// The directory name binds an external issuer ID without relying on local state.
func (s AnchoredSerialStore) openAnchor(remote LocalSerialStore, bind bool) (*os.Root, error) {
	name := "ranges-" + hex.EncodeToString(s.ID[:])

	entries, err := serialEntries(s.Anchor)
	if err != nil {
		return nil, err
	}

	if bind {
		if len(entries) == 0 {
			if _, err := s.Root.Lstat("anchored"); !errors.Is(err, os.ErrNotExist) {
				return nil, ErrPolicy
			}
		}
	}

	for _, entry := range entries {
		switch entry {
		case name:
		case "issued":
			if err := checkSerialFlag(s.Anchor, entry); err != nil {
				return nil, err
			}
		case "ready":
			if bind {
				return nil, ErrPolicy
			}
		default:
			return nil, ErrPolicy
		}
	}

	if !bind {
		if err := checkSerialFlag(s.Anchor, "ready"); err != nil {
			return nil, err
		}
	}

	return remote.journal(name, bind && len(entries) == 0)
}

func (s AnchoredSerialStore) pinLocal(local LocalSerialStore, bind, reserve bool) (err error) {
	name := hex.EncodeToString(s.ID[:])
	if !bind && !reserve {
		if _, e := s.Root.Lstat("anchored"); errors.Is(e, os.ErrNotExist) {
			entries, e := serialEntries(s.Root)
			if e != nil || len(entries) != 0 {
				return ErrPolicy
			}
		}
	}

	pin, err := local.journal("anchored", !reserve)
	if err != nil {
		return err
	}

	defer func() { err = errors.Join(err, pin.Close()) }()

	entries, err := serialEntries(pin)
	if err != nil {
		return err
	}

	if len(entries) == 0 && !reserve {
		_, err = claimRange(pin, name)
		return err
	}

	if len(entries) != 1 || entries[0] != name {
		return ErrPolicy
	}

	return checkSerialFlag(pin, name)
}

func checkSerialFlag(root *os.Root, name string) error {
	info, err := root.Lstat(name)
	if err != nil {
		return err
	}

	if !info.Mode().IsRegular() || !dirlock.Private(info, 0o600) || info.Size() != 0 {
		return ErrPolicy
	}

	return nil
}

// Read one more entry than the maximum allowed in an anchor directory.
func serialEntries(root *os.Root) ([]string, error) {
	dir, err := root.Open(".")
	if err != nil {
		return nil, err
	}

	names, err := dir.Readdirnames(4)
	if errors.Is(err, io.EOF) {
		err = nil
	}

	return names, errors.Join(err, dir.Close())
}

// Keep a used anchor distinguishable from a newly bound empty issuer.
func (s AnchoredSerialStore) markHistory(anchor *os.Root) error {
	entries, err := serialEntries(anchor)
	if err != nil {
		return err
	}

	if len(entries) == 0 {
		if _, err := s.Anchor.Lstat("issued"); !errors.Is(err, os.ErrNotExist) {
			return ErrPolicy
		}

		return nil
	}

	_, err = claimRange(s.Anchor, "issued")

	return err
}
