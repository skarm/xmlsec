package ocsphttp

import (
	"errors"
	"io"
	"os"
	"time"

	"github.com/skarm/xmlsec/internal/dirlock"
	"github.com/skarm/xmlsec/pki"
)

// AnchoredBudgetStore synchronously checkpoints each decision to Anchor
// before Working. Configure private directories on different local volumes.
// Pin a unique nonzero ID per budget. Never replace or roll back Anchor.
// All candidate owners must use the same Anchor.
type AnchoredBudgetStore struct {
	Working, Anchor string
	ID              [32]byte
}

const (
	witnessName   = "witness.v1"
	secondaryName = "secondary.v1"
	anchorName    = "anchor.v1"
	mirrorName    = "mirror.v1"
)

// Create provisions a new budget once. Both directories must be empty.
func (s AnchoredBudgetStore) Create(limits RequestLimits, reservation time.Duration) (*PersistentBudget, error) {
	return s.open("", limits, reservation, true)
}

// Open locks Anchor first, recovers its committed state and refreshes the
// working copy. A fresh empty Working directory is allowed after disk loss.
// A missing or corrupt anchor is fatal even if a working copy survives.
func (s AnchoredBudgetStore) Open(limits RequestLimits, reservation time.Duration) (*PersistentBudget, error) {
	return s.open("", limits, reservation, false)
}

// CreateWitnessed provisions three empty private directories for one budget.
// The witness is authoritative and must be kept on independent, protected
// storage. This format cannot be opened as an ordinary two-directory budget.
func (s AnchoredBudgetStore) CreateWitnessed(witness string, limits RequestLimits, reservation time.Duration) (*PersistentBudget, error) {
	if witness == "" {
		return nil, pki.ErrPolicy
	}

	return s.open(witness, limits, reservation, true)
}

// OpenWitnessed restores both Working and Anchor from the original witness.
// Replace lost copies with empty directories. Never initialize on open failure.
func (s AnchoredBudgetStore) OpenWitnessed(witness string, limits RequestLimits, reservation time.Duration) (*PersistentBudget, error) {
	if witness == "" {
		return nil, pki.ErrPolicy
	}

	return s.open(witness, limits, reservation, false)
}

func (s AnchoredBudgetStore) open(witness string, limits RequestLimits, reservation time.Duration, create bool) (*PersistentBudget, error) {
	if s.ID == [32]byte{} || s.Working == "" || s.Anchor == "" {
		return nil, pki.ErrPolicy
	}

	b, err := NewRequestBudget(limits)
	if err != nil || limits.Now != nil || reservation <= 0 {
		return nil, pki.ErrPolicy
	}

	b.maxReservation = reservation

	o := &persistentOwner{RequestBudget: b, id: s.ID}
	if witness != "" {
		o.witness, err = lockBudgetDirectory(witness, create)
		if err != nil {
			return nil, err
		}
	}

	o.anchor, err = lockBudgetDirectory(s.Anchor, create)
	if err == nil {
		o.budgetDirectory, err = lockBudgetDirectory(s.Working, create)
	}

	if err != nil {
		return nil, errors.Join(err, o.closeCopies())
	}

	if !create {
		err = o.recoverAnchor()
	}

	if err == nil {
		err = o.save()
	}

	if err != nil {
		return nil, errors.Join(err, o.closeCopies())
	}

	return &PersistentBudget{owner: o}, nil
}

func (o *persistentOwner) recoverAnchor() error {
	source, name := o.anchor, anchorName
	if o.witness != nil {
		source, name = o.witness, witnessName
	}

	if err := source.checkFiles(name); err != nil {
		return err
	}

	if err := o.restore(source, name); err != nil {
		return err
	}

	if o.witness != nil {
		if err := o.checkCopy(o.anchor, secondaryName); err != nil {
			return err
		}
	}

	return o.checkCopy(o.budgetDirectory, mirrorName)
}

func (o *persistentOwner) checkCopy(dir *budgetDirectory, name string) error {
	if err := dir.checkFiles(name); err != nil {
		return err
	}
	// A complete mirror must belong to this budget. Use a fresh directory
	// to replace a damaged copy. Its counters never override the anchor.
	if _, err := dir.root.Lstat(name); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}

	check := persistentOwner{RequestBudget: &RequestBudget{limits: o.limits, maxReservation: o.maxReservation}, id: o.id}
	if err := check.restore(dir, name); err != nil {
		return err
	}

	if check.stats.Accepted > o.stats.Accepted || check.stats.RateLimited > o.stats.RateLimited || check.stats.Busy > o.stats.Busy {
		return pki.ErrPolicy
	}

	return nil
}

func (o *persistentOwner) closeCopies() error {
	var err error

	for _, d := range []*budgetDirectory{o.budgetDirectory, o.anchor, o.witness} {
		if d != nil {
			err = errors.Join(err, d.close())
		}
	}

	return err
}

type budgetDirectory struct {
	root *os.Root
	dir  *os.File
}

func (d *budgetDirectory) close() error {
	return errors.Join(d.root.Close(), d.dir.Close())
}

func (d *budgetDirectory) checkFiles(name string) error {
	names, err := d.dir.Readdirnames(3)
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}

	for _, n := range names {
		if n != name && n != name+".tmp" {
			return pki.ErrPolicy
		}
	}

	return nil
}

func lockBudgetDirectory(path string, create bool) (*budgetDirectory, error) {
	root, err := os.OpenRoot(path)
	if err != nil {
		return nil, err
	}

	dir, err := root.Open(".")
	if err != nil {
		_ = root.Close()
		return nil, err
	}

	d := &budgetDirectory{root: root, dir: dir}
	if err = d.initialize(path, create); err != nil {
		_ = d.close()
		return nil, err
	}

	return d, nil
}

func (d *budgetDirectory) initialize(path string, create bool) error {
	if err := dirlock.TryAcquire(d.dir); err != nil {
		return err
	}

	info, err := os.Lstat(path)
	if err != nil {
		return err
	}

	locked, err := d.dir.Stat()
	if err != nil {
		return err
	}

	if !info.IsDir() || !os.SameFile(info, locked) || !dirlock.Private(locked, 0o700) {
		return pki.ErrPolicy
	}

	if create {
		if _, err := d.dir.Readdirnames(1); !errors.Is(err, io.EOF) {
			if err == nil {
				return os.ErrExist
			}

			return err
		}
	}

	return nil
}
