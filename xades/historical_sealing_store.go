package xades

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"os"
	"time"

	"github.com/skarm/xmlsec/internal/dirlock"
)

// ErrSealingStore indicates a missing, invalid or mismatched journal.
var ErrSealingStore = errors.New("invalid sealing renewal store")

// ErrSealingPending requires reconciliation of an unfinished renewal.
var ErrSealingPending = errors.New("unresolved sealing renewal")

// SealingRenewalStore coordinates one archive on a local Linux or Darwin
// filesystem. Use a dedicated, stable, private directory (0700) and pin a
// unique nonzero ID outside it. Protect both against rollback. The caller
// owns Root. Callbacks run under the directory lock and must not reenter it.
type SealingRenewalStore struct {
	Root *os.Root
	ID   [32]byte
}

const (
	sealingState    = "sealing-v1"
	sealingTemp     = "sealing.tmp"
	maxSealingState = 64 << 20
)

// Initialize creates a new journal in an empty directory exactly once.
// Never initialize a replacement for a lost journal without reconciliation.
func (s *SealingRenewalStore) Initialize(ctx context.Context) error {
	return s.locked(ctx, true, func(j *sealingJournal) error {
		names, err := j.dir.Readdirnames(1)
		if len(names) != 0 || !errors.Is(err, io.EOF) {
			return errors.Join(ErrSealingStore, err)
		}

		j.state.ID = s.ID

		return j.save()
	})
}

func (s *SealingRenewalStore) locked(ctx context.Context, create bool, run func(*sealingJournal) error) error {
	if s == nil || s.Root == nil || s.ID == [32]byte{} || ctx == nil {
		return ErrSealingStore
	}

	dir, err := s.Root.Open(".")
	if err != nil {
		return err
	}
	defer func() { _ = dir.Close() }()

	if err := lockSealingDirectory(ctx, dir); err != nil {
		return err
	}

	j := &sealingJournal{store: s, dir: dir}
	if !create {
		if err := j.load(); err != nil {
			return errors.Join(ErrSealingStore, err)
		}
	}

	return run(j)
}

func lockSealingDirectory(ctx context.Context, dir *os.File) error {
	info, err := dir.Stat()
	if err != nil || !info.IsDir() || !dirlock.Private(info, 0o700) {
		return errors.Join(ErrSealingStore, err)
	}

	for {
		if err := ctx.Err(); err != nil {
			return err
		}

		if err := dirlock.TryAcquire(dir); !errors.Is(err, dirlock.ErrBusy) {
			return err
		}

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(10 * time.Millisecond):
		}
	}
}

func (j *sealingJournal) load() error {
	root := j.store.Root

	info, err := root.Lstat(sealingState)
	if err != nil {
		return err
	}

	if !info.Mode().IsRegular() || !dirlock.Private(info, 0o600) || info.Size() > maxSealingState {
		return ErrSealingStore
	}

	file, err := root.Open(sealingState)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()

	data, err := io.ReadAll(io.LimitReader(file, maxSealingState+1))
	if err != nil || int64(len(data)) != info.Size() || len(data) <= sha256.Size {
		return errors.Join(ErrSealingStore, err)
	}

	body := data[sha256.Size:]

	j.checksum = sha256.Sum256(body)
	if !bytes.Equal(data[:sha256.Size], j.checksum[:]) {
		return ErrSealingStore
	}

	if err := json.Unmarshal(body, &j.state); err != nil || j.state.ID != j.store.ID {
		return errors.Join(ErrSealingStore, err)
	}

	// A crash before rename leaves only an unpublished temporary file.
	temp, err := root.Lstat(sealingTemp)
	if errors.Is(err, os.ErrNotExist) {
		return j.dir.Sync()
	}

	if err != nil || !temp.Mode().IsRegular() || !dirlock.Private(temp, 0o600) {
		return errors.Join(ErrSealingStore, err)
	}

	if err := root.Remove(sealingTemp); err != nil {
		return err
	}

	return j.dir.Sync()
}

func (j *sealingJournal) save() error {
	body, err := json.Marshal(j.state)
	if err != nil || len(body) > maxSealingState-sha256.Size {
		return errors.Join(ErrSealingStore, err)
	}

	root := j.store.Root

	file, err := root.OpenFile(sealingTemp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}

	checksum := sha256.Sum256(body)
	if _, err = file.Write(append(checksum[:], body...)); err == nil {
		err = file.Sync()
	}

	if err = errors.Join(err, file.Close()); err != nil {
		return err
	}

	if err := root.Rename(sealingTemp, sealingState); err != nil {
		return err
	}

	return j.dir.Sync()
}
