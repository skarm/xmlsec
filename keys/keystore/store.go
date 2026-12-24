// Package keystore stores encrypted PKCS#8 versions in an application-owned,
// private POSIX directory. Keep both the returned ciphertext digest and the
// generated password in a separate trusted store. A directory listing is not
// a trusted source of digests. The directory must have no other writers.
package keystore

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"

	"github.com/skarm/xmlsec/keys"
)

// ID is the digest of the complete encrypted DER file.
type ID [sha256.Size]byte

// Name returns the version's filename relative to the supplied root.
func (id ID) Name() string { return hex.EncodeToString(id[:]) + ".p8" }

func check(ctx context.Context, root *os.Root) error {
	if ctx == nil || root == nil {
		return keys.ErrPolicy
	}

	if err := ctx.Err(); err != nil {
		return err
	}

	d, err := root.Stat(".")
	if err != nil {
		return err
	}

	if d.Mode().Perm() != 0o700 {
		return keys.ErrPolicy
	}

	return nil
}

// Store generates a new 256-bit password, encrypts the key with the strict
// AES-256 PBES2 export profile, syncs a new owner-only file and then calls
// remember. The callback must durably retain the ID and a copy of the ASCII
// password outside this directory. The supplied bytes are cleared on return.
// Interrupted operations may leave unreferenced encrypted files. Existing
// versions are never overwritten, even on a failed rotation.
func Store(ctx context.Context, root *os.Root, key crypto.Signer, remember func(context.Context, ID, []byte) error) (ID, error) {
	if err := check(ctx, root); err != nil {
		return ID{}, err
	}

	if remember == nil {
		return ID{}, keys.ErrPolicy
	}

	var secret [32]byte
	defer clear(secret[:])

	if _, err := rand.Read(secret[:]); err != nil {
		return ID{}, err
	}

	password := hex.AppendEncode(nil, secret[:])
	defer clear(password)

	data, err := keys.MarshalEncryptedPrivate(ctx, key, password, keys.EncryptionOptions{}, keys.Limits{})
	if err != nil {
		return ID{}, err
	}

	id := ID(sha256.Sum256(data))
	if err := publish(root, id, data); err != nil {
		return ID{}, err
	}

	if err := ctx.Err(); err != nil {
		return ID{}, err
	}

	if err := remember(ctx, id, password); err != nil {
		return ID{}, err
	}

	return id, nil
}

func publish(root *os.Root, id ID, data []byte) error {
	f, err := root.OpenFile(id.Name(), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}

	_, writeErr := f.Write(data)
	if err := errors.Join(writeErr, f.Sync(), f.Close()); err != nil {
		return err
	}

	dir, err := root.Open(".")
	if err != nil {
		return err
	}

	return errors.Join(dir.Sync(), dir.Close())
}

// Load authenticates the encrypted bytes against a separately retained ID
// before parsing or decrypting. The caller owns and clears the password.
func Load(ctx context.Context, root *os.Root, id ID, password []byte) (crypto.Signer, error) {
	if err := check(ctx, root); err != nil {
		return nil, err
	}

	if len(password) != 64 {
		return nil, keys.ErrPolicy
	}

	info, err := root.Lstat(id.Name())
	if err != nil {
		return nil, err
	}

	if !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
		return nil, keys.ErrPolicy
	}

	f, err := root.Open(id.Name())
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	opened, err := f.Stat()
	if err != nil {
		return nil, err
	}

	if !os.SameFile(info, opened) || opened.Mode().Perm() != 0o600 {
		return nil, keys.ErrPolicy
	}

	limit := keys.DefaultLimits().MaxContainerBytes

	data, err := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	if err != nil {
		return nil, err
	}

	if len(data) > limit || sha256.Sum256(data) != id {
		return nil, keys.ErrPolicy
	}

	return keys.ParseEncryptedPrivate(ctx, data, password, keys.Limits{})
}
