package keystore_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"runtime"
	"testing"

	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/keys"
	"github.com/skarm/xmlsec/keys/keystore"
)

func TestKeyCustody(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("requires POSIX modes")
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	key := testcert.Key(t)
	var saved, borrowed []byte
	var pinned keystore.ID
	id, err := keystore.Store(t.Context(), root, key, func(_ context.Context, id keystore.ID, pw []byte) error {
		pinned, saved, borrowed = id, bytes.Clone(pw), pw
		return nil
	})
	if err != nil || pinned != id || len(saved) != 64 || !bytes.Equal(borrowed, make([]byte, 64)) {
		t.Fatal(err)
	}
	defer clear(saved)
	_, err = keystore.Store(t.Context(), root, key, func(_ context.Context, next keystore.ID, pw []byte) error {
		if next == id || bytes.Equal(saved, pw) {
			t.Fatal("version or password reused")
		}
		return io.ErrClosedPipe
	})
	if !errors.Is(err, io.ErrClosedPipe) {
		t.Fatal(err)
	}
	loaded, err := keystore.Load(t.Context(), root, id, saved)
	if err != nil || !key.PublicKey.Equal(loaded.Public()) {
		t.Fatal(err)
	}
	private, err := key.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(private)
	raw, err := root.ReadFile(id.Name())
	if err != nil || bytes.Contains(raw, saved) || bytes.Contains(raw, private) {
		t.Fatal("private data on disk", err)
	}
	reject := func() {
		t.Helper()
		if k, e := keystore.Load(t.Context(), root, id, saved); !errors.Is(e, keys.ErrPolicy) || k != nil {
			t.Fatal("untrusted version", e)
		}
	}
	if err := root.Chmod(id.Name(), 0o640); err != nil {
		t.Fatal(err)
	}
	reject()
	if err := root.Chmod(id.Name(), 0o600); err != nil {
		t.Fatal(err)
	}
	raw[0] ^= 1
	if err := root.WriteFile(id.Name(), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	reject()
	if err := root.Rename(id.Name(), "other"); err != nil {
		t.Fatal(err)
	}
	if err := root.Symlink("other", id.Name()); err != nil {
		t.Fatal(err)
	}
	reject()
	if err := os.Chmod(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	if _, err := keystore.Store(t.Context(), root, key, nil); !errors.Is(err, keys.ErrPolicy) {
		t.Fatal(err)
	}
}
