//go:build interop

package interop_test

import (
	"bytes"
	"context"
	"crypto/rsa"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/skarm/xmlsec/keys/keystore"
	"github.com/skarm/xmlsec/xmlenc"
)

func TestStoredKeyOpenSSL(t *testing.T) {
	selected(t, "portable")
	if runtime.GOOS == "windows" {
		t.Skip("requires directory sync and POSIX modes")
	}
	f := newInteropFixture(t)
	key := generateKey(t, f.work, nameECDSASHA256)
	d := t.TempDir()
	if err := os.Chmod(d, 0o700); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(d)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	var pass []byte
	id, err := keystore.Store(t.Context(), root, key.signer, func(_ context.Context, _ keystore.ID, secret []byte) error {
		pass = append(bytes.Clone(secret), '\n')
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer clear(pass)
	args := []string{"pkey", "-inform", "DER", "-in", filepath.Join(d, id.Name()), "-passin", "stdin", "-pubout", "-outform", "DER"}
	pub, _ := command(t, f, true, pass, "openssl", args...)
	if !bytes.Equal(pub, key.cert.RawSubjectPublicKeyInfo) {
		t.Fatal("different public key")
	}
	command(t, f, false, []byte("incorrect\n"), "openssl", args...)
}

func TestScheduledXMLSec(t *testing.T) {
	selected(t, "xmlsec")
	f := newInteropFixture(t)
	dir := t.TempDir()
	key := generateKey(t, dir, nameRSASHA256)
	suite := encryptionSuite{fixture: f, dir: dir, key: key}
	scenario := suite.prepare(t, encryptionRecipe{mode: nameRSA, bits: 256, hash: "256"}, false)
	suite.exchange(t, scenario)
	raw := read(t, scenario.theirs)
	recipient, err := xmlenc.NewScheduledRecipient(key.signer.(*rsa.PrivateKey), time.Second, 1)
	if err != nil {
		t.Fatal(err)
	}
	data, err := recipient.DecryptBytes(t.Context(), xmlDoc(t, raw))
	if err != nil || !bytes.Equal(data, scenario.plain) {
		t.Fatal("xmlsec1 input", err)
	}
	data, err = recipient.DecryptBytes(t.Context(), xmlDoc(t, corruptCipher(t, raw)))
	if !errors.Is(err, xmlenc.ErrDecrypt) || data != nil {
		t.Fatal("invalid tag", err)
	}
}
