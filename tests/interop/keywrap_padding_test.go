//go:build interop

package interop_test

import (
	"bytes"
	"encoding/hex"
	"errors"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/skarm/xmlsec/xmlenc"
)

func TestAESKeyWrapWithPaddingOpenSSL(t *testing.T) {
	selected(t, "portable")
	fixture := newInteropFixture(t)

	for _, bits := range []int{128, 192, 256} {
		for _, size := range []int{1, 8, 9, 16, 20, 32} {
			t.Run(strconv.Itoa(bits)+"/"+strconv.Itoa(size), func(t *testing.T) {
				checkPaddedKeyWrap(t, fixture, bits, size)
			})
		}
	}
}

func checkPaddedKeyWrap(t *testing.T, fixture *interopFixture, bits, size int) {
	t.Helper()

	const bitsPerByte = 8
	kek := bytes.Repeat([]byte{0x24}, bits/bitsPerByte)
	plain := bytes.Repeat([]byte{0x79}, size)
	plain[len(plain)-1] = 0

	wrapped, err := xmlenc.WrapAESKeyWithPadding(kek, plain)
	if err != nil {
		t.Fatal(err)
	}

	work := t.TempDir()
	plainFile := write(t, filepath.Join(work, "key.bin"), plain)
	goFile := write(t, filepath.Join(work, "wrapped-go.bin"), wrapped)
	cipher := "-id-aes" + strconv.Itoa(bits) + "-wrap-pad"
	hexKEK := hex.EncodeToString(kek)
	peer, _ := command(t, fixture, true, nil, "openssl", "enc", "-e", cipher, "-nosalt", "-K", hexKEK, "-in", plainFile)
	if !bytes.Equal(peer, wrapped) {
		t.Fatalf("wrap = %x; OpenSSL = %x", wrapped, peer)
	}

	key, err := xmlenc.UnwrapAESKeyWithPadding(kek, peer)
	if err != nil || !bytes.Equal(key, plain) {
		t.Fatal("Go rejected OpenSSL-wrapped key", err)
	}
	recovered, _ := command(t, fixture, true, nil, "openssl", "enc", "-d", cipher, "-nosalt", "-K", hexKEK, "-in", goFile)
	if !bytes.Equal(recovered, plain) {
		t.Fatal("OpenSSL returned incorrect key material")
	}

	wrongKEK := bytes.Clone(kek)
	wrongKEK[0] ^= 0x80
	command(t, fixture, false, nil, "openssl", "enc", "-d", cipher, "-nosalt", "-K", hex.EncodeToString(wrongKEK), "-in", goFile)
	if result, err := xmlenc.UnwrapAESKeyWithPadding(wrongKEK, peer); result != nil || !errors.Is(err, xmlenc.ErrDecrypt) {
		t.Fatalf("Go accepted a wrong key-encryption key: %x, %v", result, err)
	}

	wrapped[0] ^= 0x80
	badFile := write(t, filepath.Join(work, "damaged.bin"), wrapped)
	command(t, fixture, false, nil, "openssl", "enc", "-d", cipher, "-nosalt", "-K", hexKEK, "-in", badFile)
	if result, err := xmlenc.UnwrapAESKeyWithPadding(kek, wrapped); result != nil || !errors.Is(err, xmlenc.ErrDecrypt) {
		t.Fatalf("Go accepted changed wrapped key: %x, %v", result, err)
	}
}
