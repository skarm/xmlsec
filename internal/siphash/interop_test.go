//go:build interop

package siphash_test

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"os/exec"
	"slices"
	"testing"

	"github.com/skarm/xmlsec/internal/siphash"
)

func TestStreamOpenSSL(t *testing.T) {
	key := []byte("0123456789abcdef")
	h := siphash.New(key)
	input := bytes.Repeat([]byte{1, 2, 3, 4, 5}, 220000)
	for _, n := range []int{0, 1, 7, 8, 9, 63, 64, 65, 255, 256, 257, 4096, len(input)} {
		cmd := exec.CommandContext(t.Context(), "openssl", "mac", "-binary", "-macopt", "hexkey:"+hex.EncodeToString(key), "-macopt", "size:8", "SIPHASH")
		cmd.Stdin = bytes.NewReader(input[:n])
		want, err := cmd.Output()
		if err != nil {
			t.Fatal(err)
		}
		h.Reset()
		for chunk := range slices.Chunk(input[:n], 13) {
			h.Write(chunk)
		}
		if got := h.Sum(nil); !bytes.Equal(got, want) {
			t.Fatalf("stream length %d: %x vs %x", n, got, want)
		}
		tag := siphash.Hash(binary.LittleEndian.Uint64(key), binary.LittleEndian.Uint64(key[8:]), input[:n])
		if got := binary.LittleEndian.AppendUint64(nil, tag); !bytes.Equal(got, want) {
			t.Fatalf("Hash length %d: %x vs %x", n, got, want)
		}
	}
}
