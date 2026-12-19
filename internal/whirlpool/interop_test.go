//go:build interop

package whirlpool_test

import (
	"bytes"
	"os/exec"
	"slices"
	"testing"

	"github.com/skarm/xmlsec/internal/whirlpool"
)

func TestStreamOpenSSL(t *testing.T) {
	input := bytes.Repeat([]byte{0x19, 0, 0x80, 0xff, 0x81}, 220000)
	h := whirlpool.New()
	for _, n := range []int{0, 1, 31, 32, 33, 63, 64, 65, 95, 96, 127, 128, 129, 8192, len(input)} {
		cmd := exec.CommandContext(t.Context(), "openssl", "dgst", "-provider", "legacy", "-whirlpool", "-binary")
		cmd.Stdin = bytes.NewReader(input[:n])
		want, err := cmd.Output()
		if err != nil {
			t.Fatal(err)
		}
		for _, step := range []int{7, 64, 4097, len(input)} {
			h.Reset()
			for p := range slices.Chunk(input[:n], step) {
				if written, err := h.Write(p); err != nil || written != len(p) {
					t.Fatal(written, err)
				}
			}
			if got := h.Sum(nil); !bytes.Equal(got, want) {
				t.Fatalf("size %d step %d: %x vs %x", n, step, got, want)
			}
		}
	}
}
