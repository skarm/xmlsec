//go:build interop

package xmldsig_test

import (
	"bytes"
	"crypto/fips140"
	"os/exec"
	"testing"

	"github.com/skarm/xmlsec/xmldsig"
)

func TestWhirlpoolOpenSSL(t *testing.T) {
	if fips140.Enabled() {
		t.Skip("Whirlpool is disabled in FIPS mode")
	}
	data := bytes.Repeat([]byte{0, 0x80, 0xff, 0x20}, (1<<18)+1)
	for _, size := range []int{0, 1, 31, 32, 33, 63, 64, 65, 1 << 20, len(data)} {
		cmd := exec.CommandContext(t.Context(), "openssl", "dgst", "-provider", "legacy", "-whirlpool", "-binary")
		cmd.Stdin = bytes.NewReader(data[:size])
		want, err := cmd.Output()
		if err != nil {
			t.Fatal(err)
		}
		got, err := xmldsig.WhirlpoolDigest(data[:size])
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("size %d: %x, %v, want %x", size, got, err, want)
		}
	}
}
