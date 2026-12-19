//go:build interop

package xmldsig_test

import (
	"bytes"
	"crypto/fips140"
	"encoding/hex"
	"errors"
	"os/exec"
	"testing"

	"github.com/skarm/xmlsec/c14n"
	"github.com/skarm/xmlsec/xmldsig"
)

func TestSipHashOpenSSL(t *testing.T) {
	if fips140.Enabled() {
		t.Skip("SipHash unavailable in FIPS mode")
	}
	key := sipKey()
	d := coreParse(t, coreTemplate("s", xmldsig.SipHash24, c14n.Exclusive, coreRef(dataReferenceURI, c14n.Exclusive), signedObject))
	var canonical bytes.Buffer
	if err := c14n.WriteElement(t.Context(), &canonical, d.Root().Children()[0], c14n.Options{Algorithm: c14n.Exclusive}); err != nil {
		t.Fatal(err)
	}
	data := canonical.Bytes()
	for _, secret := range [][]byte{key, key[1:], make([]byte, 17)} {
		cmd := exec.CommandContext(t.Context(), "openssl", "mac", "-binary", "-macopt", "hexkey:"+hex.EncodeToString(secret), "-macopt", "size:8", "SIPHASH")
		cmd.Stdin = bytes.NewReader(data)
		out, peerErr := cmd.Output()
		tag, err := xmldsig.SipHashTag(data, secret)
		if len(secret) != 16 {
			if peerErr == nil || !errors.Is(err, xmldsig.ErrKey) {
				t.Fatalf("key length %d: %v %v", len(secret), peerErr, err)
			}
			continue
		}
		if err != nil || peerErr != nil || !bytes.Equal(tag, out) {
			t.Fatalf("%x %v vs OpenSSL %x %v", tag, err, out, peerErr)
		}
		if err := xmldsig.VerifySipHashTag(data, out, key); err != nil {
			t.Fatal(err)
		}
		out[0] ^= 1
		if err := xmldsig.VerifySipHashTag(data, out, key); !errors.Is(err, xmldsig.ErrSignature) {
			t.Fatal(err)
		}
	}
}
