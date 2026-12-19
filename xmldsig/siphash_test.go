package xmldsig_test

import (
	"bytes"
	"crypto/fips140"
	"errors"
	"testing"

	"github.com/skarm/xmlsec/xmldsig"
)

func sipKey() []byte {
	return []byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}
}

func TestSipHash(t *testing.T) {
	key := sipKey()
	got, err := xmldsig.SipHashTag(nil, key)
	if fips140.Enabled() {
		if !errors.Is(err, xmldsig.ErrPolicy) {
			t.Fatal(err)
		}
		return
	}
	want := []byte{0x31, 0x0e, 0x0e, 0xdd, 0x47, 0xdb, 0x6f, 0x72}
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("%x: %v", got, err)
	}
	if err := xmldsig.VerifySipHashTag(nil, want, key); err != nil {
		t.Fatal(err)
	}
	if err := xmldsig.VerifySipHashTag([]byte{0}, want, key); !errors.Is(err, xmldsig.ErrSignature) {
		t.Fatal(err)
	}
	if err := xmldsig.VerifySipHashTag(nil, want[1:], key); !errors.Is(err, xmldsig.ErrSignature) {
		t.Fatal(err)
	}
	for _, bad := range [][]byte{key[1:], make([]byte, 17)} {
		if err := xmldsig.VerifySipHashTag(nil, want, bad); !errors.Is(err, xmldsig.ErrKey) {
			t.Fatal(err)
		}
	}
}
