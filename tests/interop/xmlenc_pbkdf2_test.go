//go:build interop

package interop_test

import (
	"bytes"
	"crypto/fips140"
	"encoding/hex"
	"strconv"
	"strings"
	"testing"

	"github.com/skarm/xmlsec/xmldsig"
	"github.com/skarm/xmlsec/xmlenc"
)

func TestXMLENCPBKDF2OpenSSL(t *testing.T) {
	selected(t, "portable")
	fixture := newInteropFixture(t)
	password := []byte{0, 0xff, 'P', 'B', 'K', 'D', 'F', '2', ':', 'm', 'e', 't', 'h', 'o', 'd'}
	salt := []byte("public independent salt")

	for _, tt := range []struct {
		digest   string
		uri      string
		keyBytes int
		legacy   bool
	}{
		{digest: "sha1", uri: xmldsig.HMACSHA1, keyBytes: 32, legacy: true},
		{digest: "sha224", uri: "http://www.w3.org/2001/04/xmldsig-more#hmac-sha224", keyBytes: 32},
		{digest: "sha256", uri: xmldsig.HMACSHA256, keyBytes: 16},
		{digest: "sha384", uri: xmldsig.HMACSHA384, keyBytes: 24},
		{digest: "sha512", uri: xmldsig.HMACSHA512, keyBytes: 32},
	} {
		t.Run(tt.digest, func(t *testing.T) {
			if tt.legacy && fips140.Enabled() {
				t.Skip("legacy HMAC-SHA-1 is disabled by Go FIPS policy")
			}

			const iterations = 3072
			expected, _ := command(t, fixture, true, nil, "openssl", "kdf", "-keylen", strconv.Itoa(tt.keyBytes),
				"-kdfopt", "digest:"+tt.digest, "-kdfopt", "hexpass:"+hex.EncodeToString(password),
				"-kdfopt", "hexsalt:"+hex.EncodeToString(salt), "-kdfopt", "iter:"+strconv.Itoa(iterations), "PBKDF2")
			want, err := hex.DecodeString(strings.ReplaceAll(string(bytes.TrimSpace(expected)), ":", ""))
			if err != nil {
				t.Fatal(err)
			}

			got, err := xmlenc.DerivePBKDF2Key(t.Context(), password, xmlenc.PBKDF2Parameters{
				Salt: salt, Iterations: iterations, KeyBytes: tt.keyBytes, PRF: tt.uri, AllowLegacy: tt.legacy,
			})
			if err != nil || len(want) != tt.keyBytes || !bytes.Equal(got, want) {
				t.Fatalf("derived key = %x, %v; OpenSSL = %x", got, err, want)
			}
		})
	}
}
