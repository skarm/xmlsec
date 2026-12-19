package xmldsig_test

import (
	"crypto/fips140"
	"encoding/base64"
	"errors"
	"testing"

	"github.com/skarm/xmlsec/xmldsig"
)

func TestWhirlpoolDigest(t *testing.T) {
	if xmldsig.Whirlpool != "http://www.w3.org/2007/05/xmldsig-more#whirlpool" {
		t.Fatal(xmldsig.Whirlpool)
	}
	if fips140.Enabled() {
		if got, err := xmldsig.WhirlpoolDigest(nil); got != nil || !errors.Is(err, xmldsig.ErrPolicy) {
			t.Fatalf("FIPS: %x, %v", got, err)
		}
		return
	}

	// OpenSSL dgst -provider legacy -whirlpool -binary | openssl base64 -A
	for input, want := range map[string]string{
		"":    "Gfph11UipGabROOcHS4XJsUwIyEw1Af4mv7glkmX96c+g75piyiP68+I4+A8TwdX6olk5Ztj2TcIsTjMQqZusw==",
		"abc": "TiRIpMb0hrsWtlYsc7QCC/MEPjpzG85yGuGzA9l+bUxxge69tsV+J30ONJVxFMvWx5f8nZXYtYLSJSkgdtTu9Q==",
	} {
		got, err := xmldsig.WhirlpoolDigest([]byte(input))
		if err != nil || len(got) != 64 || base64.StdEncoding.EncodeToString(got) != want {
			t.Fatalf("Whirlpool(%q): %x, %v", input, got, err)
		}
	}
}
