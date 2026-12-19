package xmldsig

import (
	"crypto/fips140"

	"github.com/skarm/xmlsec/internal/whirlpool"
)

// Whirlpool identifies the optional RFC 9231 §2.1.4 digest.
const Whirlpool = "http://www.w3.org/2007/05/xmldsig-more#whirlpool"

// WhirlpoolDigest returns the 64 octets to Base64-encode in DigestValue.
// This explicit compatibility operation is unavailable in FIPS mode and
// does not enable Whirlpool in the XML signature policy.
func WhirlpoolDigest(data []byte) ([]byte, error) {
	if fips140.Enabled() {
		return nil, ErrPolicy
	}

	h := whirlpool.New()
	_, _ = h.Write(data)

	return h.Sum(nil), nil
}
