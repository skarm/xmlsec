package xmldsig_test

import (
	"crypto/fips140"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/skarm/xmlsec/c14n"
	"github.com/skarm/xmlsec/xmldsig"
)

// The external table lists all RFC 9231 methods. At the reference size,
// SignatureValue is decoded and rejected as an invalid signature. One
// excess byte must instead hit the parameter-specific decoding limit.
func TestXMSSProfiles(t *testing.T) {
	table, err := os.ReadFile("testdata/xmss/profiles.txt")
	if err != nil {
		t.Fatal(err)
	}
	const first = "xmss-sha2-10-256"
	_, sample := xmssFixture(t, first)
	prefix, _, _ := strings.Cut(sample, "<SignatureValue>")
	opt := xmldsig.SignatureOptions{AllowedCanonicalizationMethods: []string{c14n.Canonical10}, ExpectedURIs: []string{""}}
	seen := make(map[string]bool)
	for line := range strings.Lines(string(table)) {
		var fragment string
		var oid uint32
		var keyBytes, signatureBytes int
		if _, err := fmt.Sscan(line, &fragment, &oid, &keyBytes, &signatureBytes); err != nil {
			t.Fatal(err)
		}
		if seen[fragment] {
			t.Fatal(fragment)
		}
		seen[fragment] = true
		method := xmssBase + fragment
		raw := make([]byte, keyBytes)
		binary.BigEndian.PutUint32(raw, oid)
		if fips140.Enabled() {
			if err := xmldsig.VerifyXMSSMessage(t.Context(), method, raw, nil, nil); !errors.Is(err, xmldsig.ErrAlgorithm) {
				t.Fatal(method, err)
			}
			continue
		}
		opt.Policy.AllowedSignatureMethods = []string{method}
		check := func(size int, want error) {
			t.Helper()
			wire := make([]byte, size)
			wire[0] = 0x80
			input := strings.Replace(prefix, first, fragment, 1) + "<SignatureValue>" + base64.StdEncoding.EncodeToString(wire) + "</SignatureValue></Signature></invoice>"
			doc := coreParse(t, input)
			if r, err := xmldsig.VerifyXMSSSignature(t.Context(), doc, xmldsig.Signatures(doc)[0], method, raw, opt); r != nil || !errors.Is(err, want) {
				t.Fatal(method, size, err)
			}
		}
		check(signatureBytes, xmldsig.ErrSignature)
		check(signatureBytes+1, xmldsig.ErrPolicy)
		raw[3]++
		err := xmldsig.VerifyXMSSMessage(t.Context(), method, raw, nil, nil)
		if !errors.Is(err, xmldsig.ErrAlgorithm) && !errors.Is(err, xmldsig.ErrKey) {
			t.Fatal("wrong OID", fragment, err)
		}
	}
	if len(seen) != 77 {
		t.Fatal(len(seen))
	}
}
