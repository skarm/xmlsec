package xmldsig_test

import (
	"bytes"
	"context"
	"crypto/fips140"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/skarm/xmlsec/c14n"
	"github.com/skarm/xmlsec/xmldsig"
)

const xmssBase = "http://www.w3.org/2021/04/xmldsig-more#"

func xmssFixture(t *testing.T, name string) ([]byte, string) {
	t.Helper()
	path := "testdata/xmss/" + name
	key, err := os.ReadFile(path + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path + ".xml")
	if err != nil {
		t.Fatal(err)
	}
	return key, string(raw)
}

// The C reference implementation signs each exact SignedInfo and verifies
// it before releasing the public key and signature. See testdata/xmss.
func TestXMSSReference(t *testing.T) {
	for _, name := range []string{"xmss-sha2-10-256", "xmss-shake-10-512", "xmssmt-shake256-20-4-192", "xmssmt-sha2-20-4-256"} {
		t.Run(name, func(t *testing.T) {
			key, raw := xmssFixture(t, name)
			method := xmssBase + name
			doc := coreParse(t, raw)
			sig := xmldsig.Signatures(doc)[0]
			opt := xmldsig.SignatureOptions{AllowedCanonicalizationMethods: []string{c14n.Canonical10}, ExpectedURIs: []string{""}}
			result, err := xmldsig.VerifyXMSSSignature(t.Context(), doc, sig, method, key, opt)
			start, end := strings.Index(raw, "<SignedInfo "), strings.Index(raw, "</SignedInfo>")
			message := []byte(raw[start : end+len("</SignedInfo>")])
			_, rest, _ := strings.Cut(raw, "<SignatureValue>")
			encoded, _, _ := strings.Cut(rest, "</SignatureValue>")
			value, decodeErr := base64.StdEncoding.DecodeString(encoded)
			if decodeErr != nil {
				t.Fatal(decodeErr)
			}
			verify := func(k, m, v []byte) error { return xmldsig.VerifyXMSSMessage(t.Context(), method, k, m, v) }
			if fips140.Enabled() {
				if result != nil || !errors.Is(err, xmldsig.ErrAlgorithm) || !errors.Is(verify(key, message, value), xmldsig.ErrAlgorithm) {
					t.Fatal("enabled in FIPS", err)
				}
				return
			}
			if err != nil {
				t.Fatal("XML", err)
			}
			digest := sha256.Sum256(key)
			if !result.CoversElement(doc.Root()) || result.SignatureMethod() != method || result.KeyFingerprintSHA256() != hex.EncodeToString(digest[:]) || len(result.References()) != 1 {
				t.Fatal("incomplete verification")
			}
			if err := verify(key, message, value); err != nil {
				t.Fatal("message", err)
			}
			wrongKey := bytes.Clone(key)
			wrongKey[4] ^= 1
			if !errors.Is(verify(wrongKey, message, value), xmldsig.ErrSignature) || !errors.Is(verify(key, message[1:], value), xmldsig.ErrSignature) {
				t.Fatal("message or key substitution")
			}
			for _, bad := range [][]byte{value[1:], append(bytes.Clone(value), 0)} {
				if !errors.Is(verify(key, message, bad), xmldsig.ErrSignature) {
					t.Fatal("wrong signature size")
				}
			}
			value[0] ^= 0x80
			if !errors.Is(verify(key, message, value), xmldsig.ErrSignature) {
				t.Fatal("index")
			}
			value[0] ^= 0x80
			value[len(value)-1] ^= 1
			if !errors.Is(verify(key, message, value), xmldsig.ErrSignature) {
				t.Fatal("modified signature")
			}
		})
	}
}

func TestXMSSBoundaries(t *testing.T) {
	const name = "xmss-sha2-10-256"
	method := xmssBase + name
	key, raw := xmssFixture(t, name)
	opt := xmldsig.SignatureOptions{AllowedCanonicalizationMethods: []string{c14n.Canonical10}, ExpectedURIs: []string{""}}
	doc := coreParse(t, raw)
	sig := xmldsig.Signatures(doc)[0]
	if r, err := xmldsig.VerifySignature(t.Context(), doc, sig, key, opt); err == nil || r != nil {
		t.Fatal("generic API admitted XMSS")
	}
	if fips140.Enabled() {
		return
	}
	for _, tc := range []struct {
		label, from, to string
		want            error
	}{
		{"reference", ">42<", ">43<", xmldsig.ErrDigest},
		{"method", method, method + " ", xmldsig.ErrAlgorithm},
		{"family", method, xmssBase + "xmssmt-sha2-20-2-256", xmldsig.ErrAlgorithm},
		{"parameters", "</SignatureMethod>", "<Params/></SignatureMethod>", xmldsig.ErrAlgorithm},
		{"signed-info", "<SignedInfo ", "<SignedInfo Id=\"signed\" ", xmldsig.ErrSignature},
		{"signature", "<SignatureValue>", "<SignatureValue>AAAA", xmldsig.ErrPolicy},
	} {
		modified := coreParse(t, strings.Replace(raw, tc.from, tc.to, 1))
		if r, err := xmldsig.VerifyXMSSSignature(t.Context(), modified, xmldsig.Signatures(modified)[0], method, key, opt); r != nil || !errors.Is(err, tc.want) {
			t.Error(tc.label, err)
		}
	}
	cancelCtx, cancel := context.WithCancel(t.Context())
	cancel()
	check := func(ctx context.Context, key []byte, opt xmldsig.SignatureOptions, want error) {
		t.Helper()
		r, err := xmldsig.VerifyXMSSSignature(ctx, doc, sig, method, key, opt)
		if r != nil || !errors.Is(err, want) {
			t.Fatal(err, want)
		}
	}
	check(cancelCtx, key, opt, context.Canceled)
	check(t.Context(), key[1:], opt, xmldsig.ErrKey)
	check(t.Context(), key, xmldsig.SignatureOptions{}, xmldsig.ErrPolicy)
	opt.Policy.AllowedSignatureMethods = []string{xmldsig.RSASHA256}
	check(t.Context(), key, opt, xmldsig.ErrPolicy)
	opt.Policy.AllowedSignatureMethods = []string{method}
	opt.Policy.MaxCanonicalBytes = 1
	check(t.Context(), key, opt, xmldsig.ErrPolicy)
}
