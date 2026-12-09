package xmlenc_test

import (
	"bytes"
	"crypto/ecdh"
	"crypto/fips140"
	"errors"
	"strings"
	"testing"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/xmlenc"
)

func TestECDHPBKDF2(t *testing.T) {
	t.Parallel()

	if fips140.Enforced() {
		t.Skip("the AES-GCM XML cipher is unavailable in Go FIPS-only mode")
	}

	recipient := agreementKey(t, ecdh.P256())
	parameters := xmlenc.PBKDF2Parameters{Salt: []byte("0123456789ABCDEF"), Iterations: 2000, KeyBytes: 32}
	options := xmlenc.ECDHOptions{
		Data: xmlenc.CipherOptions{DataAlgorithm: xmlenc.AES128GCM}, KeyAlgorithm: xmlenc.AES256KeyWrap,
		PBKDF2: &parameters, RecipientKeyName: "static-recipient",
	}
	plaintext := []byte("agreement with PBKDF2\x00\xff")
	encrypted, err := xmlenc.EncryptBytesWithECDH(t.Context(), plaintext, recipient.PublicKey(), options)
	if err != nil {
		t.Fatal(err)
	}

	method := agreementChild(t, agreementMethod(t, encrypted), xmlenc.Namespace11, "KeyDerivationMethod")
	if algorithm, _ := method.Attribute(document.Name{Local: "Algorithm"}); algorithm != xmlenc.PBKDF2 {
		t.Fatalf("KDF = %q", algorithm)
	}

	fields := agreementChild(t, method, xmlenc.Namespace11, "PBKDF2-params")
	if length := agreementChild(t, fields, xmlenc.Namespace11, "KeyLength").Text(); length != "32" {
		t.Fatalf("KDF key length = %q", length)
	}

	wire := graphXML(t, encrypted)
	encrypted = parse(t, []byte(wire))
	got, err := xmlenc.DecryptBytesWithECDH(t.Context(), encrypted, recipient, options, xmlenc.DecryptOptions{})
	if err != nil || !bytes.Equal(got, plaintext) {
		t.Fatalf("decrypt = %x, %v", got, err)
	}

	for _, tc := range []struct {
		name  string
		old   string
		value string
	}{
		{name: "algorithm", old: xmlenc.PBKDF2, value: xmlenc.ConcatKDF},
		{name: "iterations", old: ">2000<", value: ">2001<"},
		{name: "key length", old: ">32<", value: ">16<"},
		{name: "salt", old: "MDEyMzQ1Njc4OUFCQ0RFRg==", value: "MDEyMzQ1Njc4OUFCQ0RFQQ=="},
		{name: "PRF", old: "hmac-sha256", value: "hmac-sha384"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if !strings.Contains(wire, tc.old) {
				t.Fatalf("fixture missing %q", tc.old)
			}

			altered := parse(t, []byte(strings.Replace(wire, tc.old, tc.value, 1)))
			provider := &agreementProvider{key: recipient, want: t.Context()}
			adapter, err := xmlenc.AdaptContextECDHRecipient(provider)
			if err != nil {
				t.Fatal(err)
			}

			got, err := xmlenc.DecryptBytesWithECDH(t.Context(), altered, adapter, options, xmlenc.DecryptOptions{})
			if got != nil || !errors.Is(err, xmlenc.ErrFormat) || provider.calls != 0 {
				t.Fatalf("unexpected result %x, %v with %d calls", got, err, provider.calls)
			}
		})
	}

	concat := options
	concat.PBKDF2 = nil
	got, err = xmlenc.DecryptBytesWithECDH(t.Context(), encrypted, recipient, concat, xmlenc.DecryptOptions{})
	if got != nil || !errors.Is(err, xmlenc.ErrFormat) {
		t.Fatalf("PBKDF2 without opt-in = %x, %v", got, err)
	}

	ambiguous := options
	ambiguous.KDF = &xmlenc.ConcatKDFParameters{}
	if got, err := xmlenc.EncryptBytesWithECDH(t.Context(), plaintext, recipient.PublicKey(), ambiguous); got != nil || !errors.Is(err, xmlenc.ErrPolicy) {
		t.Fatalf("ambiguous KDF = %v, %v", got, err)
	}

	mismatched := options
	mismatched.KeyAlgorithm = xmlenc.AES128KeyWrap
	if got, err := xmlenc.EncryptBytesWithECDH(t.Context(), plaintext, recipient.PublicKey(), mismatched); got != nil || !errors.Is(err, xmlenc.ErrPolicy) {
		t.Fatalf("wrap length mismatch = %v, %v", got, err)
	}
}

func TestKeyGraphECDHPBKDF2(t *testing.T) {
	t.Parallel()

	if fips140.Enforced() {
		t.Skip("the AES-GCM XML cipher is unavailable in Go FIPS-only mode")
	}

	recipient := agreementKey(t, ecdh.P384())
	parameters := xmlenc.PBKDF2Parameters{Salt: []byte("0123456789ABCDEF"), Iterations: 2000, KeyBytes: 32}
	agreement := xmlenc.ECDHOptions{PBKDF2: &parameters}
	dataKey := bytes.Repeat([]byte{0x6a}, 32)
	wrapping := xmlenc.KeyGraphKey{
		Name: "recipient", Algorithm: xmlenc.AES256KeyWrap, ECDHPublicKey: recipient.PublicKey(), ECDH: &agreement,
	}

	var keyInfo strings.Builder
	for _, id := range []string{"first", "second"} {
		wrapped, err := xmlenc.EncryptKey(t.Context(), dataKey, wrapping, xmlenc.EncryptedKeyOptions{Algorithm: xmlenc.AES256KeyWrap, ID: id})
		if err != nil {
			t.Fatal(err)
		}

		keyInfo.WriteString(graphXML(t, wrapped))
	}

	provider := &agreementProvider{key: recipient, want: t.Context()}
	adapter, err := xmlenc.AdaptContextECDHRecipient(provider)
	if err != nil {
		t.Fatal(err)
	}

	encrypted := graphData(t, dataKey, keyInfo.String())
	options := xmlenc.KeyGraphOptions{
		Keys:   []xmlenc.KeyGraphKey{{Name: "recipient", Algorithm: xmlenc.AES256KeyWrap, ECDHRecipient: adapter, ECDH: &agreement}},
		Limits: xmlenc.KeyGraphLimits{MaxPBKDF2Work: 2*parameters.Iterations - 1},
	}
	got, err := xmlenc.DecryptBytesWithKeyGraph(t.Context(), encrypted, encrypted.Root(), options)
	if got != nil || !errors.Is(err, document.ErrLimit) || provider.calls != 0 {
		t.Fatalf("over-budget graph = %x, %v with %d calls", got, err, provider.calls)
	}

	options.Limits.MaxPBKDF2Work++
	graphAssert(t, encrypted, encrypted.Root(), options)
	if provider.calls != 2 {
		t.Fatalf("agreement was invoked %d times, want 2", provider.calls)
	}
}
