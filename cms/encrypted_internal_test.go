package cms

import (
	"bytes"
	"context"
	"crypto/aes"
	"encoding/asn1"
	"errors"
	"fmt"
	"testing"

	"github.com/skarm/xmlsec/internal/der"
)

func TestCMSEncryptedDataRoundTrip(t *testing.T) {
	payload := bytes.Repeat([]byte{0, '\n', '\r', 0xff}, 10_000)
	contentType := asn1.ObjectIdentifier{1, 2, 3, 5}
	for _, size := range []int{cmsAES128KeyBytes, cmsAES192KeyBytes, cmsAES256KeyBytes} {
		key := bytes.Repeat([]byte{byte(size)}, size)
		for _, detached := range []bool{false, true} {
			t.Run(fmt.Sprintf("%d/detached=%t", size, detached), func(t *testing.T) {
				options := EncryptionOptions{Detached: detached, ContentType: contentType, Limits: Limits{MaxContentBytes: len(payload)}}
				encoded, err := Encrypt(t.Context(), payload, key, options)
				if err != nil {
					t.Fatal(err)
				}
				again, err := Encrypt(t.Context(), payload, key, options)
				if err != nil || bytes.Equal(again.DER, encoded.DER) {
					t.Fatalf("repeated encryption used the same IV: %v", err)
				}

				parsed, err := ParseEncryptedData(t.Context(), encoded.DER, options.Limits)
				if err != nil || parsed.Detached() != detached || (encoded.DetachedCiphertext != nil) != detached || !bytes.Equal(parsed.DER(), encoded.DER) {
					t.Fatalf("unexpected encrypted container: %v", err)
				}
				gotType := parsed.ContentType()
				if !gotType.Equal(contentType) {
					t.Fatalf("content type = %s", gotType)
				}
				gotType[0] = 2
				wantDER := bytes.Clone(encoded.DER)
				encoded.DER[0] = 0xff
				raw := parsed.DER()
				raw[0] = 0
				if !parsed.ContentType().Equal(contentType) || !bytes.Equal(parsed.DER(), wantDER) {
					t.Fatal("returned content type or container aliases parsed state")
				}
				plain, err := parsed.DecryptUnauthenticated(t.Context(), key, encoded.DetachedCiphertext)
				if err != nil || !bytes.Equal(plain, payload) {
					t.Fatalf("unencrypted content = %x..., error = %v", plain[:min(8, len(plain))], err)
				}
				plain[0] = 5
				plain, err = parsed.DecryptUnauthenticated(t.Context(), key, encoded.DetachedCiphertext)
				if err != nil || !bytes.Equal(plain, payload) {
					t.Fatal("decryption output changed parsed state", err)
				}
			})
		}
	}
}

func TestCMSEncryptedDataFailures(t *testing.T) {
	ctx := t.Context()
	payload := bytes.Repeat([]byte{4}, aes.BlockSize)
	key := bytes.Repeat([]byte{1}, cmsAES256KeyBytes)
	encoded, err := Encrypt(ctx, payload, key, EncryptionOptions{Detached: true})
	if err != nil {
		t.Fatal(err)
	}
	detached, err := ParseEncryptedData(ctx, encoded.DER, Limits{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Encrypt(ctx, payload, key[:cmsAES128KeyBytes+1], EncryptionOptions{}); !errors.Is(err, ErrPolicy) {
		t.Fatalf("invalid AES key error = %v", err)
	}
	if _, err := Encrypt(ctx, payload, key, EncryptionOptions{Limits: Limits{MaxContentBytes: len(payload) - 1}}); !errors.Is(err, ErrPolicy) {
		t.Fatalf("generation content budget error = %v", err)
	}
	if _, err := Encrypt(ctx, payload, key, EncryptionOptions{ContentType: asn1.ObjectIdentifier{3, 2}}); !errors.Is(err, ErrPolicy) {
		t.Fatalf("invalid content type error = %v", err)
	}

	corrupt := bytes.Clone(encoded.DetachedCiphertext)
	// Invalidates one padding byte without modifying the final length byte.
	corrupt[aes.BlockSize-2] ^= 1
	for _, testCase := range []struct {
		name       string
		key        []byte
		ciphertext []byte
		want       error
	}{
		{name: "missing detached content", key: key, want: ErrPolicy},
		{name: "empty ciphertext", key: key, ciphertext: []byte{}, want: ErrDecryption},
		{name: "incomplete block", key: key, ciphertext: encoded.DetachedCiphertext[:aes.BlockSize-1], want: ErrDecryption},
		{name: "padding byte", key: key, ciphertext: corrupt, want: ErrDecryption},
		{name: "wrong key size", key: key[:cmsAES128KeyBytes], ciphertext: encoded.DetachedCiphertext, want: ErrDecryption},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			if out, err := detached.DecryptUnauthenticated(t.Context(), testCase.key, testCase.ciphertext); out != nil || !errors.Is(err, testCase.want) {
				t.Fatalf("output = %v, error = %v, want %v", out, err, testCase.want)
			}
		})
	}
	ctxCancelled, cancel := context.WithCancel(ctx)
	cancel()
	if out, err := detached.DecryptUnauthenticated(ctxCancelled, key, encoded.DetachedCiphertext); out != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled decryption output = %v, error = %v", out, err)
	}
	if _, err := ParseEncryptedData(ctxCancelled, encoded.DER, Limits{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled parse error = %v", err)
	}

	limited, err := ParseEncryptedData(ctx, encoded.DER, Limits{MaxContentBytes: len(payload) - 1})
	if err != nil {
		t.Fatal(err)
	}
	if out, err := limited.DecryptUnauthenticated(ctx, key, encoded.DetachedCiphertext); out != nil || !errors.Is(err, ErrPolicy) {
		t.Fatalf("detached ciphertext budget output = %v, error = %v", out, err)
	}

	empty, err := Encrypt(ctx, nil, key, EncryptionOptions{})
	if err != nil {
		t.Fatal(err)
	}
	attached, err := ParseEncryptedData(ctx, empty.DER, Limits{})
	if err != nil {
		t.Fatal(err)
	}
	if out, err := attached.DecryptUnauthenticated(ctx, key, []byte{}); out != nil || !errors.Is(err, ErrPolicy) {
		t.Fatalf("extraneous detached content output = %v, error = %v", out, err)
	}
	if out, err := attached.DecryptUnauthenticated(ctx, key, nil); out == nil || len(out) != 0 || err != nil {
		t.Fatalf("embedded empty plaintext output = %v, error = %v", out, err)
	}

	encoded, err = Encrypt(ctx, payload[:aes.BlockSize-1], key, EncryptionOptions{})
	if err != nil {
		t.Fatal(err)
	}
	limited, err = ParseEncryptedData(ctx, encoded.DER, Limits{MaxContentBytes: aes.BlockSize - 2})
	if err != nil {
		t.Fatal(err)
	}
	if out, err := limited.DecryptUnauthenticated(ctx, key, nil); out != nil || !errors.Is(err, ErrDecryption) {
		t.Fatalf("post-padding plaintext budget output = %v, error = %v", out, err)
	}
}

func TestCMSEncryptedDataSyntaxAndBER(t *testing.T) {
	key := make([]byte, cmsAES256KeyBytes)
	payload := bytes.Repeat([]byte{5}, aes.BlockSize)
	o, err := Encrypt(t.Context(), payload, key, EncryptionOptions{})
	if err != nil {
		t.Fatal(err)
	}
	fields := encryptionTestBody(t, oidEncryptedData(), o.DER, encryptedDataFixedFields)
	encryption := encryptionTestSequence(t, fields[1], encryptedContentInfoMaxFields)
	algorithm := encryptionTestSequence(t, encryption[1], 2)
	encrypted := encryption[2].Bytes

	for _, testCase := range []struct {
		name string
		body []byte
		err  error
	}{
		{"wrong version", der.Seq(der.Int(2), fields[1].FullBytes), ErrSyntax},
		{"unprotected attributes", der.Seq(der.Int(2), fields[1].FullBytes, der.Ctx(1, der.Seq(der.OID(asn1.ObjectIdentifier{1, 2, 3}), der.Set(der.Int(1))))), ErrUnsupported},
		{"cipher parameters missing", der.Seq(fields[0].FullBytes, der.Seq(encryption[0].FullBytes, der.Seq(algorithm[0].FullBytes), encryption[2].FullBytes)), ErrSyntax},
		{"short IV", der.Seq(fields[0].FullBytes, der.Seq(encryption[0].FullBytes, der.Seq(algorithm[0].FullBytes, der.Octets(make([]byte, aes.BlockSize-1))), encryption[2].FullBytes)), ErrSyntax},
		{"wrong ciphertext tag", der.Seq(fields[0].FullBytes, der.Seq(encryption[0].FullBytes, encryption[1].FullBytes, der.Ctx(0, der.Octets(encrypted)))), ErrSyntax},
		{"unknown cipher", der.Seq(fields[0].FullBytes, der.Seq(encryption[0].FullBytes, der.Seq(der.OID(asn1.ObjectIdentifier{1, 2, 3}), algorithm[1].FullBytes), encryption[2].FullBytes)), ErrUnsupported},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			raw := encryptionTestWrap(t, oidEncryptedData(), testCase.body)
			if parsed, err := ParseEncryptedData(t.Context(), raw, Limits{}); parsed != nil || !errors.Is(err, testCase.err) {
				t.Fatalf("malformed container accepted or wrong error: %v %v", parsed, err)
			}
		})
	}

	constructed := encryptionTestIndefinite(encodedContext0Tag, der.Octets(encrypted[:7]), encryptionTestIndefinite(0x24, der.Octets(encrypted[7:19]), der.Octets(encrypted[19:])))
	content := encryptionTestIndefinite(encodedSequenceTag, encryption[0].FullBytes, encryption[1].FullBytes, constructed)
	body := encryptionTestIndefinite(encodedSequenceTag, fields[0].FullBytes, content)
	raw := encryptionTestIndefinite(encodedSequenceTag, der.OID(oidEncryptedData()), encryptionTestIndefinite(encodedContext0Tag, body))
	if _, err := ParseEncryptedData(t.Context(), raw, Limits{}); !errors.Is(err, ErrSyntax) {
		t.Fatalf("strict DER accepted BER form: %v", err)
	}
	b, err := ParseEncryptedDataBER(t.Context(), raw, Limits{MaxContentBytes: len(payload)})
	if err != nil || !bytes.Equal(b.DER(), o.DER) {
		t.Fatal("BER normalization", err)
	}
	plain, err := b.DecryptUnauthenticated(t.Context(), key, nil)
	if err != nil || !bytes.Equal(plain, payload) {
		t.Fatalf("normalized ciphertext gave %x (%v)", plain, err)
	}
	if _, err := ParseEncryptedDataBER(t.Context(), raw, Limits{MaxContentBytes: len(payload) - 1}); !errors.Is(err, ErrPolicy) {
		t.Fatalf("BER ciphertext budget error = %v", err)
	}
}

func TestCMSCBCPaddingAllLengths(t *testing.T) {
	for length := 1; length <= aes.BlockSize; length++ {
		plain := make([]byte, aes.BlockSize)
		copy(plain[aes.BlockSize-length:], bytes.Repeat([]byte{byte(length)}, length))
		if n, ok := cmsUnpaddedLength(plain); !ok || n != aes.BlockSize-length {
			t.Fatalf("padding length %d returned (%d, %t)", length, n, ok)
		}
		for i := 1; i < length; i++ {
			changed := bytes.Clone(plain)
			changed[aes.BlockSize-length+i-1] ^= 1
			if _, ok := cmsUnpaddedLength(changed); ok {
				t.Fatalf("padding length %d accepted a changed byte at %d", length, i)
			}
		}
	}
	for _, length := range []byte{0, aes.BlockSize + 1, 255} {
		invalid := bytes.Repeat([]byte{length}, aes.BlockSize)
		if _, ok := cmsUnpaddedLength(invalid); ok {
			t.Fatalf("accepted padding length %d", length)
		}
	}
}

func encryptionTestBody(t *testing.T, oid asn1.ObjectIdentifier, raw []byte, fields int) []asn1.RawValue {
	t.Helper()
	v, err := parseContentInfo(raw, oid, DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	return encryptionTestSequence(t, v, fields)
}

func encryptionTestSequence(t *testing.T, value asn1.RawValue, count int) []asn1.RawValue {
	t.Helper()
	fields, err := der.Sequence(value, count, count)
	if err != nil {
		t.Fatal(err)
	}
	return fields
}

func encryptionTestWrap(t *testing.T, oid asn1.ObjectIdentifier, body []byte) []byte {
	t.Helper()
	raw, err := marshalContentInfo(oid, body, DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func encryptionTestIndefinite(tag byte, parts ...[]byte) []byte {
	result := []byte{tag, 0x80}
	for _, part := range parts {
		result = append(result, part...)
	}
	return append(result, 0, 0)
}
