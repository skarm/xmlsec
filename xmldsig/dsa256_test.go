package xmldsig_test

import (
	"bytes"
	"crypto"
	"crypto/fips140"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/skarm/xmlsec/xmldsig"
)

type vectorSigner struct {
	key     crypto.PublicKey
	der     []byte
	message []byte
}

func (s vectorSigner) Public() crypto.PublicKey { return s.key }
func (s vectorSigner) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	want := sha256.Sum256(s.message)
	if opts.HashFunc() != crypto.SHA256 || !bytes.Equal(digest, want[:]) {
		return nil, errors.New("unexpected signing input")
	}
	return bytes.Clone(s.der), nil
}

func TestDSASHA256JDK(t *testing.T) {
	if fips140.Enabled() {
		t.Skip("DSA disabled in FIPS mode")
	}
	raw, err := os.ReadFile("testdata/dsa-sha256.txt")
	if err != nil {
		t.Fatal(err)
	}
	fields := strings.Fields(string(raw))
	if len(fields) != 6 {
		t.Fatal(len(fields))
	}
	decode := func(s string) []byte {
		b, err := base64.StdEncoding.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	msg := []byte("XMLDSig DSA")
	policy := xmldsig.DefaultPolicy()
	policy.AllowedSignatureMethods = []string{xmldsig.DSASHA256}
	for i := 0; i < len(fields); i += 2 {
		k, err := x509.ParsePKIXPublicKey(decode(fields[i]))
		if err != nil {
			t.Fatal(err)
		}
		signer := vectorSigner{k, decode(fields[i+1]), msg}
		value, err := xmldsig.SignMessage(t.Context(), msg, signer, xmldsig.DSASHA256, policy)
		if i == 0 {
			if !errors.Is(err, xmldsig.ErrKey) {
				t.Fatalf("2048/224: %v", err)
			}
			continue
		}
		if err != nil || len(value) != 64 {
			t.Fatal(len(value), err)
		}
		if err := xmldsig.VerifyMessage(t.Context(), msg, value, k, xmldsig.DSASHA256, policy); err != nil {
			t.Fatal(err)
		}
		if xmldsig.VerifyMessage(t.Context(), msg, value, k, xmldsig.DSASHA1, xmldsig.LegacyVerificationPolicy()) == nil {
			t.Fatal("DSA method confusion")
		}
		value[0] ^= 1
		if err := xmldsig.VerifyMessage(t.Context(), msg, value, k, xmldsig.DSASHA256, policy); !errors.Is(err, xmldsig.ErrSignature) {
			t.Fatal(err)
		}
	}
}
