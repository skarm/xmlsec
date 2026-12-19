//go:build interop

package xmldsig_test

import (
	"bytes"
	"crypto"
	"crypto/fips140"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/skarm/xmlsec/xmldsig"
)

// CRYPTOPP_PREFIX points to a Crypto++ installation with headers and a static library.
func TestESIGNCryptoPP(t *testing.T) {
	if fips140.Enabled() {
		t.Skip("ESIGN is disabled in FIPS mode")
	}
	prefix := os.Getenv("CRYPTOPP_PREFIX")
	if prefix == "" {
		t.Skip("set CRYPTOPP_PREFIX to run the Crypto++ ESIGN peer")
	}
	dir := t.TempDir()
	peer, key := filepath.Join(dir, "peer"), filepath.Join(dir, "key")
	build := exec.CommandContext(t.Context(), "c++", "-std=c++17", "-I", filepath.Join(prefix, "include"),
		"testdata/ESIGN.cpp", filepath.Join(prefix, "lib", "libcryptopp.a"), "-o", peer)
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v: %s", err, out)
	}
	if out, err := exec.CommandContext(t.Context(), peer, key, "keygen", "-").CombinedOutput(); err != nil {
		t.Fatalf("keygen: %v: %s", err, out)
	}
	sign := func(hash crypto.Hash, msg []byte) ([]byte, error) {
		cmd := exec.CommandContext(t.Context(), peer, key, "sign", hash.String())
		cmd.Stdin = bytes.NewReader(msg)
		return cmd.Output()
	}
	const signatureSize = 3072 / 8
	verify := func(hash crypto.Hash, msg, value []byte) error {
		if len(value) != signatureSize {
			return xmldsig.ErrSignature
		}
		cmd := exec.CommandContext(t.Context(), peer, key, "verify", hash.String())
		cmd.Stdin = io.MultiReader(bytes.NewReader(value), bytes.NewReader(msg))
		err := cmd.Run()
		var failed *exec.ExitError
		if errors.As(err, &failed) && failed.ExitCode() == 1 {
			return xmldsig.ErrSignature
		}
		return err
	}
	for method, hash := range esignMethods() {
		t.Run(hash.String(), func(t *testing.T) {
			msg := []byte(`<SignedInfo><SignatureMethod Algorithm="` + method + `"></SignatureMethod></SignedInfo>`)
			value, err := xmldsig.SignESIGN(method, msg, sign)
			if err != nil || len(value) != signatureSize {
				t.Fatalf("sign: %v, %d octets", err, len(value))
			}
			if err := verify(hash, msg, value); err != nil {
				t.Fatal(err)
			}
			raw, err := sign(hash, msg)
			if err != nil {
				t.Fatal(err)
			}
			if err := xmldsig.VerifyESIGN(method, msg, raw, verify); err != nil {
				t.Fatal(err)
			}
			wrong := xmldsig.ESIGNSHA256
			if method == wrong {
				wrong = xmldsig.ESIGNSHA512
			}
			if err := xmldsig.VerifyESIGN(wrong, msg, raw, verify); !errors.Is(err, xmldsig.ErrSignature) {
				t.Fatalf("wrong hash: %v", err)
			}
			if err := xmldsig.VerifyESIGN(method, msg[1:], raw, verify); !errors.Is(err, xmldsig.ErrSignature) {
				t.Fatalf("wrong message: %v", err)
			}
			if err := xmldsig.VerifyESIGN(method, msg, raw[1:], verify); !errors.Is(err, xmldsig.ErrSignature) {
				t.Fatalf("short signature: %v", err)
			}
			raw[len(raw)-1] ^= 1
			if err := xmldsig.VerifyESIGN(method, msg, raw, verify); !errors.Is(err, xmldsig.ErrSignature) {
				t.Fatalf("wrong signature: %v", err)
			}
		})
	}
}
