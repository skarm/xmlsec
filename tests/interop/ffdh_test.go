//go:build interop

package interop_test

import (
	"bytes"
	"crypto/fips140"
	"fmt"
	"path/filepath"
	"testing"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/xmlenc"
)

func TestFFDHOpenJDK(t *testing.T) {
	selected(t, "portable")
	if fips140.Enabled() {
		t.Skip("finite-field DH is unavailable in Go FIPS mode")
	}

	f := newInteropFixture(t)
	command(t, f, true, nil, "javac", "-d", f.work, filepath.Join(f.root, "tests/interop/testdata/FFDHOracle.java"))

	for _, group := range []xmlenc.DHGroup{xmlenc.DH2048, xmlenc.DH3072} {
		for _, tc := range []struct {
			mode    string
			options xmlenc.DHOptions
		}{
			{"concat", xmlenc.DHOptions{KDF: &xmlenc.ConcatKDFParameters{AlgorithmID: append([]byte{0}, "interop"...)}}},
			{"legacy", xmlenc.DHOptions{LegacyKDF: &xmlenc.DHLegacyKDFParameters{Nonce: []byte("interop")}}},
			{"pbkdf2", xmlenc.DHOptions{PBKDF2: &xmlenc.PBKDF2Parameters{Salt: []byte("fixture test salt"), Iterations: 2000, KeyBytes: 32}}},
		} {
			for _, transport := range []string{"direct", "wrap"} {
				mode := tc.mode + "/" + transport
				t.Run(fmt.Sprintf("%d/%s", group, mode), func(t *testing.T) {
					options := tc.options
					options.Direct = transport == "direct"
					ffdhExchange(t, f, group, mode, options)
				})
			}
		}
	}
}

func ffdhExchange(t *testing.T, f *interopFixture, group xmlenc.DHGroup, mode string, options xmlenc.DHOptions) {
	t.Helper()

	dir := t.TempDir()
	recipient, err := xmlenc.GenerateDHKey(t.Context(), group)
	if err != nil {
		t.Fatal(err)
	}

	prime, _, generator := group.Parameters()
	plain := []byte("JDK to Go\x00\xff")
	foreign, _ := command(t, f, true, plain, "java", "-cp", f.work, "FFDHOracle", mode, dir,
		base64String(prime), base64String(generator), base64String(recipient.PublicKey().Bytes()))
	doc, err := document.Parse(t.Context(), foreign, document.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}

	got, err := xmlenc.DecryptBytesWithDH(t.Context(), doc, recipient, options, xmlenc.DecryptOptions{})
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("Go decrypted JDK message = %x, %v", got, err)
	}

	peer, err := xmlenc.NewDHPublicKey(group, read(t, filepath.Join(dir, "recipient.pub")))
	if err != nil {
		t.Fatal(err)
	}

	reply := []byte("Go to JDK\xff\x00")
	ours, err := xmlenc.EncryptBytesWithDH(t.Context(), reply, peer, options)
	if err != nil {
		t.Fatal(err)
	}

	got, _ = command(t, f, true, xmlBytes(t, ours), "java", "-cp", f.work, "FFDHOracle", mode, dir)
	if !bytes.Equal(got, reply) {
		t.Fatalf("JDK decrypted Go message = %x", got)
	}
}
