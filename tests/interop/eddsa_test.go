//go:build interop

package interop_test

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/fips140"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cloudflare/circl/sign/ed448"

	"github.com/skarm/xmlsec/internal/ed448key"
	"github.com/skarm/xmlsec/internal/signature"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/xmldsig"
)

func TestEdDSAVariantsOpenSSL(t *testing.T) {
	selected(t, "portable")
	if fips140.Enabled() {
		t.Skip("variants disabled in the Go FIPS profile")
	}

	fixture := newInteropFixture(t)
	algorithms, _ := command(t, fixture, true, nil, "openssl", "list", "-signature-algorithms")
	for _, tc := range []struct {
		instance, method, edContext string
	}{
		{instance: "Ed25519", method: xmldsig.Ed25519},
		{instance: "Ed25519ph", method: xmldsig.Ed25519ph},
		{instance: "Ed25519ctx", method: xmldsig.Ed25519ctx, edContext: "interop:xml-ed25519ctx"},
		{instance: "Ed448", method: xmldsig.Ed448},
		{instance: "Ed448ph", method: xmldsig.Ed448ph},
	} {
		t.Run(tc.instance, func(t *testing.T) {
			if !bytes.Contains(bytes.ToLower(algorithms), []byte(strings.ToLower(tc.instance)+" ")) {
				t.Skip("OpenSSL does not expose", tc.instance)
			}

			checkEdDSAVariantOpenSSL(t, fixture, tc.instance, tc.method, tc.edContext)
		})
	}
}

func checkEdDSAVariantOpenSSL(t *testing.T, fixture *interopFixture, instance, method, edContext string) {
	t.Helper()

	signer, privateDER := generateEdDSAInteropKey(t, method)
	publicDER, err := signature.MarshalPublicKey(signer.Public())
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	private := write(t, filepath.Join(dir, "private.pem"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateDER}))
	public := write(t, filepath.Join(dir, "public.pem"), pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: publicDER}))
	message := []byte{0, 0xff, 0xc0, 'X', 'M', 'L', '\r', '\n'}
	input := write(t, filepath.Join(dir, "message.bin"), message)
	policy := xmldsig.DefaultPolicy()
	policy.AllowedSignatureMethods = []string{method}
	policy.Ed25519Context = edContext

	var parameters []string
	if method != xmldsig.Ed448 && method != xmldsig.Ed25519 {
		parameters = []string{"-pkeyopt", "instance:" + instance}
	}

	if edContext != "" {
		parameters = append(parameters, "-pkeyopt", "context-string:"+edContext)
	}

	ours, err := xmldsig.SignMessage(t.Context(), message, signer, method, policy)
	if err != nil {
		t.Fatal(err)
	}

	ourSignature := write(t, filepath.Join(dir, "go.sig"), ours)
	verify := []string{"pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", public, "-in", input, "-sigfile", ourSignature}
	command(t, fixture, true, nil, "openssl", slices.Concat(verify, parameters)...)

	opensslSignature := filepath.Join(dir, "openssl.sig")
	sign := []string{"pkeyutl", "-sign", "-rawin", "-inkey", private, "-in", input, "-out", opensslSignature}
	command(t, fixture, true, nil, "openssl", slices.Concat(sign, parameters)...)

	got := read(t, opensslSignature)
	if !bytes.Equal(ours, got) {
		t.Fatalf("%s signatures differ: Go %x, OpenSSL %x", instance, ours, got)
	}

	wrongMethod := xmldsig.Ed25519
	switch public := signer.Public().(type) {
	case ed25519.PublicKey:
		if len(public) != 32 || len(got) != 64 {
			t.Fatalf("unexpected %s lengths: key %d, signature %d", instance, len(public), len(got))
		}
		if method == xmldsig.Ed25519 {
			wrongMethod = xmldsig.Ed25519ph
		}
	case ed448.PublicKey:
		if len(public) != 57 || len(got) != 114 {
			t.Fatalf("unexpected %s lengths: key %d, signature %d", instance, len(public), len(got))
		}
		wrongMethod = xmldsig.Ed448
		if method == xmldsig.Ed448 {
			wrongMethod = xmldsig.Ed448ph
		}
	default:
		t.Fatalf("unexpected %s public key %T", instance, public)
	}
	wrong := xmldsig.DefaultPolicy()
	wrong.AllowedSignatureMethods = []string{wrongMethod}
	if err := xmldsig.VerifyMessage(t.Context(), message, got, signer.Public(), wrongMethod, wrong); !errors.Is(err, xmldsig.ErrSignature) {
		t.Fatalf("%s under %s: expected signature mismatch, got %v", instance, wrongMethod, err)
	}

	if err := xmldsig.VerifyMessage(t.Context(), message, got, signer.Public(), method, policy); err != nil {
		t.Fatalf("Go verification of OpenSSL %s signature: %v", instance, err)
	}

	// Repeat on XML. libxml2 canonicalizes the actual SignedInfo and OpenSSL
	// supplies the signature, including the out-of-band Ed25519ctx context.
	source := xmlDoc(t, []byte(`<doc ID="root">A &amp; B</doc>`))
	signed, err := xmldsig.SignEnveloped(t.Context(), source, signer, xmldsig.SignOptions{SignatureMethod: method, Policy: policy})
	if err != nil {
		t.Fatal(err)
	}
	root := tree.Root(signed)
	si := one(t, root, ds, "SignedInfo")
	if attr(one(t, si, ds, "SignatureMethod"), "Algorithm") != "http://www.w3.org/2021/04/xmldsig-more#eddsa-"+strings.ToLower(instance) {
		t.Fatalf("unexpected URI for %s", instance)
	}
	canonical := externalCanonical(t, fixture, signed, si, attr(one(t, si, ds, "CanonicalizationMethod"), "Algorithm"))
	write(t, input, canonical)
	command(t, fixture, true, nil, "openssl", slices.Concat(sign, parameters)...)
	value := one(t, root, ds, "SignatureValue")
	peer := read(t, opensslSignature)
	if text(value) != base64String(peer) {
		t.Fatalf("OpenSSL %s XML signature differs", instance)
	}
	check := func(b []byte, valid bool) {
		t.Helper()
		setText(value, base64String(b))
		doc := xmlDoc(t, xmlBytes(t, signed))
		result, err := xmldsig.Verify(t.Context(), doc, signer.Public(), xmldsig.VerifyOptions{Policy: policy})
		if valid != (err == nil) || valid != (result != nil) {
			t.Fatalf("%s: expected valid=%v, got %v", instance, valid, err)
		}
	}
	check(peer, true)
	check(peer[:len(peer)-1], false)
}

func generateEdDSAInteropKey(t *testing.T, method string) (crypto.Signer, []byte) {
	t.Helper()
	if method == xmldsig.Ed25519ctx || method == xmldsig.Ed25519 || method == xmldsig.Ed25519ph {
		_, signer, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}

		raw, err := x509.MarshalPKCS8PrivateKey(signer)
		if err != nil {
			t.Fatal(err)
		}

		return signer, raw
	}

	_, signer, err := ed448.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	raw, err := ed448key.MarshalPrivateKey(signer)
	if err != nil {
		t.Fatal(err)
	}

	return signer, raw
}
