//go:build interop

package interop_test

import (
	"bytes"
	"crypto/ecdh"
	"crypto/fips140"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/xmlenc"
)

func TestECDHPBKDF2OpenSSL(t *testing.T) {
	selected(t, "portable")

	if fips140.Enforced() {
		t.Skip("the AES-GCM XML cipher is unavailable in Go FIPS-only mode")
	}

	fixture := newInteropFixture(t)
	curve := ecdh.P256()
	scalar := make([]byte, 32)
	scalar[31] = 1 // Public test key.
	recipient, err := curve.NewPrivateKey(scalar)
	if err != nil {
		t.Fatal(err)
	}

	private, _ := ecdhPEM(t, fixture, recipient)
	// AGRMNT.9 in the W3C test cases uses HMAC-SHA-256, 2000 iterations,
	// AES-256 Key Wrap and AES-128-GCM. This fixture uses independent keys.
	parameters := xmlenc.PBKDF2Parameters{Salt: []byte("public test salt"), Iterations: 2000, KeyBytes: 32}
	agreement := xmlenc.ECDHOptions{PBKDF2: &parameters}
	session := []byte("test session key")
	wrapped, err := xmlenc.EncryptKey(t.Context(), session, xmlenc.KeyGraphKey{
		Algorithm: xmlenc.AES256KeyWrap, ECDHPublicKey: recipient.PublicKey(), ECDH: &agreement,
	}, xmlenc.EncryptedKeyOptions{Algorithm: xmlenc.AES256KeyWrap})
	if err != nil {
		t.Fatal(err)
	}

	originator := one(t, tree.Root(wrapped), enc, "OriginatorKeyInfo")
	point := one(t, originator, xmlenc.SignatureNamespace11, "PublicKey")
	wrappedValue := one(t, tree.Root(wrapped), enc, "CipherValue")
	generatedPeer, err := curve.NewPublicKey(decode64(t, text(point)))
	if err != nil {
		t.Fatal(err)
	}

	kek, _ := ecdhPBKDF2OpenSSL(t, fixture, private, generatedPeer, parameters)
	unwrapped := ecdhPBKDF2OpenSSLWrap(t, fixture, kek, decode64(t, text(wrappedValue)), "-d")
	if !bytes.Equal(unwrapped, session) {
		t.Fatalf("OpenSSL decrypted session key %x, want %x", unwrapped, session)
	}

	scalar[30], scalar[31] = 1, 123 // The public 379G x-coordinate starts with a zero byte.
	peer, err := curve.NewPrivateKey(scalar)
	if err != nil {
		t.Fatal(err)
	}

	kek, secret := ecdhPBKDF2OpenSSL(t, fixture, private, peer.PublicKey(), parameters)
	if len(secret) != 32 || secret[0] != 0 {
		t.Fatalf("OpenSSL ECDH secret did not preserve the leading zero: %x", secret)
	}

	externalWrapped := ecdhPBKDF2OpenSSLWrap(t, fixture, kek, session, "-e")
	setText(point, base64String(peer.PublicKey().Bytes()))
	setText(wrappedValue, base64String(externalWrapped))

	plaintext := []byte("OpenSSL ECDH, PBKDF2 and AES-KW")
	dataAlgorithm := xmlenc.CipherOptions{DataAlgorithm: xmlenc.AES128GCM}
	data, err := xmlenc.EncryptBytesWithKey(t.Context(), plaintext, session, xmlenc.SymmetricOptions{Data: dataAlgorithm})
	if err != nil {
		t.Fatal(err)
	}

	dataRoot := tree.Root(data)
	info := &tree.Node{Kind: tree.ElementNode, Name: tree.Name{Space: ds, Local: "KeyInfo"}, Prefix: "ds", NS: []tree.Namespace{{Prefix: "ds", URI: ds}}, Children: []*tree.Node{tree.Root(wrapped)}, Parent: dataRoot}
	dataRoot.Children = slices.Insert(dataRoot.Children, 1, info)
	imported, err := document.Parse(t.Context(), xmlBytes(t, data), document.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}

	got, err := xmlenc.DecryptBytesWithKeyGraph(t.Context(), imported, imported.Root(), xmlenc.KeyGraphOptions{
		Data: dataAlgorithm,
		Keys: []xmlenc.KeyGraphKey{{Algorithm: xmlenc.AES256KeyWrap, ECDHRecipient: recipient, ECDH: &agreement}},
	})
	if err != nil || !bytes.Equal(got, plaintext) {
		t.Fatalf("decrypt with OpenSSL wrapped key = %x, %v", got, err)
	}
}

func ecdhPBKDF2OpenSSL(t *testing.T, fixture *interopFixture, private string, peer *ecdh.PublicKey, options xmlenc.PBKDF2Parameters) (string, []byte) {
	t.Helper()

	der, err := x509.MarshalPKIXPublicKey(peer)
	if err != nil {
		t.Fatal(err)
	}

	public := write(t, filepath.Join(fixture.work, "ecdh-pbkdf2-peer.pem"), pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	secret, _ := command(t, fixture, true, nil, "openssl", "pkeyutl", "-derive", "-inkey", private, "-peerkey", public)
	key, _ := command(t, fixture, true, nil, "openssl", "kdf", "-keylen", strconv.Itoa(options.KeyBytes),
		"-kdfopt", "digest:sha256", "-kdfopt", "hexpass:"+hex.EncodeToString(secret),
		"-kdfopt", "hexsalt:"+hex.EncodeToString(options.Salt), "-kdfopt", "iter:"+strconv.Itoa(options.Iterations), "PBKDF2")

	return strings.ReplaceAll(string(bytes.TrimSpace(key)), ":", ""), secret
}

func ecdhPBKDF2OpenSSLWrap(t *testing.T, fixture *interopFixture, kek string, input []byte, mode string) []byte {
	t.Helper()

	in := write(t, filepath.Join(fixture.work, "wrap-input"), input)
	out := filepath.Join(fixture.work, "wrap-output")
	command(t, fixture, true, nil, "openssl", "enc", mode, "-id-aes256-wrap", "-K", kek, "-iv", "A6A6A6A6A6A6A6A6", "-in", in, "-out", out)

	return read(t, out)
}
