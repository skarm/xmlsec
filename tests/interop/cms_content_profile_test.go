//go:build interop

package interop_test

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"math/big"
	"path/filepath"
	"testing"
	"time"

	"github.com/skarm/xmlsec/cms"
	"github.com/skarm/xmlsec/internal/der"
)

func TestCMSDigestedDataOpenSSL(t *testing.T) {
	selected(t, "portable")
	fixture := newInteropFixture(t)
	dir := t.TempDir()
	content := []byte("Independent CMS digest\x00\r\n")
	payload := write(t, filepath.Join(dir, "content.bin"), content)
	reference := filepath.Join(dir, "openssl.der")
	command(t, fixture, true, nil, "openssl", "cms", "-digest_create", "-binary", "-md", "sha384", "-in", payload, "-outform", "DER", "-out", reference)

	parsed, err := cms.ParseDigestedData(t.Context(), read(t, reference), cms.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	if verified, err := parsed.Check(t.Context(), nil); err != nil || !bytes.Equal(verified, content) {
		t.Fatalf("Go verification of OpenSSL digest = %q, %v", verified, err)
	}

	output, err := cms.Digest(t.Context(), content, cms.DigestOptions{Hash: crypto.SHA512})
	if err != nil {
		t.Fatal(err)
	}
	generated := write(t, filepath.Join(dir, "go.der"), output)
	checked := filepath.Join(dir, "verified.bin")
	command(t, fixture, true, nil, "openssl", "cms", "-digest_verify", "-binary", "-inform", "DER", "-in", generated, "-out", checked)
	if contentChecked := read(t, checked); !bytes.Equal(contentChecked, content) {
		t.Fatalf("OpenSSL verified content = %q, want %q", contentChecked, content)
	}
}

func TestCMSAuthenticatedDataOpenSSLKeysAndMAC(t *testing.T) {
	selected(t, "portable")
	fixture := newInteropFixture(t)
	dir := t.TempDir()
	key := generateKey(t, dir, nameRSASHA256)
	now := time.Now().UTC()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(29), Subject: pkix.Name{CommonName: "CMS MAC recipient"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageKeyEncipherment,
	}
	cert, _, _ := certificateFiles(t, dir, "mac-recipient", template, template, key.signer, key.signer)
	decrypter, ok := key.signer.(crypto.Decrypter)
	if !ok {
		t.Fatalf("RSA key type = %T", key.signer)
	}
	content := []byte("Independent CMS MAC input")
	contentPath := write(t, filepath.Join(dir, "content.bin"), content)
	t.Run("Go container", func(t *testing.T) {
		raw, err := cms.Authenticate(t.Context(), content, []cms.KeyTransportRecipient{{CertificateDER: cert.Raw}}, cms.AuthenticateOptions{})
		if err != nil {
			t.Fatal(err)
		}
		certFile := write(t, filepath.Join(dir, "go-authenticated.der"), raw)
		listing, _ := command(t, fixture, true, nil, "openssl", "cms", "-cmsout", "-print", "-inform", "DER", "-in", certFile)
		if !bytes.Contains(listing, []byte("(1.2.840.113549.1.9.16.1.2)")) {
			t.Fatalf("OpenSSL decoded a different content type:\n%s", listing)
		}
		cmsAuthCheckWithOpenSSL(t, fixture, dir, raw, key.private)
	})
	t.Run("OpenSSL transport and MAC", func(t *testing.T) {
		secret := bytes.Repeat([]byte{0x2d}, 32)
		raw := cmsAuthFixtureWithOpenSSL(t, fixture, dir, content, contentPath, key.public, cert, secret, "direct")
		parsed, err := cms.ParseAuthenticatedData(t.Context(), raw, cms.Limits{})
		if err != nil {
			t.Fatal(err)
		}
		verified, err := parsed.Verify(t.Context(), cms.KeyTransportKey{CertificateDER: cert.Raw, PrivateKey: decrypter}, cms.AuthenticatedVerifyOptions{DirectMAC: true})
		if err != nil || !bytes.Equal(verified.Content(), content) {
			t.Fatalf("Go verification of OpenSSL primitives = %v, %v", verified != nil, err)
		}
	})
	for _, mode := range []string{"protected", "wrong digest", "wrong MAC", "wrong tag"} {
		t.Run(mode, func(t *testing.T) {
			secret := bytes.Repeat([]byte{0x5d}, 32)
			raw := cmsAuthFixtureWithOpenSSL(t, fixture, dir, content, contentPath, key.public, cert, secret, mode)
			parsed, err := cms.ParseAuthenticatedData(t.Context(), raw, cms.Limits{})
			var result *cms.AuthenticatedContent
			if err == nil {
				result, err = parsed.Verify(t.Context(), cms.KeyTransportKey{CertificateDER: cert.Raw, PrivateKey: decrypter}, cms.AuthenticatedVerifyOptions{})
			}
			ok := mode == "protected"
			if (err == nil) != ok || (result != nil) != ok || ok && !bytes.Equal(result.Content(), content) {
				t.Fatal(err)
			}
		})
	}
}

func cmsAuthCheckWithOpenSSL(t *testing.T, fixture *interopFixture, dir string, raw []byte, private string) {
	t.Helper()

	var wire struct {
		Type asn1.ObjectIdentifier
		Body struct {
			Version    int
			Recipients []struct {
				Version   int
				RID       asn1.RawValue
				Algorithm asn1.RawValue
				Wrapped   []byte
			} `asn1:"set"`
			Algorithm asn1.RawValue
			Digest    asn1.RawValue
			Content   asn1.RawValue
			Attrs     asn1.RawValue
			MAC       []byte
		} `asn1:"explicit,tag:0"`
	}
	if rest, err := asn1.Unmarshal(raw, &wire); err != nil || len(rest) != 0 || len(wire.Body.Recipients) != 1 {
		t.Fatalf("AuthenticatedData ASN.1: %v", err)
	}
	if wire.Body.Attrs.Class != asn1.ClassContextSpecific || wire.Body.Attrs.Tag != 2 || !wire.Body.Attrs.IsCompound {
		t.Fatal("invalid IMPLICIT authenticated attribute set")
	}
	wrapped := write(t, filepath.Join(dir, "wrapped-go.bin"), wire.Body.Recipients[0].Wrapped)
	keyPath := filepath.Join(dir, "unwrapped-openssl.bin")
	command(t, fixture, true, nil, "openssl", "pkeyutl", "-decrypt", "-inkey", private, "-in", wrapped, "-out", keyPath,
		"-pkeyopt", "rsa_padding_mode:oaep", "-pkeyopt", "rsa_oaep_md:sha256", "-pkeyopt", "rsa_mgf1_md:sha256")
	macInput := bytes.Clone(wire.Body.Attrs.FullBytes)
	macInput[0] = 0x31
	path := write(t, filepath.Join(dir, "go-mac-input.bin"), macInput)
	external := cmsAuthOpenSSLMAC(t, fixture, dir, path, read(t, keyPath))
	if !bytes.Equal(external, wire.Body.MAC) {
		t.Fatalf("OpenSSL HMAC over DER authenticated attributes = %x, want %x", external, wire.Body.MAC)
	}
}

func cmsAuthFixtureWithOpenSSL(t *testing.T, fixture *interopFixture, dir string, content []byte, contentPath, public string, cert *x509.Certificate, secret []byte, mode string) []byte {
	t.Helper()

	keyPath := write(t, filepath.Join(dir, "mac-key.bin"), secret)
	wrapped := filepath.Join(dir, "wrapped-openssl.bin")
	command(t, fixture, true, nil, "openssl", "pkeyutl", "-encrypt", "-pubin", "-inkey", public, "-in", keyPath, "-out", wrapped,
		"-pkeyopt", "rsa_padding_mode:oaep", "-pkeyopt", "rsa_oaep_md:sha256", "-pkeyopt", "rsa_mgf1_md:sha256")

	digestAlgorithm := der.Seq(der.OID(asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}))
	mgf := der.Seq(der.OID(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 8}), digestAlgorithm)
	oaep := der.Seq(der.OID(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 7}), der.Seq(der.Ctx(0, digestAlgorithm), der.Ctx(1, mgf)))
	serial, err := asn1.Marshal(cert.SerialNumber)
	if err != nil {
		t.Fatal(err)
	}
	recipient := der.Seq(der.Int(0), der.Seq(cert.RawIssuer, serial), oaep, der.Octets(read(t, wrapped)))
	algorithm := der.Seq(der.OID(asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 9}))
	encap := der.Seq(der.OID(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}), der.Ctx(0, der.Octets(content)))
	var hashField, attrs []byte
	if mode != "direct" {
		sum, _ := command(t, fixture, true, nil, "openssl", "dgst", "-sha256", "-binary", contentPath)
		if len(sum) != 32 {
			t.Fatal("digest")
		}
		macID := bytes.Clone(algorithm)
		macID[0] = 0xa2
		protectedHash := bytes.Clone(digestAlgorithm)
		if mode == "wrong MAC" {
			macID[len(macID)-1] = 10
		}
		if mode == "wrong digest" {
			protectedHash[len(protectedHash)-1] = 2
		}
		attribute := func(arc int, value []byte) []byte {
			return der.Seq(der.OID(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, arc}), der.Set(value))
		}
		set := der.Set(attribute(3, der.OID(cms.DataOID())), attribute(4, der.Octets(sum)), attribute(52, der.Seq(protectedHash, macID)))
		hashField = bytes.Clone(digestAlgorithm)
		hashField[0] = 0xa1
		attrs = bytes.Clone(set)
		attrs[0] = 0xa2
		if mode == "wrong tag" {
			set = attrs
		}
		contentPath = write(t, filepath.Join(dir, "attrs.bin"), set)
	}
	mac := cmsAuthOpenSSLMAC(t, fixture, dir, contentPath, secret)
	body := der.Seq(der.Int(0), der.Set(recipient), algorithm, hashField, encap, attrs, der.Octets(mac))
	return der.Seq(der.OID(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 1, 2}), der.Ctx(0, body))
}

func cmsAuthOpenSSLMAC(t *testing.T, fixture *interopFixture, dir, input string, secret []byte) []byte {
	t.Helper()
	output := filepath.Join(dir, "mac-openssl.bin")
	command(t, fixture, true, nil, "openssl", "mac", "-digest", "SHA256", "-macopt", "hexkey:"+hex.EncodeToString(secret), "-binary", "-in", input, "-out", output, "HMAC")
	return read(t, output)
}
