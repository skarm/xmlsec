//go:build interop

package xmldsig_test

import (
	"crypto/fips140"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/skarm/xmlsec/c14n"

	"github.com/skarm/xmlsec/xmldsig"
)

func TestSignaturePeer(t *testing.T) {
	for _, c := range signatureCases(t) {
		t.Run(c.method, func(t *testing.T) {
			raw := coreXML(t, c.build(t))
			dir := t.TempDir()
			key := filepath.Join(dir, "key")
			file := filepath.Join(dir, "signed.xml")
			flag, data := "--hmac-key", testMACKey()
			if c.key != nil {
				der, err := x509.MarshalPKIXPublicKey(c.key.Public())
				if err != nil {
					t.Fatal(err)
				}
				flag, data = "--pubkey-pem", pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
			}
			if err := os.WriteFile(key, data, 0o600); err != nil {
				t.Fatal(err)
			}
			for i, input := range []string{raw, strings.Replace(raw, "original", "changed", 1), strings.Replace(raw, "<?check original?>", "<?check changed?>", 1), alterSignature(t, raw)} {
				if err := os.WriteFile(file, []byte(input), 0o600); err != nil {
					t.Fatal(err)
				}
				out, err := exec.CommandContext(t.Context(), "xmlsec1", "--verify", "--lax-key-search", "--enabled-reference-uris", "same-doc", flag, key, file).CombinedOutput()
				reason := []string{"", "REFERENCE", "REFERENCE", "SIGNATURE"}[i]
				if (err == nil) != (i == 0) || i != 0 && !strings.Contains(string(out), "Failure reason: "+reason) {
					t.Fatalf("case %d: %v: %s", i, err, out)
				}
			}
		})
	}
}

func TestSignatureSchema(t *testing.T) {
	schema := os.Getenv("XMLDSIG_SCHEMA")
	if schema == "" {
		t.Skip("set XMLDSIG_SCHEMA to the W3C XMLDSig 1.1 core schema")
	}
	b, err := os.ReadFile(schema)
	if err != nil || fmt.Sprintf("%x", sha256.Sum256(b)) != "d102ad3df7664c307e0c2c776ba4a90513b1969974d8a940bae1a77f9f21e15d" {
		t.Fatalf("unexpected XMLDSIG_SCHEMA: %v", err)
	}
	check := func(s string, want bool) {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), "xmllint", "--nonet", "--noout", "--schema", schema, "-")
		cmd.Stdin = strings.NewReader(s)
		out, err := cmd.CombinedOutput()
		if (err == nil) != want || !want && !strings.Contains(string(out), "fails to validate") {
			t.Errorf("%v %s: %s", err, out, s)
		}
	}
	for _, c := range signatureCases(t) {
		check(coreXML(t, c.build(t)), true)
	}
	check(propertiesXML, true)
	for _, s := range append(invalidTemplates(), badProperties()...) {
		check(s, false)
	}
	check(`<ds:Manifest xmlns:ds="`+ds4+`">`+coreRef("#o")+`</ds:Manifest>`, true)
	check(`<ds:Manifest xmlns:ds="`+ds4+`"/>`, false)
	check(`<ds:SignatureMethod xmlns:ds="`+ds4+`" Algorithm="`+xmldsig.HMACSHA256+`"><ds:HMACOutputLength>128</ds:HMACOutputLength></ds:SignatureMethod>`, true)
	check(`<ds:SignatureMethod xmlns:ds="`+ds4+`" Algorithm="`+xmldsig.HMACSHA256+`"><ds:HMACOutputLength>1.5</ds:HMACOutputLength></ds:SignatureMethod>`, false)
}

func TestSignatureOctetsOpenSSL(t *testing.T) {
	c := signatureCase{xmldsig.RSASHA224, xmldsig.SHA256, rsaKey(t)}
	_, data, sig := aliasInput(t, c)
	dir := t.TempDir()
	der, err := x509.MarshalPKIXPublicKey(c.key.Public())
	if err != nil {
		t.Fatal(err)
	}
	pub := filepath.Join(dir, "public.pem")
	value := filepath.Join(dir, "signature")
	if err := os.WriteFile(pub, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(value, sig, 0o600); err != nil {
		t.Fatal(err)
	}
	for i, s := range []string{string(data), strings.Replace(string(data), oldRSA, c.method, 1)} {
		cmd := exec.CommandContext(t.Context(), "openssl", "dgst", "-sha224", "-verify", pub, "-signature", value)
		cmd.Stdin = strings.NewReader(s)
		if out, err := cmd.CombinedOutput(); (err == nil) != (i == 0) {
			t.Fatalf("%v %s", err, out)
		}
	}
	cmd := exec.CommandContext(t.Context(), "openssl", "dgst", "-sha256", "-mac", "HMAC", "-macopt", fmt.Sprintf("hexkey:%x", testMACKey()))
	cmd.Stdin = strings.NewReader("vector 88")
	if out, err := cmd.CombinedOutput(); err != nil || !strings.HasSuffix(strings.TrimSpace(string(out)), "005dbc202a6550a9f33d5c04151733c5f2ac92b6ca3657d1b98db5942e3c3bfe") {
		t.Fatalf("%v %s", err, out)
	}
}

func TestNFCPeer(t *testing.T) {
	args := make([]string, 1, 1+2*len(nfcInputs()))
	args[0] = "testdata/NormalForm.java"
	for _, s := range nfcInputs() {
		args = append(args, s, strings.ReplaceAll(s, "é", "e\u0301"))
	}
	out, err := exec.CommandContext(t.Context(), "java", args...).CombinedOutput()
	if err != nil || strings.TrimSpace(string(out)) != strings.Repeat("10", len(nfcInputs())) {
		t.Fatalf("%v %s", err, out)
	}
}

func TestLegacyECDSAXMLSec(t *testing.T) {
	if fips140.Enabled() {
		t.Skip("SHA-1 disabled in FIPS mode")
	}
	dir := t.TempDir()
	key := coreEC(t)
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "ephemeral.pem")
	if err := os.WriteFile(file, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	d := coreParse(t, coreTemplate("s", xmldsig.ECDSASHA1, c14n.Exclusive, coreRef(dataReferenceURI, c14n.Exclusive), signedObject))
	c := signatureCase{xmldsig.ECDSASHA1, xmldsig.SHA256, key}
	opt := c.options()
	opt.Policy.AllowLegacySigning = true
	if _, err := xmldsig.SignTemplate(t.Context(), d, d.Root(), key, xmldsig.TemplateSignOptions{Validation: opt}); !errors.Is(err, xmldsig.ErrPolicy) {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "template.xml")
	if err := os.WriteFile(path, []byte(coreXML(t, d)), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.CommandContext(t.Context(), "xmlsec1", "--sign", "--lax-key-search", "--privkey-pem", file, path).Output()
	if err != nil {
		t.Fatalf("%v %s", err, out)
	}
	signed := coreParse(t, string(out))
	if err := c.verify(t, signed, c.options()); err != nil {
		t.Fatal(err)
	}
	if c.verify(t, signed, xmldsig.SignatureOptions{}) == nil || c.verify(t, coreParse(t, alterSignature(t, string(out))), opt) == nil {
		t.Error("legacy policy or signature check failed")
	}
}

func TestOptionalMACOpenSSL(t *testing.T) {
	d, key, _ := polyDocument(t)
	var data strings.Builder
	if err := c14n.WriteElement(t.Context(), &data, d.Root().Children()[0], c14n.Options{Algorithm: c14n.Exclusive}); err != nil {
		t.Fatal(err)
	}
	// Ephemeral local test key only. No application secrets are passed to the CLI.
	cmd := exec.CommandContext(t.Context(), "openssl", "mac", "-binary", "-macopt", fmt.Sprintf("hexkey:%x", key), "POLY1305")
	cmd.Stdin = strings.NewReader(data.String())
	got, err := cmd.Output()
	if err != nil || base64.StdEncoding.EncodeToString(got) != d.Root().Children()[1].Text() {
		t.Fatal("Poly1305 mismatch", err)
	}
	cmd = exec.CommandContext(t.Context(), "openssl", "dgst", "-ripemd160", "-mac", "HMAC", "-macopt", fmt.Sprintf("hexkey:%x", testMACKey()))
	cmd.Stdin = strings.NewReader("sample")
	if out, err := cmd.CombinedOutput(); err != nil || !strings.HasSuffix(strings.TrimSpace(string(out)), "4e74cd57c2b0652951e12b9a3cea142ff5ab61a1") {
		t.Fatalf("%v %s", err, out)
	}
}

func TestDSAXMLPeer(t *testing.T) {
	if fips140.Enabled() {
		t.Skip("DSA disabled in FIPS mode")
	}
	// Digest and SignedInfo are independent of the key. A temporary RSA
	// signature provides the digest of the same Object before changing methods.
	sample := signatureCase{xmldsig.RSASHA256, xmldsig.SHA256, rsaKey(t)}
	xml := strings.Replace(coreXML(t, sample.build(t)), sample.method, xmldsig.DSASHA256, 1)
	d := coreParse(t, xml)
	var data strings.Builder
	if err := c14n.WriteElement(t.Context(), &data, d.Root().Children()[0], c14n.Options{Algorithm: c14n.Exclusive}); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	input := filepath.Join(dir, "signed-info.xml")
	msg := []byte(data.String())
	if err := os.WriteFile(input, msg, 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.CommandContext(t.Context(), "java", "testdata/DSAVectors.java", input).Output()
	if err != nil {
		t.Fatal(err)
	}
	fields := strings.Fields(string(out))
	if len(fields) != 6 {
		t.Fatal(len(fields))
	}
	for _, i := range []int{2, 4} {
		der, err := base64.StdEncoding.DecodeString(fields[i])
		if err != nil {
			t.Fatal(err)
		}
		pub, err := x509.ParsePKIXPublicKey(der)
		if err != nil {
			t.Fatal(err)
		}
		value, err := base64.StdEncoding.DecodeString(fields[i+1])
		if err != nil {
			t.Fatal(err)
		}
		c := signatureCase{xmldsig.DSASHA256, xmldsig.SHA256, vectorSigner{pub, value, msg}}
		signed := c.build(t)
		if err := c.verify(t, signed, c.options()); err != nil {
			t.Fatal(err)
		}
		key, file := filepath.Join(dir, "key.pem"), filepath.Join(dir, "signed.xml")
		if err := os.WriteFile(key, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(coreXML(t, signed)), 0o600); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.CommandContext(t.Context(), "xmlsec1", "--verify", "--lax-key-search", "--enabled-reference-uris", "same-doc", "--pubkey-pem", key, file).CombinedOutput(); err != nil {
			t.Fatalf("%v %s", err, out)
		}
	}
}
