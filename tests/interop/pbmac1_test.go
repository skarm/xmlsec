//go:build interop

package interop_test

import (
	"bytes"
	"crypto"
	"crypto/fips140"
	"encoding/asn1"
	"encoding/hex"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/skarm/xmlsec/internal/der"
	"github.com/skarm/xmlsec/keys"
)

const pbmac1InteropPassword = "public PBMAC1 password"

func TestPBMAC1SHA3OpenSSL(t *testing.T) {
	selected(t, "portable")
	fixture := newInteropFixture(t)
	key := generateKey(t, fixture.work, nameECDSASHA256)
	pwFile := write(t, filepath.Join(fixture.work, "password.txt"), []byte(pbmac1InteropPassword+"\n"))
	pwArgument := passwordFilePrefix + pwFile
	opensslPFX := filepath.Join(fixture.work, "openssl-sha3.p12")
	command(t, fixture, true, nil, "openssl", namePKCS12,
		flagExportPKCS12, flagInkey, key.private, flagIn, key.certificate, flagOut, opensslPFX,
		flagPasswordOut, pwArgument, flagKDFIterations, protectedKeyIterations, flagPBMAC1,
		flagPBMAC1Digest, "SHA3-384", flagMACAlgorithm, "SHA3-256")

	parsed, err := keys.ParsePKCS12(t.Context(), read(t, opensslPFX), []byte(pbmac1InteropPassword), keys.Limits{})
	if err != nil || parsed == nil || !bytes.Equal(parsed.Certificate.Raw, key.cert.Raw) {
		t.Fatalf("Go import of OpenSSL SHA-3 PBMAC1 = %v, %v", parsed != nil, err)
	}

	identity := keys.PKCS12Identity{PrivateKey: key.signer, Certificate: key.cert}
	output, err := keys.MarshalPKCS12(t.Context(), identity, []byte(pbmac1InteropPassword), keys.PKCS12Options{
		Encryption: keys.EncryptionOptions{Iterations: 2048},
		PBMAC1:     keys.PBMAC1Options{Hash: crypto.SHA3_256, PBKDF2Hash: crypto.SHA3_384},
	}, keys.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	outputPath := write(t, filepath.Join(fixture.work, "go-sha3.p12"), output)
	command(t, fixture, true, nil, "openssl", namePKCS12, flagIn, outputPath, "-passin", pwArgument, "-noout")
}

func TestPBMAC1ScryptOpenSSLPrimitives(t *testing.T) {
	selected(t, "portable")
	if fips140.Enabled() {
		t.Skip("scrypt is unavailable in FIPS mode")
	}
	fixture := newInteropFixture(t)
	key := generateKey(t, fixture.work, nameECDSASHA256)
	pwFile := write(t, filepath.Join(fixture.work, "password.txt"), []byte(pbmac1InteropPassword+"\n"))
	opensslPath := filepath.Join(fixture.work, "openssl-pbes2.p12")
	command(t, fixture, true, nil, "openssl", namePKCS12, flagExportPKCS12, flagInkey, key.private, flagIn, key.certificate,
		flagOut, opensslPath, flagPasswordOut, passwordFilePrefix+pwFile, flagKDFIterations, protectedKeyIterations)

	cost := keys.ScryptOptions{N: 16384, R: 8, P: 1}
	opensslRaw := read(t, opensslPath)
	outer := pkcs12InteropFields(t, opensslRaw)
	authSafe := pbmac1InteropAuthSafe(t, outer)
	salt := []byte("public independent scrypt salt")
	openSSLMAC := openSSLScryptMAC(t, fixture, salt, cost, authSafe)
	kdfOID := asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11591, 4, 11}
	kdf := der.Seq(der.OID(kdfOID), der.Seq(der.Octets(salt), der.Int(cost.N), der.Int(cost.R), der.Int(cost.P), der.Int(crypto.SHA256.Size())))
	hash := der.Seq(der.OID(asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 9}))
	macAlg := der.Seq(der.OID(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 14}), der.Seq(kdf, hash))
	macData := der.Seq(der.Seq(macAlg, der.Octets(openSSLMAC)), der.Octets(salt))
	wire := der.Seq(outer[0].FullBytes, outer[1].FullBytes, macData)
	parsed, err := keys.ParsePKCS12(t.Context(), wire, []byte(pbmac1InteropPassword), keys.Limits{})
	if err != nil || parsed == nil || !bytes.Equal(parsed.Certificate.Raw, key.cert.Raw) {
		t.Fatalf("Go import of independently derived scrypt PBMAC1 = %v, %v", parsed != nil, err)
	}

	identity := keys.PKCS12Identity{PrivateKey: key.signer, Certificate: key.cert}
	output, err := keys.MarshalPKCS12(t.Context(), identity, []byte(pbmac1InteropPassword), keys.PKCS12Options{
		Encryption: keys.EncryptionOptions{Iterations: 2048},
		PBMAC1:     keys.PBMAC1Options{Scrypt: &cost},
	}, keys.Limits{})
	if err != nil {
		t.Fatal(err)
	}

	verifyGoScryptWithOpenSSL(t, fixture, output, kdfOID, cost)
}

func verifyGoScryptWithOpenSSL(t *testing.T, fixture *interopFixture, raw []byte, kdfOID asn1.ObjectIdentifier, cost keys.ScryptOptions) {
	t.Helper()
	root := pkcs12InteropFields(t, raw)
	macData := pkcs12InteropFields(t, root[2].FullBytes)
	digestInfo := pkcs12InteropFields(t, macData[0].FullBytes)
	macAlg := pkcs12InteropFields(t, digestInfo[0].FullBytes)
	pbmac := pkcs12InteropFields(t, macAlg[1].FullBytes)
	kdf := pkcs12InteropFields(t, pbmac[0].FullBytes)
	params := pkcs12InteropFields(t, kdf[1].FullBytes)
	if !der.OIDEqual(kdf[0], kdfOID) || len(params) != 5 {
		t.Fatalf("unexpected scrypt AlgorithmIdentifier: %x", pbmac[0].FullBytes)
	}

	for i, expected := range []int{cost.N, cost.R, cost.P, crypto.SHA256.Size()} {
		var n int

		err := der.Decode(params[i+1], &n)
		if err != nil || n != expected {
			t.Fatalf("scrypt param %d = %d, %v; want %d", i+1, n, err, expected)
		}
	}

	actual := openSSLScryptMAC(t, fixture, params[0].Bytes, cost, pbmac1InteropAuthSafe(t, root))
	if !bytes.Equal(actual, digestInfo[1].Bytes) {
		t.Fatal("OpenSSL scrypt and HMAC disagreed with the Go PFX MacData")
	}
}

func pbmac1InteropAuthSafe(t *testing.T, pfx []asn1.RawValue) []byte {
	t.Helper()
	info := pkcs12InteropFields(t, pfx[1].FullBytes)
	content, err := der.Explicit(info[1], 0)
	if err != nil || !der.Is(content, asn1.ClassUniversal, asn1.TagOctetString, false) {
		t.Fatalf("authSafe is not an explicit OCTET STRING: %v", err)
	}

	return content.Bytes
}

func openSSLScryptMAC(t *testing.T, fixture *interopFixture, salt []byte, cost keys.ScryptOptions, authSafe []byte) []byte {
	t.Helper()
	key, _ := command(t, fixture, true, nil, "openssl", "kdf", "-keylen", strconv.Itoa(crypto.SHA256.Size()),
		"-kdfopt", "hexpass:"+hex.EncodeToString([]byte(pbmac1InteropPassword)), "-kdfopt", "hexsalt:"+hex.EncodeToString(salt),
		"-kdfopt", "n:"+strconv.Itoa(cost.N), "-kdfopt", "r:"+strconv.Itoa(cost.R), "-kdfopt", "p:"+strconv.Itoa(cost.P),
		"-binary", "SCRYPT")
	defer clear(key)

	mac, _ := command(t, fixture, true, authSafe, "openssl", "mac", "-digest", "SHA256", "-macopt",
		"hexkey:"+hex.EncodeToString(key), "-binary", "HMAC")

	return mac
}
