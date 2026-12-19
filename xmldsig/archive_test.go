package xmldsig_test

import (
	"bytes"
	"crypto"
	"crypto/fips140"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/skarm/xmlsec/xmldsig"
)

type archiveFixture struct {
	key    crypto.PublicKey
	der    []byte
	method string
}

func (a archiveFixture) Public() crypto.PublicKey { return a.key }
func (a archiveFixture) SignArchivePair(method string, info []byte) ([]byte, error) {
	if method != a.method || string(info) != "XMLDSig archive" {
		return nil, errors.New("wrong provider input")
	}
	return a.der, nil
}

func archiveVectors(t *testing.T) map[string]archiveFixture {
	t.Helper()
	data, err := os.ReadFile("testdata/archive.txt")
	if err != nil {
		t.Fatal(err)
	}
	vectors := make(map[string]archiveFixture)
	for line := range strings.Lines(string(data)) {
		f := strings.Fields(line)
		if len(f) != 3 {
			t.Fatal("bad fixture")
		}
		spki, err := base64.StdEncoding.DecodeString(f[1])
		if err != nil {
			t.Fatal(err)
		}
		key, err := x509.ParsePKIXPublicKey(spki)
		if err != nil {
			t.Fatal(err)
		}
		sig, err := base64.StdEncoding.DecodeString(f[2])
		if err != nil {
			t.Fatal(err)
		}
		vectors[f[0]] = archiveFixture{key: key, der: sig}
	}
	return vectors
}

func TestArchiveRSA1024BC(t *testing.T) {
	if fips140.Enabled() {
		t.Skip("historical fixtures")
	}
	v := archiveVectors(t)
	for name, method := range map[string]string{"SHA1withRSA": xmldsig.RSASHA1, "SHA256withRSA": xmldsig.RSASHA256} {
		a := v[name]
		key := a.key.(*rsa.PublicKey)
		info := []byte("XMLDSig archive")
		if err := xmldsig.VerifyArchivedRSA1024(info, a.der, key, method); err != nil {
			t.Fatal(name, err)
		}
		if xmldsig.VerifyArchivedRSA1024(nil, a.der, key, method) == nil || xmldsig.VerifyMessage(t.Context(), info, a.der, key, method, xmldsig.DefaultPolicy()) == nil {
			t.Fatal(name)
		}
	}
}

func TestArchivePairsBC(t *testing.T) {
	if fips140.Enabled() {
		t.Skip("historical fixtures")
	}
	v := archiveVectors(t)
	for name, method := range map[string]string{"SHA1withECDSA": xmldsig.ECDSASHA1, "SHA1withDSA": xmldsig.DSASHA1, "RIPEMD160withECDSA": xmldsig.ECDSARIPEMD160, "WhirlpoolwithECDSA": xmldsig.ECDSAWhirlpool} {
		t.Run(name, func(t *testing.T) {
			a := v[name]
			a.method = method
			info := []byte("XMLDSig archive")
			raw, err := xmldsig.SignArchivePair(info, method, a)
			want := 64
			if method == xmldsig.DSASHA1 {
				want = 40
			}
			if err != nil || len(raw) != want {
				t.Fatal(err, len(raw))
			}
			if xmldsig.VerifyArchivePair(nil, raw, a.key, method) == nil || xmldsig.VerifyArchivePair(info, raw[1:], a.key, method) == nil {
				t.Fatal("accepted invalid signature")
			}
			a.der = append(a.der, 0)
			if _, err = xmldsig.SignArchivePair(info, method, a); err == nil {
				t.Fatal("trailing DER")
			}
		})
	}
}

func TestArchiveRSABC(t *testing.T) {
	if fips140.Enabled() {
		t.Skip("historical fixtures")
	}
	v := archiveVectors(t)
	for name, method := range map[string]string{"MD5withRSA": xmldsig.RSAMD5, "RIPEMD160withRSA": xmldsig.RSARIPEMD160, "WhirlpoolwithRSA": xmldsig.RSAWhirlpool} {
		a := v[name]
		key := a.key.(*rsa.PublicKey)
		info := []byte("XMLDSig archive")
		a.method = method
		got, err := xmldsig.SignArchiveRSA(info, method, a)
		if err != nil || !bytes.Equal(got, a.der) {
			t.Fatal(name, err)
		}
		if err := xmldsig.VerifyArchiveRSA(info, a.der, key, method); err != nil {
			t.Fatal(name, err)
		}
		if xmldsig.VerifyArchiveRSA(nil, a.der, key, method) == nil || xmldsig.VerifyArchiveRSA(info, a.der[1:], key, method) == nil {
			t.Fatal(name)
		}
	}
}

func TestArchiveMD5RFC(t *testing.T) {
	if fips140.Enabled() {
		t.Skip("historical fixtures")
	}
	sum, err := xmldsig.ArchiveMD5([]byte("abc"))
	if err != nil || hex.EncodeToString(sum) != "900150983cd24fb0d6963f7d28e17f72" {
		t.Fatal(err, sum)
	}
	key := bytes.Repeat([]byte{0x0b}, 16)
	for n, want := range map[int]string{0: "9294727a3638bb1c13f48ef8158bfc9d", 80: "9294727a3638bb1c13f4", 81: "9294727a3638bb1c13f480", 112: "9294727a3638bb1c13f48ef8158b"} {
		tag, err := xmldsig.ArchiveHMACMD5([]byte("Hi There"), key, n)
		if err != nil || hex.EncodeToString(tag) != want {
			t.Fatal(n, err, tag)
		}
	}
	for _, n := range []int{-1, 79, 129} {
		if _, err = xmldsig.ArchiveHMACMD5(nil, key, n); err == nil {
			t.Fatal(n)
		}
	}
}

type forbiddenArchiveProvider struct{ archiveFixture }

func (forbiddenArchiveProvider) Public() crypto.PublicKey {
	panic("provider accessed while FIPS mode forbids signing")
}

func TestArchivePolicy(t *testing.T) {
	if _, err := xmldsig.SignArchivePair(nil, "", nil); err == nil {
		t.Fatal("missing provider")
	}
	if xmldsig.VerifyArchivedRSA1024(nil, nil, nil, xmldsig.RSASHA1) == nil || xmldsig.VerifyArchiveRSA(nil, nil, nil, xmldsig.RSAMD5) == nil {
		t.Fatal("missing key")
	}
	if fips140.Enabled() {
		_, digest := xmldsig.ArchiveMD5(nil)
		_, tag := xmldsig.ArchiveHMACMD5(nil, nil, 128)
		_, pair := xmldsig.SignArchivePair(nil, xmldsig.DSASHA1, forbiddenArchiveProvider{})
		_, rsaSign := xmldsig.SignArchiveRSA(nil, xmldsig.RSAMD5, nil)
		for _, err := range []error{
			digest, tag, pair, rsaSign,
			xmldsig.VerifyArchivedRSA1024(nil, nil, nil, xmldsig.RSASHA256),
			xmldsig.VerifyArchiveRSA(nil, nil, nil, xmldsig.RSAWhirlpool),
			xmldsig.VerifyArchivePair(nil, nil, nil, xmldsig.ECDSASHA1),
			xmldsig.VerifyArchivePSS(nil, nil, nil, xmldsig.RSAPSSSHA1, nil),
		} {
			if !errors.Is(err, xmldsig.ErrPolicy) {
				t.Fatal(err)
			}
		}
	}
}

func (a archiveFixture) PublicRSA() *rsa.PublicKey { return a.key.(*rsa.PublicKey) }
func (a archiveFixture) SignRSA(method string, info []byte, p *xmldsig.ArchivePSS) ([]byte, error) {
	if p != nil {
		return nil, errors.New("unexpected PSS")
	}
	return a.SignArchivePair(method, info)
}

func (a archiveFixture) VerifyPSS(*rsa.PublicKey, []byte, []byte, xmldsig.ArchivePSS) error {
	return errors.New("unexpected PSS")
}

func TestArchivePSSMethods(t *testing.T) {
	if fips140.Enabled() {
		t.Skip("historical fixtures")
	}
	key := archiveVectors(t)["MD5withRSA"].PublicRSA()
	for suffix, size := range map[string]int{"md2": 16, "md5": 16, "sha1": 20, "ripemd128": 16, "ripemd160": 20, "whirlpool": 64} {
		method := "http://www.w3.org/2007/05/xmldsig-more#" + suffix + "-rsa-MGF1"
		called := false
		verify := func(k *rsa.PublicKey, msg, sig []byte, p xmldsig.ArchivePSS) error {
			called = true
			if k != key || string(msg) != "data" || len(sig) != key.Size() || p.SaltLength != size || p.Trailer != 188 || strings.ReplaceAll(strings.ToLower(p.Hash), "-", "") != suffix {
				t.Fatal(method, p)
			}
			return xmldsig.ErrSignature
		}
		value := make([]byte, key.Size())
		err := xmldsig.VerifyArchivePSS([]byte("data"), value, key, method, verify)
		if !called || !errors.Is(err, xmldsig.ErrSignature) {
			t.Fatal(method, err)
		}
		called = false
		if xmldsig.VerifyArchivePSS(nil, value, key, method+" ", verify) == nil || xmldsig.VerifyArchivePSS(nil, value[1:], key, method, verify) == nil || called {
			t.Fatal(method)
		}
	}
}
