//go:build interop

package interop_test

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"
	"path/filepath"
	"testing"
	"time"

	"github.com/skarm/xmlsec/cms"
	"github.com/skarm/xmlsec/internal/testutil/testcert"
)

func TestCMSEnvelopedDataOpenSSL(t *testing.T) {
	selected(t, "portable")
	fixture := newInteropFixture(t)
	first := generateKey(t, fixture.work, nameRSASHA256)
	second := generateKey(t, fixture.work, nameRSASHA384)
	first = cmsOpenSSLRecipient(t, fixture, first, 1)
	second = cmsOpenSSLRecipient(t, fixture, second, 2)
	plain := bytes.Repeat([]byte{0, '\n', '\r', 0x80, 0xff}, 3000)
	source := write(t, filepath.Join(fixture.work, "cms-enveloped-plaintext.bin"), plain)
	goWire := filepath.Join(fixture.work, "cms-go-enveloped.der")
	opensslWire := filepath.Join(fixture.work, "cms-openssl-enveloped.der")

	result, err := cms.Envelop(t.Context(), plain, []cms.KeyTransportRecipient{
		{CertificateDER: first.cert.Raw},
		{CertificateDER: second.cert.Raw, UseSubjectKeyID: true},
	}, cms.EncryptionOptions{})
	if err != nil {
		t.Fatal(err)
	}
	write(t, goWire, result.DER)
	for _, key := range []testKey{first, second} {
		got, _ := command(t, fixture, true, nil, "openssl", "cms", "-decrypt", "-binary", "-inform", "DER", "-in", goWire, "-recip", key.certificate, "-inkey", key.private)
		if !bytes.Equal(got, plain) {
			t.Fatalf("OpenSSL decrypted %d bytes for %s, expected %d", len(got), key.name, len(plain))
		}
	}

	for _, testCase := range []struct {
		name  string
		extra []string
		ber   bool
	}{
		{name: "DER issuer and serial"},
		{name: "DER subject key identifier", extra: []string{"-keyid"}},
		{name: "BER constructed ciphertext", extra: []string{"-stream"}, ber: true},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			args := make([]string, 0, 26+len(testCase.extra))
			args = append(args, "cms", "-encrypt", "-binary", "-aes192", "-in", source, "-outform", "DER", "-out", opensslWire)
			args = append(args, testCase.extra...)
			for _, key := range []testKey{first, second} {
				args = append(args, "-recip", key.certificate, "-keyopt", "rsa_padding_mode:oaep", "-keyopt", "rsa_oaep_md:sha256", "-keyopt", "rsa_mgf1_md:sha256")
			}
			command(t, fixture, true, nil, "openssl", args...)
			raw := read(t, opensslWire)

			parse := cms.ParseEnvelopedData
			if testCase.ber {
				if _, err := parse(t.Context(), raw, cms.Limits{}); !errors.Is(err, cms.ErrSyntax) {
					t.Fatalf("strict DER accepted OpenSSL's BER stream: %v", err)
				}
				parse = cms.ParseEnvelopedDataBER
			}
			container, err := parse(t.Context(), raw, cms.Limits{})
			if err != nil {
				t.Fatal(err)
			}
			for _, key := range []testKey{first, second} {
				got, err := container.DecryptUnauthenticated(t.Context(), cms.KeyTransportKey{
					CertificateDER: key.cert.Raw,
					PrivateKey:     key.signer.(crypto.Decrypter),
				}, nil)
				if err != nil || !bytes.Equal(got, plain) {
					t.Fatalf("Go decrypted %d bytes for %s, expected %d: %v", len(got), key.name, len(plain), err)
				}
			}
		})
	}
}

func TestCMSEncryptedDataOpenSSL(t *testing.T) {
	selected(t, "portable")
	fixture := newInteropFixture(t)
	plain := []byte{0, '\n', '\r', 0xff}
	key := bytes.Repeat([]byte{0x71}, 16)
	hexKey := hex.EncodeToString(key)
	source := write(t, filepath.Join(fixture.work, "cms-encrypted-plaintext.bin"), plain)
	goWire := filepath.Join(fixture.work, "cms-go-encrypted.der")
	opensslWire := filepath.Join(fixture.work, "cms-openssl-encrypted.der")

	o, err := cms.Encrypt(t.Context(), plain, key, cms.EncryptionOptions{})
	if err != nil {
		t.Fatal(err)
	}
	write(t, goWire, o.DER)
	got, _ := command(t, fixture, true, nil, "openssl", "cms", "-EncryptedData_decrypt", "-binary", "-inform", "DER", "-in", goWire, "-secretkey", hexKey)
	if !bytes.Equal(got, plain) {
		t.Fatalf("OpenSSL decrypted %x, expected %x", got, plain)
	}

	command(t, fixture, true, nil, "openssl", "cms", "-EncryptedData_encrypt", "-binary", "-aes128", "-in", source, "-outform", "DER", "-out", opensslWire, "-secretkey", hexKey)
	parsed, err := cms.ParseEncryptedData(t.Context(), read(t, opensslWire), cms.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	got, err = parsed.DecryptUnauthenticated(t.Context(), key, nil)
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("Go decrypted %x, expected %x: %v", got, plain, err)
	}
}

func cmsOpenSSLRecipient(t *testing.T, fixture *interopFixture, key testKey, serial int64) testKey {
	t.Helper()
	at := testcert.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: "CMS interoperability " + key.name},
		NotBefore:    at.Add(-time.Hour),
		NotAfter:     at.Add(time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment,
		SubjectKeyId: big.NewInt(serial).Bytes(),
	}
	key.cert = testcert.Issue(t, template, template, key.signer.Public(), key.signer)
	key.certificate = write(t, filepath.Join(fixture.work, key.name+"-cms-recipient.pem"), pem.EncodeToMemory(&pem.Block{
		Type: certificatePEMType, Bytes: key.cert.Raw,
	}))
	return key
}
