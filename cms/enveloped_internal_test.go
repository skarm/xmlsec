package cms

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"io"
	"math/big"
	"testing"
	"time"

	"github.com/skarm/xmlsec/internal/der"
	"github.com/skarm/xmlsec/internal/signature"
	"github.com/skarm/xmlsec/internal/testutil/testcert"
)

func TestCMSEnvelopedDataRecipients(t *testing.T) {
	one := cmsRecipientTestKey(t, 1)
	two := cmsRecipientTestKey(t, 2)
	plain := []byte{0, '\n', '\r', 0x80, 0xff}
	recipients := []KeyTransportRecipient{
		{CertificateDER: one.CertificateDER},
		{CertificateDER: two.CertificateDER, UseSubjectKeyID: true},
	}

	for _, testCase := range []struct {
		name       string
		recipients int
		detached   bool
		version    int
	}{
		{name: "issuer-only", recipients: 1, version: 0},
		{name: "mixed IDs", recipients: 2, version: 2},
		{name: "detached mixed IDs", recipients: 2, detached: true, version: 2},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			o, err := Envelop(t.Context(), plain, recipients[:testCase.recipients], EncryptionOptions{Detached: testCase.detached})
			if err != nil {
				t.Fatal(err)
			}
			fields := encryptionTestBody(t, oidEnvelopedData(), o.DER, envelopedDataFixedFields)
			var version int
			if err := der.Decode(fields[0], &version); err != nil || version != testCase.version {
				t.Fatalf("CMS version = %d, want %d (%v)", version, testCase.version, err)
			}
			d, err := ParseEnvelopedData(t.Context(), o.DER, Limits{})
			if err != nil || d.Detached() != testCase.detached || !d.ContentType().Equal(DataOID()) || !bytes.Equal(d.DER(), o.DER) || (o.DetachedCiphertext != nil) != testCase.detached {
				t.Fatalf("unexpected envelope: %v", err)
			}
			for _, key := range []KeyTransportKey{one, two}[:testCase.recipients] {
				p, err := d.DecryptUnauthenticated(t.Context(), key, o.DetachedCiphertext)
				if err != nil || !bytes.Equal(p, plain) {
					t.Fatalf("decrypted payload = %x (%v)", p, err)
				}
			}
			keep := bytes.Clone(o.DER)
			clear(o.DER)
			if !bytes.Equal(d.DER(), keep) {
				t.Fatal("parsed envelope borrowed caller input")
			}
		})
	}
}

func TestCMSEnvelopedDataRecipientPolicy(t *testing.T) {
	one := cmsRecipientTestKey(t, 5)
	two := cmsRecipientTestKey(t, 6)
	noSKI := cmsRecipientTestCertificate(t, one.PrivateKey.(*rsa.PrivateKey), 7, nil, x509.KeyUsageKeyEncipherment)
	noKU := cmsRecipientTestCertificate(t, one.PrivateKey.(*rsa.PrivateKey), 8, nil, 0)
	prohibitsEncipherment := cmsRecipientTestCertificate(t, one.PrivateKey.(*rsa.PrivateKey), 9, nil, x509.KeyUsageDigitalSignature)
	issuerRecipient := KeyTransportRecipient{CertificateDER: one.CertificateDER}
	skiRecipient := KeyTransportRecipient{CertificateDER: one.CertificateDER, UseSubjectKeyID: true}
	for _, testCase := range []struct {
		name       string
		recipients []KeyTransportRecipient
		limits     Limits
		want       error
	}{
		{name: "no recipients", want: ErrPolicy},
		{name: "recipient budget", recipients: []KeyTransportRecipient{issuerRecipient, {CertificateDER: two.CertificateDER}}, limits: Limits{MaxCertificates: 1}, want: ErrPolicy},
		{name: "duplicate recipient", recipients: []KeyTransportRecipient{issuerRecipient, issuerRecipient}, want: ErrPolicy},
		{name: "ambiguous across IDs", recipients: []KeyTransportRecipient{issuerRecipient, skiRecipient}, want: ErrPolicy},
		{name: "missing SKI extension", recipients: []KeyTransportRecipient{{CertificateDER: noSKI.Raw, UseSubjectKeyID: true}}, want: ErrCertificate},
		{name: "cert usage prohibits key encipherment", recipients: []KeyTransportRecipient{{CertificateDER: prohibitsEncipherment.Raw}}, want: ErrCertificate},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			if result, err := Envelop(t.Context(), nil, testCase.recipients, EncryptionOptions{Limits: testCase.limits}); result.DER != nil || !errors.Is(err, testCase.want) {
				t.Fatalf("generation result = %v, err = %v, want %v", result.DER != nil, err, testCase.want)
			}
		})
	}

	o, err := Envelop(t.Context(), nil, []KeyTransportRecipient{{CertificateDER: noKU.Raw}}, EncryptionOptions{})
	if err != nil {
		t.Fatal("certificate without a KU extension must be accepted", err)
	}
	d, err := ParseEnvelopedData(t.Context(), o.DER, Limits{})
	if err != nil {
		t.Fatal(err)
	}
	if plain, err := d.DecryptUnauthenticated(t.Context(), KeyTransportKey{CertificateDER: noKU.Raw, PrivateKey: one.PrivateKey}, nil); err != nil || plain == nil || len(plain) != 0 {
		t.Fatalf("decrypted payload = %x, error = %v", plain, err)
	}

	for _, key := range []KeyTransportKey{
		{CertificateDER: noKU.Raw, PrivateKey: two.PrivateKey},
		{CertificateDER: one.CertificateDER, PrivateKey: one.PrivateKey},
		{CertificateDER: noKU.Raw, PrivateKey: (*rsa.PrivateKey)(nil)},
	} {
		if plain, err := d.DecryptUnauthenticated(t.Context(), key, nil); plain != nil || !errors.Is(err, ErrDecryption) {
			t.Fatalf("mismatched decryption credential: %x %v", plain, err)
		}
	}

	probe := &cmsDecryptionProbe{Decrypter: two.PrivateKey}
	wrongKey := KeyTransportKey{CertificateDER: noKU.Raw, PrivateKey: probe}
	if plain, err := d.DecryptUnauthenticated(t.Context(), wrongKey, nil); plain != nil || !errors.Is(err, ErrDecryption) || probe.calls != 0 {
		t.Fatalf("wrong provider used: %x %v, calls %d", plain, err, probe.calls)
	}
}

func TestCMSEnvelopedDataSyntax(t *testing.T) {
	one := cmsRecipientTestKey(t, 10)
	issuerEncoded, err := Envelop(t.Context(), []byte("payload"), []KeyTransportRecipient{{CertificateDER: one.CertificateDER}}, EncryptionOptions{})
	if err != nil {
		t.Fatal(err)
	}
	skiEncoded, err := Envelop(t.Context(), []byte("payload"), []KeyTransportRecipient{{CertificateDER: one.CertificateDER, UseSubjectKeyID: true}}, EncryptionOptions{})
	if err != nil {
		t.Fatal(err)
	}

	fields := encryptionTestBody(t, oidEnvelopedData(), issuerEncoded.DER, envelopedDataFixedFields)
	issuer := cmsFirstTestRecipient(t, fields[1])
	skiFields := encryptionTestBody(t, oidEnvelopedData(), skiEncoded.DER, envelopedDataFixedFields)
	ski := cmsFirstTestRecipient(t, skiFields[1])
	emptyParams := der.Seq(der.OID(oidRSAOAEP()), der.Seq())
	wrongMask := der.Seq(der.OID(oidRSAOAEP()), der.Seq(der.Ctx(rsaoaepHashTag, der.Seq(der.OID(signature.SHA256())))))
	wrongLabel := der.Seq(der.OID(oidRSAOAEP()), der.Seq(
		der.Ctx(rsaoaepHashTag, der.Seq(der.OID(signature.SHA256()))),
		der.Ctx(rsaoaepMGFTag, der.Seq(der.OID(signature.MGF1()), der.Seq(der.OID(signature.SHA256())))),
		der.Ctx(rsaoaepPSourceTag, der.Seq(der.OID(oidPSpecified()), der.Octets([]byte("other-label")))),
	))

	recipientWithAlgorithm := func(algorithm []byte) []byte {
		return der.Set(der.Seq(issuer[0].FullBytes, issuer[1].FullBytes, algorithm, issuer[3].FullBytes))
	}

	for _, testCase := range []struct {
		name    string
		version int
		info    []byte
		want    error
	}{
		{name: "issuer with outer SKI version", version: 2, info: fields[1].FullBytes, want: ErrSyntax},
		{name: "SKI with outer issuer version", info: skiFields[1].FullBytes, want: ErrSyntax},
		{name: "wrong recipient version", info: der.Set(der.Seq(der.Int(2), issuer[1].FullBytes, issuer[2].FullBytes, issuer[3].FullBytes)), want: ErrSyntax},
		{name: "empty recipients", info: der.Set(), want: ErrSyntax},
		{name: "duplicate recipient", info: der.Set(fields[1].Bytes, fields[1].Bytes), want: ErrSyntax},
		{name: "unsupported recipient choice", info: der.Set(der.Ctx(4, der.Int(4))), want: ErrUnsupported},
		{name: "truncated KEK recipient", info: der.Set(der.Ctx(2, der.Int(4))), want: ErrSyntax},
		{name: "missing OAEP params", info: recipientWithAlgorithm(der.Seq(der.OID(oidRSAOAEP()))), want: ErrSyntax},
		{name: "default SHA1 OAEP", info: recipientWithAlgorithm(emptyParams), want: ErrUnsupported},
		{name: "default SHA1 mask", info: recipientWithAlgorithm(wrongMask), want: ErrUnsupported},
		{name: "unconfigured OAEP label", info: recipientWithAlgorithm(wrongLabel), want: ErrUnsupported},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			raw := encryptionTestWrap(t, oidEnvelopedData(), der.Seq(der.Int(testCase.version), testCase.info, fields[2].FullBytes))
			if out, err := ParseEnvelopedData(t.Context(), raw, Limits{}); out != nil || !errors.Is(err, testCase.want) {
				t.Fatalf("parse result = %v, err = %v, want %v", out, err, testCase.want)
			}
		})
	}

	both := der.Set(fields[1].Bytes, skiFields[1].Bytes)
	ambiguous := encryptionTestWrap(t, oidEnvelopedData(), der.Seq(der.Int(2), both, fields[2].FullBytes))
	if _, err := ParseEnvelopedData(t.Context(), ambiguous, Limits{MaxCertificates: 1}); !errors.Is(err, ErrPolicy) {
		t.Fatalf("parser accepted too many recipients: %v", err)
	}
	parsed, err := ParseEnvelopedData(t.Context(), ambiguous, Limits{})
	if err != nil {
		t.Fatal(err)
	}
	if out, err := parsed.DecryptUnauthenticated(t.Context(), one, nil); out != nil || !errors.Is(err, ErrDecryption) {
		t.Fatalf("decryption accepted ambiguous credential: %x %v", out, err)
	}

	badKey := bytes.Repeat([]byte{0xff}, len(ski[3].Bytes))
	badRecipient := der.Set(der.Seq(ski[0].FullBytes, ski[1].FullBytes, ski[2].FullBytes, der.Octets(badKey)))
	bad := encryptionTestWrap(t, oidEnvelopedData(), der.Seq(der.Int(2), badRecipient, fields[2].FullBytes))
	parsed, err = ParseEnvelopedData(t.Context(), bad, Limits{})
	if err != nil {
		t.Fatal(err)
	}
	if out, err := parsed.DecryptUnauthenticated(t.Context(), one, nil); out != nil || !errors.Is(err, ErrDecryption) {
		t.Fatalf("decryption accepted an invalid wrapped key: %x %v", out, err)
	}
}

func cmsFirstTestRecipient(t *testing.T, set asn1.RawValue) []asn1.RawValue {
	t.Helper()
	fields, err := der.SetFields(set, asn1.ClassUniversal, asn1.TagSet, 1)
	if err != nil || len(fields) != 1 {
		t.Fatalf("expected one test recipient, got %d: %v", len(fields), err)
	}
	return encryptionTestSequence(t, fields[0], keyTransportRecipientFields)
}

type cmsDecryptionProbe struct {
	crypto.Decrypter
	calls int
}

func (p *cmsDecryptionProbe) Decrypt(random io.Reader, data []byte, opts crypto.DecrypterOpts) ([]byte, error) {
	p.calls++
	return p.Decrypter.Decrypt(random, data, opts)
}

func cmsRecipientTestKey(t *testing.T, serial int64) KeyTransportKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	cert := cmsRecipientTestCertificate(t, key, serial, big.NewInt(serial).Bytes(), x509.KeyUsageKeyEncipherment)
	return KeyTransportKey{CertificateDER: cert.Raw, PrivateKey: key}
}

func cmsRecipientTestCertificate(t *testing.T, key *rsa.PrivateKey, serial int64, ski []byte, usage x509.KeyUsage) *x509.Certificate {
	t.Helper()
	at := testcert.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: "CMS encryption fixture"},
		NotBefore:    at.Add(-time.Hour),
		NotAfter:     at.Add(time.Hour),
		SubjectKeyId: ski,
		KeyUsage:     usage,
	}
	return testcert.Issue(t, template, template, &key.PublicKey, key)
}

func TestCMSAlternativeRecipients(t *testing.T) {
	c := testcert.New(t)
	tpl := *c.Leaf
	tpl.SubjectKeyId = []byte{4, 5, 6}
	tpl.KeyUsage = x509.KeyUsageKeyAgreement
	cert := testcert.Issue(t, &tpl, c.Root, c.LeafKey.Public(), c.RootKey)
	ec, err := c.LeafKey.ECDH()
	if err != nil {
		t.Fatal(err)
	}
	wrong, err := c.RootKey.ECDH()
	if err != nil {
		t.Fatal(err)
	}
	k := &KEK{ID: []byte("shared"), Key: bytes.Repeat([]byte{7}, 32)}
	rs := []KeyTransportRecipient{{KEK: k}, {CertificateDER: cert.Raw, KeyAgreement: true, UseSubjectKeyID: true}}
	data := []byte("mixed recipients")
	raw, err := Authenticate(t.Context(), data, rs, AuthenticateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseAuthenticatedData(t.Context(), raw, Limits{})
	if err != nil {
		t.Fatal(err)
	}
	for i, key := range []KeyTransportKey{{KEK: k}, {CertificateDER: cert.Raw, AgreementKey: ec}, {KEK: &KEK{ID: k.ID, Key: make([]byte, 32)}}, {KEK: &KEK{ID: []byte("other"), Key: k.Key}}, {CertificateDER: cert.Raw, AgreementKey: wrong}, {KEK: k, AgreementKey: ec}} {
		got, e := parsed.Verify(t.Context(), key, AuthenticatedVerifyOptions{})
		if i < 2 {
			if e != nil || !bytes.Equal(got.Content(), data) {
				t.Fatal(i, e)
			}
		} else if e == nil || got != nil {
			t.Fatal("wrong recipient accepted", i)
		}
	}
	if _, err := Envelop(t.Context(), data, []KeyTransportRecipient{rs[0], rs[0]}, EncryptionOptions{}); err == nil {
		t.Fatal("duplicate KEK")
	}
}

func TestCMSGroupedAgreementBounds(t *testing.T) {
	c := testcert.New(t)
	key, err := c.LeafKey.ECDH()
	if err != nil {
		t.Fatal(err)
	}
	point := der.Wrap(0, 3, false, append([]byte{0}, key.PublicKey().Bytes()...))
	sender := der.Ctx(0, der.Ctx(1, der.Seq(ecKeyOID()), point))
	entry := func(id byte) []byte { return der.Seq(der.Ctx(0, der.Octets([]byte{id})), der.Octets(make([]byte, 40))) }
	for _, tc := range []struct {
		id   byte
		max  int
		want error
	}{{2, 2, nil}, {2, 1, ErrPolicy}, {1, 2, ErrSyntax}} {
		raw := der.Set(der.Ctx(1, der.Int(3), sender, der.Seq(agreementOID(), wrapAlgorithm(32)), der.Seq(entry(1), entry(tc.id))))
		v, err := der.Read(raw, len(raw))
		if err != nil {
			t.Fatal(err)
		}
		got, err := parseKeyTransportRecipients(v, Limits{MaxCertificates: tc.max})
		if !errors.Is(err, tc.want) || err == nil && len(got) != 2 {
			t.Fatal(tc, err)
		}
	}
}
