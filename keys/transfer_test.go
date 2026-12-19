package keys_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/fips140"
	"crypto/rand"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"testing"

	"github.com/skarm/xmlsec/cms"
	"github.com/skarm/xmlsec/internal/der"
	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/keys"
	"github.com/skarm/xmlsec/pki"
)

func TestECTransfer(t *testing.T) {
	for _, curve := range []elliptic.Curve{elliptic.P256(), elliptic.P384(), elliptic.P521()} {
		k, e := ecdsa.GenerateKey(curve, rand.Reader)
		if e != nil {
			t.Fatal(e)
		}
		l := keys.Limits{}
		raw, e := keys.MarshalECPrivateKey(k, l)
		if e != nil {
			t.Fatal(e)
		}
		v, e := der.Read(raw, len(raw))
		if e != nil {
			t.Fatal(e)
		}
		f, e := der.Sequence(v, 4, 4)
		if e != nil {
			t.Fatal(e)
		}
		scalar := f[1].Bytes
		pub := f[3].Bytes
		ber := bytes.Join([][]byte{{0x30, 0x80}, der.Int(1), {0x24, 0x80}, der.Octets(scalar[:3]), der.Octets(scalar[3:]), {0, 0}, f[2].FullBytes, {0xa1, 0x80, 0x23, 0x80}, pub, {0, 0, 0, 0, 0, 0}}, nil)
		got, e := keys.ParseECPrivateKeyBER(t.Context(), ber, l)
		if e != nil || !k.Equal(got) {
			t.Fatal(e)
		}
		if _, e = keys.ParsePrivate(ber, l); e == nil {
			t.Fatal("strict parser accepted BER")
		}
		for _, bad := range [][]byte{ber[:len(ber)-1], append(bytes.Clone(ber), 0), der.Seq(der.Int(2), f[1].FullBytes, f[2].FullBytes), der.Seq(f[0].FullBytes, der.Octets(scalar[1:]), f[2].FullBytes), der.Seq(f[0].FullBytes, f[1].FullBytes), der.Seq(f[0].FullBytes, f[1].FullBytes, f[2].FullBytes, der.Ctx(1, der.Octets(pub)))} {
			if _, e = keys.ParseECPrivateKeyBER(t.Context(), bad, l); e == nil {
				t.Fatal("malformed EC key")
			}
		}
		if _, e = keys.MarshalECPrivateKey(k, keys.Limits{MaxKeyBytes: 1}); e == nil {
			t.Fatal("export limit")
		}
		if _, e = keys.ParseECPrivateKeyBER(t.Context(), ber, keys.Limits{MaxASN1Nodes: 3}); e == nil {
			t.Fatal("node limit")
		}
	}
}

func TestTextExport(t *testing.T) {
	c := testcert.New(t)
	l := keys.Limits{}
	crl, e := x509.ParseRevocationList(testcert.CRL(t, c))
	if e != nil {
		t.Fatal(e)
	}
	check := func(label string, raw []byte, e error) {
		t.Helper()
		block, rest := pem.Decode(raw)
		if e != nil || block == nil || block.Type != label || len(rest) != 0 {
			t.Fatal(label, e)
		}
		lines := bytes.Split(raw, []byte("\n"))
		for _, line := range lines[1 : len(lines)-3] {
			if len(line) != 64 {
				t.Fatal(label, len(line))
			}
		}
	}
	cert, e := keys.MarshalCertificatePEM(c.Leaf, l)
	check("CERTIFICATE", cert, e)
	list, e := keys.MarshalCRLPEM(crl, l)
	check("X509 CRL", list, e)
	if raw, err := keys.MarshalCertificatePEM(&x509.Certificate{Raw: cert}, l); raw != nil || !errors.Is(err, keys.ErrFormat) {
		t.Fatal("accepted PEM as certificate DER", err)
	}
	if raw, err := keys.MarshalCRLPEM(&x509.RevocationList{Raw: list}, l); raw != nil || !errors.Is(err, keys.ErrFormat) {
		t.Fatal("accepted PEM as CRL DER", err)
	}
	key, e := keys.MarshalPrivatePEM(c.LeafKey, l)
	check("PRIVATE KEY", key, e)
	protected, e := keys.MarshalEncryptedPrivatePEM(t.Context(), c.LeafKey, []byte("fixture"), keys.EncryptionOptions{}, l)
	check("ENCRYPTED PRIVATE KEY", protected, e)
	l.MaxInputBytes = 1
	if _, e = keys.MarshalCertificatePEM(c.Leaf, l); e == nil {
		t.Fatal("certificate limit")
	}
	if _, e = keys.MarshalCRLPEM(crl, l); e == nil {
		t.Fatal("CRL limit")
	}
	if _, e = keys.MarshalPrivatePEM(c.LeafKey, l); e == nil {
		t.Fatal("key limit")
	}
	if _, e = keys.MarshalEncryptedPrivatePEM(t.Context(), c.LeafKey, nil, keys.EncryptionOptions{}, l); e == nil {
		t.Fatal("empty password")
	}
}

func TestPFXArchive(t *testing.T) {
	c := testcert.New(t)
	l := keys.Limits{}
	pass := []byte("forms password")
	ctx := t.Context()
	secretOID := der.OID(asn1.ObjectIdentifier{1, 2, 3, 4, 5})
	attrs := der.Set(der.Seq(secretOID, der.Set(der.Int(3))))
	secret := der.Seq(der.OID(pkcs12FormOID(5)), der.Ctx(0, der.Seq(secretOID, der.Ctx(0, der.Octets([]byte("example"))))), attrs)
	crl := testcert.CRL(t, c)
	bag := der.Seq(der.OID(pkcs12FormOID(4)), der.Ctx(0, der.Seq(der.OID(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 23, 1}), der.Ctx(0, der.Octets(crl)))))
	contents := der.Seq(pkcs12FormBags(t, c.LeafKey, c.Leaf, false), bag, secret)
	safe := der.Seq(pkcs12FormData(contents))
	raw := pkcs12FormPFX(t, safe, safe, false)
	o := keys.ArchiveOptions{}
	nested := der.Seq(der.OID(pkcs12FormOID(6)), der.Ctx(0, der.Seq()))
	emptySafe := der.Seq(pkcs12FormData(der.Seq(nested)))
	nestedOptions := keys.ArchiveOptions{Parse: keys.PKCS12ParseOptions{AllowNestedSafeContents: true}}
	if a, err := keys.ParsePKCS12Archive(ctx, pkcs12FormPFX(t, emptySafe, emptySafe, false), pass, nestedOptions, l); a != nil || !errors.Is(err, keys.ErrFormat) {
		t.Fatal("empty archive", err)
	}
	wrapped := &x509.Certificate{Raw: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Leaf.Raw})}
	pemSafe := der.Seq(pkcs12FormData(der.Seq(pkcs12FormBags(t, c.LeafKey, wrapped, false))))
	if a, err := keys.ParsePKCS12Archive(ctx, pkcs12FormPFX(t, pemSafe, pemSafe, false), pass, o, l); a != nil || !errors.Is(err, keys.ErrFormat) {
		t.Fatal("PEM certificate bag", err)
	}
	result, e := keys.ParsePKCS12Archive(ctx, raw, pass, o, l)
	if e != nil || len(result.Bags) != 4 || len(result.Identities) != 1 || !bytes.Equal(result.Bags[2].CRL.Raw, crl) || !bytes.Equal(result.Bags[3].SecretDER, der.Octets([]byte("example"))) || !bytes.Equal(result.Bags[3].AttributesDER, attrs) {
		t.Fatal(e)
	}
	if _, e = keys.ParsePKCS12(ctx, raw, pass, l); e == nil {
		t.Fatal("strict profile accepted extra bags")
	}
	missing := der.Seq(der.Int(3), pkcs12FormData(safe))
	if infos, e := keys.InspectUnauthenticatedPKCS12(missing, l); e != nil || len(infos) != 1 {
		t.Fatal(e)
	}
	if _, e = keys.InspectUnauthenticatedPKCS12(raw, l); e == nil {
		t.Fatal("authenticated PFX routed to inspection")
	}
	for _, bad := range [][]byte{missing, raw[:len(raw)-1], pkcs12FormPFX(t, safe, []byte("incorrect"), false)} {
		if archive, err := keys.ParsePKCS12Archive(ctx, bad, pass, o, l); archive != nil || err == nil {
			t.Fatal("authentication bypass")
		}
	}
	signed, e := cms.Sign(ctx, safe, []cms.Signer{{Key: c.LeafKey, CertificateDER: c.Leaf.Raw}}, cms.SignOptions{})
	if e != nil {
		t.Fatal(e)
	}
	v, e := pki.NewVerifier(pki.Config{Roots: [][]byte{c.Root.Raw}, Revocation: pki.NoRevocation})
	if e != nil {
		t.Fatal(e)
	}
	o.Trust = &cms.TrustOptions{Verifier: v, VerificationTime: testcert.Now()}
	o.SignerDER = c.Leaf.Raw
	signedPFX := der.Seq(der.Int(3), signed)
	if _, e = keys.ParsePKCS12Archive(ctx, signedPFX, nil, o, l); e != nil {
		t.Fatal(e)
	}
	o.SignerDER = c.TSA.Raw
	if _, e = keys.ParsePKCS12Archive(ctx, signedPFX, nil, o, l); e == nil {
		t.Fatal("wrong signer")
	}
	if _, e = keys.ParsePKCS12Archive(ctx, raw, pass, o, l); e == nil {
		t.Fatal("integrity downgrade")
	}
}

func TestPFXLegacyPolicy(t *testing.T) {
	// OpenSSL pkcs8 -topk8 -iter 2000, PBE-SHA1-DES and PBE-SHA1-3DES
	// encrypting the same disposable P-256 test key.
	const public = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE4lheTvXKXB44mwEjNcvQrTORezyom5D5NCJvZWvtXFn1kIXgfXnZvXKopEJlYt2s4Xw8MwuqFiTRIRAGLOIjWQ=="
	for _, sample := range []string{
		"MIGwMBsGCSqGSIb3DQEFCjAOBAjgvkstG/gNEgICB9AEgZBr6jwhAnx3xFCTXNJy1/3K8ejLv3vxJhVaXD/tCas5M87lnvTqav7CcCVahkatd7cKqUVri03Ca8/aZ0N80TQzL8CJdgye87dV2n18jyuSFe3btPPYYW0gUbULYDPf0KIgwqne6Lwvmo1rodqFO9lFMmqQEHPfPzpujsOSq01YKdSBtKoadMPeevaQN/79zdA=",
		"MIGxMBwGCiqGSIb3DQEMAQMwDgQISX3GseXZKbACAgfQBIGQG+nzgOs71/i0Qig7W1wGbrAMwf4PyK37SjLsI4F45K+gUzjOctNuZs/xLLH6sd/6g99mS/lwKXJN6YY4AIp7/afGCHqFSHExHLo5c1VhMhutTKWv/Fu+tjzPSMxz+tKqLZuFJ0wKGua/FT3jafyQQmiQk+227ryayiyXE5CRNdtlyK5/w3Zf7USa/bRA3fuU",
	} {
		raw, err := base64.StdEncoding.DecodeString(sample)
		if err != nil {
			t.Fatal(err)
		}
		for _, enabled := range []bool{false, true} {
			key, err := keys.ParseEncryptedPrivateWithOptions(t.Context(), raw, []byte("fixture"), keys.EncryptedPrivateParseOptions{AllowLegacyPBE: enabled}, keys.Limits{})
			if !enabled || fips140.Enabled() {
				if key != nil || !errors.Is(err, keys.ErrPolicy) {
					t.Fatal("legacy policy", err)
				}
				continue
			}
			if err != nil {
				t.Fatal(err)
			}
			spki, err := x509.MarshalPKIXPublicKey(key.Public())
			if err != nil || base64.StdEncoding.EncodeToString(spki) != public {
				t.Fatal("legacy key mismatch", err)
			}
		}
	}
	l := keys.Limits{}
	for _, id := range []asn1.ObjectIdentifier{{1, 2, 840, 113549, 1, 5, 10}, {1, 2, 840, 113549, 1, 12, 1, 3}} {
		for _, n := range []int{0, 7, 8, 65} {
			params := der.Seq(der.Octets(make([]byte, n)), der.Int(2000))
			raw := der.Seq(der.Seq(der.OID(id), params), der.Octets(make([]byte, 8)))
			for _, enabled := range []bool{false, true} {
				opt := keys.EncryptedPrivateParseOptions{AllowLegacyPBE: enabled}
				if k, e := keys.ParseEncryptedPrivateWithOptions(t.Context(), raw, []byte("fixture"), opt, l); k != nil || e == nil {
					t.Fatal("invalid encrypted key")
				}
			}
		}
	}
	c := testcert.New(t)
	pass := []byte("interop")
	encrypted, err := keys.MarshalEncryptedPrivate(t.Context(), c.LeafKey, pass, keys.EncryptionOptions{Iterations: 1000}, l)
	if err != nil {
		t.Fatal(err)
	}
	source := &keys.SaltSource{IdentifierDER: der.Seq(der.OID(asn1.ObjectIdentifier{1, 2, 3})), Salt: []byte("external")}
	if _, err = keys.ParseEncryptedPrivateWithOptions(t.Context(), encrypted, pass, keys.EncryptedPrivateParseOptions{SaltSource: source}, l); err == nil {
		t.Fatal("pinned salt source ignored")
	}
}

func TestLegacyECHeaders(t *testing.T) {
	block := &pem.Block{Type: "EC PRIVATE KEY", Headers: map[string]string{"Proc-Type": "4,ENCRYPTED", "DEK-Info": "AES-256-CBC,00112233445566778899AABBCCDDEEFF"}, Bytes: make([]byte, 16)}
	l := keys.Limits{}
	raw, e := keys.EncodeEncryptedECPEM(block, l)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = keys.InspectEncryptedECPEM(raw, l); e != nil {
		t.Fatal(e)
	}
	for _, pair := range [][2]string{{"BEGIN", "begin"}, {"END", "end"}, {"\nDEK", "DEK"}, {"\n\n", "\n"}, {"AES-256", "AES-257"}} {
		if _, e = keys.InspectEncryptedECPEM(bytes.Replace(raw, []byte(pair[0]), []byte(pair[1]), 1), l); e == nil {
			t.Fatal(pair)
		}
	}
}

func TestPrivateBERFields(t *testing.T) {
	c := testcert.New(t)
	l := keys.Limits{}
	raw, e := x509.MarshalPKCS8PrivateKey(c.LeafKey)
	if e != nil {
		t.Fatal(e)
	}
	f, e := der.Read(raw, len(raw))
	if e != nil {
		t.Fatal(e)
	}
	parts, e := der.Sequence(f, 3, 3)
	if e != nil {
		t.Fatal(e)
	}
	key, e := der.Read(parts[2].Bytes, len(raw))
	if e != nil {
		t.Fatal(e)
	}
	wire := pkcs12FormIndefinite(0x30, der.Int(0), pkcs12FormIndefinite(0x30, parts[1].Bytes), der.Octets(pkcs12FormIndefinite(0x30, key.Bytes)))
	if _, e = keys.ParsePrivateWithOptions(t.Context(), wire, keys.PrivateParseOptions{AllowBER: true}, l); e == nil {
		t.Fatal("wrapper-only mode accepted BER fields")
	}
	opt := keys.PrivateParseOptions{AllowBERFields: true}
	got, e := keys.ParsePrivateWithOptions(t.Context(), wire, opt, l)
	if e != nil || !c.LeafKey.Equal(got) {
		t.Fatal(e)
	}
	for _, bad := range [][]byte{wire[:len(wire)-1], append(bytes.Clone(wire), 0), der.Seq(der.Int(1), parts[1].FullBytes, parts[2].FullBytes)} {
		if _, e = keys.ParsePrivateWithOptions(t.Context(), bad, opt, l); e == nil {
			t.Fatal("invalid structure")
		}
	}
}
