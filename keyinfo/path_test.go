package keyinfo_test

import (
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"math/big"
	"testing"

	"github.com/skarm/xmlsec/internal/der"
	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/keyinfo"
	"github.com/skarm/xmlsec/pki"
)

func TestFormatDistinguishedName(t *testing.T) {
	raw := der.Seq(der.Set(distinguishedAVA(asn1.ObjectIdentifier{2, 5, 4, 10}, asn1.TagUTF8String, "company")), der.Set(distinguishedAVA(asn1.ObjectIdentifier{2, 5, 4, 3}, asn1.TagUTF8String, "a"), distinguishedAVA(asn1.ObjectIdentifier{2, 5, 4, 11}, asn1.TagUTF8String, "b")))
	for _, tc := range []struct {
		raw  []byte
		want string
	}{
		{raw, "CN=a+OU=b,O=company"},
		{distinguishedCN(asn1.TagUTF8String, " #,;+\"<>\\\t\n\x00  "), `CN=\ #\,\;\+\"\<\>\\\09\0A\00\20\20`},
		{distinguishedCN(asn1.TagUTF8String, "#π"), `CN=\#π`},
		{der.Seq(der.Set(distinguishedAVA(asn1.ObjectIdentifier{1, 2, 3, 4}, asn1.TagUTF8String, "x"))), "1.2.3.4=#0c0178"},
	} {
		got, err := keyinfo.FormatDistinguishedName(tc.raw)
		if err != nil || got != tc.want {
			t.Fatalf("%q, want %q: %v", got, tc.want, err)
		}
	}
	for _, raw := range [][]byte{nil, der.Seq(der.Set()), der.Seq(der.Seq()), append(raw, 0)} {
		if _, err := keyinfo.FormatDistinguishedName(raw); err == nil {
			t.Fatal("accepted malformed Name")
		}
	}
}

func checkedPath(t *testing.T, leaf, root *x509.Certificate) *pki.Result {
	t.Helper()
	v, err := pki.NewVerifier(pki.Config{Roots: [][]byte{root.Raw}})
	if err != nil {
		t.Fatal(err)
	}
	path, _, err := v.Verify(t.Context(), leaf.Raw, testcert.Now(), pki.Evidence{})
	if err != nil {
		t.Fatal(err)
	}
	return path
}

func TestCheckX509Data(t *testing.T) {
	chain := testcert.New(t)
	leaf, root := chain.Leaf, chain.Root
	path := checkedPath(t, leaf, root)
	alternate := *leaf
	alternate.SerialNumber = big.NewInt(188)
	second := testcert.Issue(t, &alternate, root, &chain.LeafKey.PublicKey, chain.RootKey)
	secondPath := checkedPath(t, second, root)
	digest, err := keyinfo.NewCertificateDigest(lexicon.DigestSHA256, leaf.Raw)
	if err != nil {
		t.Fatal(err)
	}
	first := keyinfo.X509Data{Certificates: [][]byte{leaf.Raw, root.Raw}, SubjectNames: []string{leaf.Subject.String()}, IssuerSerials: []keyinfo.IssuerSerial{{Issuer: root.Subject.String(), Serial: leaf.SerialNumber.String()}}, SubjectKeyIdentifiers: [][]byte{leaf.SubjectKeyId}, CertificateDigests: []keyinfo.CertificateDigest{digest}}
	other := keyinfo.X509Data{Certificates: [][]byte{second.Raw}, IssuerSerials: []keyinfo.IssuerSerial{{Issuer: root.Subject.String(), Serial: second.SerialNumber.String()}}}
	for _, tc := range []struct {
		name   string
		groups []keyinfo.X509Data
		valid  bool
	}{
		{"one", []keyinfo.X509Data{first}, true},
		{"same key different certs", []keyinfo.X509Data{first, other}, true},
		{"split", []keyinfo.X509Data{first, {IssuerSerials: first.IssuerSerials}}, false},
		{"ambiguous", []keyinfo.X509Data{first, {SubjectNames: first.SubjectNames}}, false},
		{"unrelated certificate", []keyinfo.X509Data{first, {Certificates: [][]byte{chain.TSA.Raw}}}, false},
		{"wrong digest", []keyinfo.X509Data{first, {Certificates: other.Certificates, CertificateDigests: first.CertificateDigests}}, false},
		{"wrong issuer serial", []keyinfo.X509Data{{Certificates: first.Certificates, IssuerSerials: other.IssuerSerials}}, false},
		{"wrong SKI", []keyinfo.X509Data{{Certificates: first.Certificates, SubjectKeyIdentifiers: [][]byte{{17}}}}, false},
		{"wrong DN", []keyinfo.X509Data{{Certificates: first.Certificates, SubjectNames: []string{"CN=other"}}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, err := keyinfo.Build(t.Context(), keyinfo.Template{X509Data: tc.groups})
			if err != nil {
				t.Fatal(err)
			}
			r, err := keyinfo.Parse(t.Context(), d, d.Root(), keyinfo.Options{})
			if err != nil {
				t.Fatal(err)
			}
			err = r.CheckX509Data(t.Context(), 0, path, secondPath)
			if (err == nil) != tc.valid || err != nil && !errors.Is(err, keyinfo.ErrKey) {
				t.Fatal(err)
			}
			if err := r.CheckX509Data(t.Context(), 1, path); !errors.Is(err, keyinfo.ErrKey) {
				t.Fatal("root selected", err)
			}
			if err := r.CheckX509Data(t.Context(), 0, nil); !errors.Is(err, keyinfo.ErrKey) {
				t.Fatal("nil path", err)
			}
		})
	}
}
