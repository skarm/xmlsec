package pki_test

import (
	"bytes"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"testing"
	"time"

	"github.com/skarm/xmlsec/internal/der"
	"github.com/skarm/xmlsec/internal/testutil"
	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/pki"
)

func TestOpenSSLPathProfile(t *testing.T) {
	root := testutil.PKIXProfileFile(t, "..", "root.der")
	issuer := testutil.PKIXProfileFile(t, "..", "issuer.der")
	leaf := testutil.PKIXProfileFile(t, "..", "leaf.der")
	c, err := x509.ParseCertificate(leaf)
	if err != nil {
		t.Fatal(err)
	}
	at := c.NotBefore.Add(time.Hour)
	id, _ := x509.ParseOID("1.2.3.4")
	cfg := pki.Config{Roots: [][]byte{root}, Intermediates: [][]byte{issuer, testutil.PKIXProfileFile(t, "..", "subca.der")}, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageEmailProtection}, PathPolicy: pki.PathPolicy{RequireExplicitPolicy: true, InitialSet: []x509.OID{id}}}
	v, err := pki.NewVerifier(cfg)
	if err != nil {
		t.Fatal(err)
	}
	tampered := bytes.Clone(leaf)
	tampered[len(tampered)-1] ^= 1
	for _, tc := range []struct {
		name string
		raw  []byte
		when time.Time
		ok   bool
	}{
		{"valid", leaf, at, true}, {"start", leaf, c.NotBefore, true}, {"before", leaf, c.NotBefore.Add(-time.Second), false}, {"expired", leaf, c.NotAfter.Add(time.Second), false}, {"signature", tampered, at, false}, {"name", testutil.PKIXProfileFile(t, "..", "excluded.der"), at, false}, {"policy", testutil.PKIXProfileFile(t, "..", "wrongpolicy.der"), at, false}, {"length", testutil.PKIXProfileFile(t, "..", "toolong.der"), at, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, report, err := v.Verify(t.Context(), tc.raw, tc.when, pki.Evidence{})
			if (r != nil) != tc.ok || (err == nil) != tc.ok {
				t.Fatal(report, err)
			}
			if tc.ok {
				policies := r.CertificatePolicies()
				if len(policies) != 1 || !policies[0].Equal(id) {
					t.Fatal(policies)
				}
				policies[0] = x509.OID{}
				if !r.CertificatePolicies()[0].Equal(id) {
					t.Fatal("borrowed policy")
				}
				path := r.ChainDER()
				if len(path) != 3 || !bytes.Equal(path[0], leaf) || !bytes.Equal(path[1], issuer) || !bytes.Equal(path[2], root) {
					t.Fatal("wrong path")
				}
			}
		})
	}
	cfg.Roots = [][]byte{testcert.New(t).Root.Raw}
	cfg.Intermediates = append(cfg.Intermediates, root)
	wrong, err := pki.NewVerifier(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if r, _, err := wrong.Verify(t.Context(), leaf, at, pki.Evidence{}); r != nil || err == nil {
		t.Fatal("intermediate promoted to anchor")
	}
}

func TestCertificateExtensionProfile(t *testing.T) {
	c := testcert.New(t)
	v, err := pki.NewVerifier(pki.Config{Roots: [][]byte{c.Root.Raw}})
	if err != nil {
		t.Fatal(err)
	}
	oid := der.OID(asn1.ObjectIdentifier{1, 2, 3})
	uri := der.Wrap(2, 6, false, []byte("https://example.org/issuer"))
	access := der.Seq(der.Seq(oid, uri))
	bad := der.Seq(der.Seq(oid, der.Int(1)))
	policy := der.Seq(oid)
	text := der.Wrap(0, asn1.TagUTF8String, false, []byte("notice"))
	notice := func(fields ...[]byte) []byte {
		q := der.Seq(der.OID(asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 2, 2}), der.Seq(fields...))
		return der.Seq(der.Seq(oid, der.Seq(q)))
	}
	for _, tc := range []struct {
		name           string
		id             asn1.ObjectIdentifier
		valid, invalid []byte
	}{
		{"AIA", asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 1}, access, bad},
		{"SIA", asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 11}, access, bad},
		{"directory", asn1.ObjectIdentifier{2, 5, 29, 9}, der.Seq(der.Seq(oid, der.Set(der.Int(1)))), bad},
		{"policies", asn1.ObjectIdentifier{2, 5, 29, 32}, der.Seq(policy), der.Seq(policy, policy)},
		{"visible notice", asn1.ObjectIdentifier{2, 5, 29, 32}, notice(der.Wrap(0, der.TagVisibleString, false, []byte("policy notice"))), notice(der.Wrap(0, der.TagVisibleString, false, []byte("invalid\x7f")))},
		{"notice", asn1.ObjectIdentifier{2, 5, 29, 32}, notice(text), notice(text, text)},
		{"reference", asn1.ObjectIdentifier{2, 5, 29, 32}, notice(der.Seq(text, der.Seq(der.Int(1))), text), notice(der.Seq(text, der.Seq(text)))},
		{"issuer", asn1.ObjectIdentifier{2, 5, 29, 18}, der.Seq(uri), der.Seq(der.Int(1))},
		{"subject", asn1.ObjectIdentifier{2, 5, 29, 17}, der.Seq(uri), der.Seq(der.Int(1))},
		{"authority", asn1.ObjectIdentifier{2, 5, 29, 35}, der.Seq(der.Wrap(2, 0, false, c.Root.SubjectKeyId)), der.Seq()},
		{"freshest", asn1.ObjectIdentifier{2, 5, 29, 46}, der.Seq(der.Seq(der.Ctx(0, der.Ctx(0, uri)))), der.Seq()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for i, raw := range [][]byte{tc.valid, tc.invalid} {
				leaf := *c.Leaf
				leaf.ExtraExtensions = []pkix.Extension{{Id: tc.id, Value: raw}}
				cert, err := x509.CreateCertificate(rand.Reader, &leaf, c.Root, c.Leaf.PublicKey, c.RootKey)
				if err != nil {
					t.Fatal(err)
				}
				result, _, err := v.Verify(t.Context(), cert, testcert.Now(), pki.Evidence{})
				if i == 0 && (err != nil || result == nil) || i == 1 && (result != nil || !errors.Is(err, pki.ErrCertificate)) {
					t.Fatal(i, err)
				}
			}
		})
	}
}

func TestCertificateUsageAndConstraints(t *testing.T) {
	c := testcert.New(t)
	cfg := pki.Config{Roots: [][]byte{c.Root.Raw}, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}}
	verifier, err := pki.NewVerifier(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		change func(*x509.Certificate)
		ok     bool
	}{
		{"valid", func(*x509.Certificate) {}, true},
		{"wrong EKU", func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth} }, false},
		{"wrong usage", func(c *x509.Certificate) { c.KeyUsage = x509.KeyUsageDataEncipherment }, false},
		{"CA only usage", func(c *x509.Certificate) { c.KeyUsage |= x509.KeyUsageCertSign }, false},
		{"unknown critical", func(c *x509.Certificate) {
			c.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 2, 3}, Critical: true, Value: der.Int(1)}}
		}, false},
		{"unknown noncritical", func(c *x509.Certificate) {
			c.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 2, 3}, Value: der.Int(1)}}
		}, true},
		{"critical SKI", func(c *x509.Certificate) {
			c.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 14}, Critical: true, Value: der.Octets([]byte{1})}}
		}, false},
		{"empty subject", func(c *x509.Certificate) { c.Subject = pkix.Name{}; c.RawSubject = nil }, false},
		{"subject via critical SAN", func(c *x509.Certificate) {
			c.Subject = pkix.Name{}
			c.RawSubject = nil
			c.DNSNames = []string{"mail.example.org"}
		}, true},
		{"reversed validity", func(c *x509.Certificate) { c.NotAfter = c.NotBefore.Add(-time.Hour) }, false},
		{"pathlen without CA", func(c *x509.Certificate) {
			c.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 19}, Value: der.Seq(der.Int(0))}}
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			leaf := *c.Leaf
			tc.change(&leaf)
			raw, err := x509.CreateCertificate(rand.Reader, &leaf, c.Root, c.Leaf.PublicKey, c.RootKey)
			if err != nil {
				t.Fatal(err)
			}
			result, _, err := verifier.Verify(t.Context(), raw, testcert.Now(), pki.Evidence{})
			if (result != nil) != tc.ok || (err == nil) != tc.ok {
				t.Fatal(err)
			}
		})
	}
}

func TestMappedCertificatePolicies(t *testing.T) {
	c := testcert.New(t)
	a, _ := x509.ParseOID("1.2.3.4")
	b, _ := x509.ParseOID("1.2.3.5")
	issuer := *c.Root
	issuer.Subject = pkix.Name{CommonName: "intermediate"}
	issuer.RawSubject = nil
	issuer.SubjectKeyId = []byte{4, 5, 6}
	issuer.Policies = []x509.OID{a}
	issuer.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 33}, Critical: true, Value: der.Seq(der.Seq(der.OID(asn1.ObjectIdentifier{1, 2, 3, 4}), der.OID(asn1.ObjectIdentifier{1, 2, 3, 5})))}}
	key := testcert.Key(t)
	ca := testcert.Issue(t, &issuer, c.Root, key.Public(), c.RootKey)
	leaf := *c.Leaf
	leaf.Policies = []x509.OID{b}
	cert := testcert.Issue(t, &leaf, ca, c.Leaf.PublicKey, key)
	for _, inhibit := range []bool{false, true} {
		v, err := pki.NewVerifier(pki.Config{Roots: [][]byte{c.Root.Raw}, Intermediates: [][]byte{ca.Raw}, PathPolicy: pki.PathPolicy{InitialSet: []x509.OID{a}, RequireExplicitPolicy: true, InhibitPolicyMapping: inhibit}})
		if err != nil {
			t.Fatal(err)
		}
		result, _, err := v.Verify(t.Context(), cert.Raw, testcert.Now(), pki.Evidence{})
		if result != nil && (len(result.CertificatePolicies()) != 1 || !result.CertificatePolicies()[0].Equal(a)) {
			t.Fatal("mapped policy output", result.CertificatePolicies())
		}
		if (result != nil) == inhibit || (err == nil) == inhibit {
			t.Fatal(inhibit, err)
		}
	}
}
