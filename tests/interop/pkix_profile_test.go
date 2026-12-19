//go:build interop

package interop_test

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/skarm/xmlsec/cms"
	"github.com/skarm/xmlsec/internal/der"
	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/pki"
)

func TestPKIXProfileOpenSSL(t *testing.T) {
	selected(t, "portable")
	fixture := newInteropFixture(t)
	dir := t.TempDir()
	base := filepath.Join(fixture.root, "testdata", "pkix-profile")
	cert := func(name string) []byte { return read(t, filepath.Join(base, name+".der")) }
	encode := func(raw []byte) []byte { return pem.EncodeToMemory(&pem.Block{Type: certificatePEMType, Bytes: raw}) }
	root := write(t, filepath.Join(dir, "root.pem"), encode(cert("root")))
	chain := write(t, filepath.Join(dir, "chain.pem"), append(encode(cert("issuer")), encode(cert("subca"))...))
	leaf, err := x509.ParseCertificate(cert("leaf"))
	if err != nil {
		t.Fatal(err)
	}
	at := leaf.NotBefore.Add(time.Hour)
	id, _ := x509.ParseOID("1.2.3.4")
	verifier, err := pki.NewVerifier(pki.Config{Roots: [][]byte{cert("root")}, Intermediates: [][]byte{cert("issuer"), cert("subca")}, PathPolicy: pki.PathPolicy{RequireExplicitPolicy: true, InitialSet: []x509.OID{id}}, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageEmailProtection}})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, reason string
		when         time.Time
	}{
		{"leaf", "", at}, {"excluded", "excluded subtree", at}, {"wrongpolicy", "no explicit policy", at}, {"toolong", "path length constraint", at}, {"leaf", "not yet valid", leaf.NotBefore.Add(-time.Second)}, {"leaf", "expired", leaf.NotAfter.Add(time.Second)},
	} {
		t.Run(tc.name+"_"+tc.reason, func(t *testing.T) {
			raw := cert(tc.name)
			path := write(t, filepath.Join(dir, "target.pem"), encode(raw))
			ok := tc.reason == ""
			_, stderr := command(t, fixture, ok, nil, "openssl", "verify", "-attime", strconv.FormatInt(tc.when.Unix(), 10), "-purpose", "smimesign", "-policy_check", "-explicit_policy", "-policy", id.String(), "-CAfile", root, "-untrusted", chain, path)
			if !ok && !strings.Contains(string(stderr), tc.reason) {
				t.Fatal(string(stderr))
			}
			result, _, err := verifier.Verify(t.Context(), raw, tc.when, pki.Evidence{})
			if (result != nil) != ok || (err == nil) != ok {
				t.Fatal(err)
			}
		})
	}
	for _, digest := range []string{"sha256", "sha384", "sha512"} {
		t.Run(digest, func(t *testing.T) {
			data := read(t, filepath.Join(base, "content.bin"))
			for _, ok := range []bool{true, false} {
				if !ok {
					data[0] ^= 1
				}
				path := write(t, filepath.Join(dir, "payload"), data)
				result, _ := command(t, fixture, ok, nil, "openssl", "cms", "-verify", "-binary", "-inform", "DER", "-cades", "-CAfile", root, "-attime", strconv.FormatInt(at.Unix(), 10), "-content", path, "-in", filepath.Join(base, digest+".cms"))
				if ok && !bytes.Equal(result, data) {
					t.Fatal("different payload")
				}
			}
		})
	}
}

func TestOCSPGeneratedNonceOpenSSL(t *testing.T) {
	selected(t, "portable")
	fixture := newInteropFixture(t)
	base := filepath.Join(fixture.root, "testdata", "pkix-profile")
	targets := []pki.OCSPTarget{{CertificateDER: read(t, filepath.Join(base, "leaf.der")), IssuerDER: read(t, filepath.Join(base, "issuer.der"))}}
	for _, n := range []int{32, 64, 128} {
		raw, err := pki.CreateOCSPRequestMessage(t.Context(), targets, pki.OCSPRequestOptions{NonceSize: n})
		if err != nil {
			t.Fatal(err)
		}
		msg, err := pki.ParseOCSPRequestMessage(raw)
		if err != nil {
			t.Fatal(err)
		}
		path := write(t, filepath.Join(t.TempDir(), "request.der"), raw)
		out, _ := command(t, fixture, true, nil, "openssl", "ocsp", "-reqin", path, "-req_text")
		if !strings.Contains(strings.ToLower(strings.Join(strings.Fields(strings.ReplaceAll(string(out), "\\", "")), "")), hex.EncodeToString(msg.Nonce())) {
			t.Fatal("OpenSSL decoded a different nonce", string(out))
		}
	}
}

func TestCMSWireOpenSSL(t *testing.T) {
	selected(t, "portable")
	fixture := newInteropFixture(t)
	c := testcert.New(t)
	dir := t.TempDir()
	root := write(t, filepath.Join(dir, "root.pem"), pem.EncodeToMemory(&pem.Block{Type: certificatePEMType, Bytes: c.Root.Raw}))
	data := []byte("octets\x00\r\n")
	for _, ski := range []bool{false, true} {
		for _, detached := range []bool{false, true} {
			opts := cms.SignOptions{Detached: detached}
			if ski {
				opts.ContentType = asn1.ObjectIdentifier{1, 2, 3, 4}
			}
			raw, err := cms.Sign(t.Context(), data, []cms.Signer{{Key: c.LeafKey, CertificateDER: c.Leaf.Raw, SubjectKeyIdentifier: ski}}, opts)
			if err != nil {
				t.Fatal(err)
			}
			good := write(t, filepath.Join(dir, "signed.cms"), raw)
			args := []string{"cms", "-verify", "-binary", "-inform", "DER", "-cades", "-purpose", "any", "-CAfile", root, "-attime", strconv.FormatInt(testcert.Now().Unix(), 10)}
			if detached {
				args = append(args, "-content", write(t, filepath.Join(dir, "payload"), data))
			}
			result, _ := command(t, fixture, true, nil, "openssl", append(args, "-in", good)...)
			if !bytes.Equal(result, data) {
				t.Fatal("payload mismatch")
			}
			text, _ := command(t, fixture, true, nil, "openssl", "cms", "-inform", "DER", "-in", good, "-cmsout", "-print")
			for _, marker := range []string{"1.2.840.113549.1.9.52", "1.2.840.113549.1.9.16.2.47", "1.2.840.113549.1.9.3", "1.2.840.113549.1.9.4"} {
				if !bytes.Contains(text, []byte(marker)) {
					t.Fatal("missing attribute", marker)
				}
			}
			digest := sha256.Sum256(data)
			pos := bytes.Index(raw, digest[:])
			if pos < 0 {
				t.Fatal("message digest absent")
			}
			raw[pos] ^= 1
			bad := write(t, filepath.Join(dir, "changed.cms"), raw)
			command(t, fixture, false, nil, "openssl", append(args, "-in", bad)...)
		}
	}
}

func TestOCSPWireOpenSSL(t *testing.T) {
	selected(t, "portable")
	fixture := newInteropFixture(t)
	c := testcert.New(t)
	dir := t.TempDir()
	root := write(t, filepath.Join(dir, "issuer.pem"), pem.EncodeToMemory(&pem.Block{Type: certificatePEMType, Bytes: c.Root.Raw}))
	request, err := pki.CreateOCSPRequest(c.Leaf.Raw, c.Root.Raw, crypto.SHA256, nil)
	if err != nil {
		t.Fatal(err)
	}
	now := testcert.Now()
	for _, reason := range []int{1, 6, 9, 10} {
		raw, err := pki.CreateOCSPResponse(t.Context(), request, c.Leaf.Raw, c.Root.Raw, c.Root.Raw, c.RootKey, pki.OCSPResponseTemplate{Status: pki.OCSPRevoked, ProducedAt: now, ThisUpdate: now, NextUpdate: now.Add(time.Hour), RevocationReason: reason, RevokedAt: now, InvalidityDate: now.Add(-time.Hour), ArchiveCutoff: now.Add(-24 * time.Hour)})
		if err != nil {
			t.Fatal(err)
		}
		path := write(t, filepath.Join(dir, "revoked.der"), raw)
		out, stderr := command(t, fixture, true, nil, "openssl", "ocsp", "-respin", path, "-verify_other", root, "-CAfile", root, "-attime", strconv.FormatInt(now.Unix(), 10), "-resp_text", "-no_nonce")
		for _, marker := range []string{"Cert Status: revoked", "Invalidity Date", "Archive Cutoff", "(0x" + strconv.FormatInt(int64(reason), 16) + ")"} {
			if !bytes.Contains(out, []byte(marker)) {
				t.Fatal(marker, string(out), string(stderr))
			}
		}
	}
}

func TestPKIXPolicyMappingOpenSSL(t *testing.T) {
	selected(t, "portable")
	fixture := newInteropFixture(t)
	dir := t.TempDir()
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
	save := func(name string, v *x509.Certificate) string {
		return write(t, filepath.Join(dir, name), pem.EncodeToMemory(&pem.Block{Type: certificatePEMType, Bytes: v.Raw}))
	}
	root, inter, target := save("root.pem", c.Root), save("issuer.pem", ca), save("leaf.pem", cert)
	for _, inhibit := range []bool{false, true} {
		args := []string{"verify", "-attime", strconv.FormatInt(testcert.Now().Unix(), 10), "-policy_check", "-explicit_policy", "-policy", a.String(), "-CAfile", root, "-untrusted", inter}
		if inhibit {
			args = append(args, "-inhibit_map")
		}
		_, stderr := command(t, fixture, !inhibit, nil, "openssl", append(args, target)...)
		if inhibit && !strings.Contains(string(stderr), "no explicit policy") {
			t.Fatal(string(stderr))
		}
		v, err := pki.NewVerifier(pki.Config{Roots: [][]byte{c.Root.Raw}, Intermediates: [][]byte{ca.Raw}, PathPolicy: pki.PathPolicy{InitialSet: []x509.OID{a}, RequireExplicitPolicy: true, InhibitPolicyMapping: inhibit}})
		if err != nil {
			t.Fatal(err)
		}
		result, _, err := v.Verify(t.Context(), cert.Raw, testcert.Now(), pki.Evidence{})
		if (result != nil) == inhibit || (err == nil) == inhibit {
			t.Fatal(err)
		}
	}
}

func TestOCSPRSAOpenSSL(t *testing.T) {
	selected(t, "portable")
	fixture := newInteropFixture(t)
	c := testcert.New(t)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := *c.Responder
	tmpl.ExtraExtensions = tmpl.Extensions
	responder := testcert.Issue(t, &tmpl, c.Root, key.Public(), c.RootKey)
	req, err := pki.CreateOCSPRequest(c.Leaf.Raw, c.Root.Raw, crypto.SHA256, nil)
	if err != nil {
		t.Fatal(err)
	}
	now := testcert.Now()
	raw, err := pki.CreateOCSPResponse(t.Context(), req, c.Leaf.Raw, c.Root.Raw, responder.Raw, key, pki.OCSPResponseTemplate{ProducedAt: now, ThisUpdate: now, NextUpdate: now.Add(time.Hour), Status: pki.OCSPGood})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	root := write(t, filepath.Join(dir, "root.pem"), pem.EncodeToMemory(&pem.Block{Type: certificatePEMType, Bytes: c.Root.Raw}))
	signer := write(t, filepath.Join(dir, "responder.pem"), pem.EncodeToMemory(&pem.Block{Type: certificatePEMType, Bytes: responder.Raw}))
	path := write(t, filepath.Join(dir, "rsa.der"), raw)
	out, _ := command(t, fixture, true, nil, "openssl", "ocsp", "-respin", path, "-CAfile", root, "-verify_other", signer, "-attime", strconv.FormatInt(now.Unix(), 10), "-resp_text", "-no_nonce")
	if !bytes.Contains(out, []byte("sha256WithRSAEncryption")) {
		t.Fatal(string(out))
	}
}

func TestOCSPNonceEchoOpenSSL(t *testing.T) {
	selected(t, "portable")
	fixture := newInteropFixture(t)
	c := testcert.New(t)
	dir := t.TempDir()
	root := write(t, filepath.Join(dir, "root.pem"), pem.EncodeToMemory(&pem.Block{Type: certificatePEMType, Bytes: c.Root.Raw}))
	req, err := pki.CreateOCSPRequest(c.Leaf.Raw, c.Root.Raw, crypto.SHA256, nil)
	if err != nil {
		t.Fatal(err)
	}
	v, err := der.Read(req, len(req))
	if err != nil {
		t.Fatal(err)
	}
	body, err := der.Sequence(v, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	now := testcert.Now()
	for _, n := range []int{1, 15, 16, 31, 32, 33, 128} {
		nonce := make([]byte, n)
		if _, err := rand.Read(nonce); err != nil {
			t.Fatal(err)
		}
		ext := der.Seq(der.Seq(der.OID(asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 2}), der.Octets(der.Octets(nonce))))
		request := der.Seq(der.Seq(body[0].Bytes, der.Ctx(2, ext)))
		raw, err := pki.CreateOCSPResponse(t.Context(), request, c.Leaf.Raw, c.Root.Raw, c.Root.Raw, c.RootKey, pki.OCSPResponseTemplate{ProducedAt: now, ThisUpdate: now, NextUpdate: now.Add(time.Hour), Status: pki.OCSPGood})
		if err != nil {
			t.Fatal(n, err)
		}
		path := write(t, filepath.Join(dir, "echo.der"), raw)
		out, _ := command(t, fixture, true, nil, "openssl", "ocsp", "-respin", path, "-CAfile", root, "-verify_other", root, "-attime", strconv.FormatInt(now.Unix(), 10), "-resp_text", "-no_nonce")
		text := strings.ToLower(strings.Join(strings.Fields(strings.ReplaceAll(string(out), "\\", "")), ""))
		if !strings.Contains(text, "ocspnonce:"+hex.EncodeToString(der.Octets(nonce))) {
			t.Fatal(n, string(out))
		}
	}
}

func TestOCSPPreferenceOpenSSL(t *testing.T) {
	selected(t, "portable")
	fixture := newInteropFixture(t)
	c := testcert.New(t)
	dir := t.TempDir()
	root := write(t, filepath.Join(dir, "issuer.pem"), pem.EncodeToMemory(&pem.Block{Type: certificatePEMType, Bytes: c.Root.Raw}))
	target := pki.OCSPTarget{CertificateDER: c.Leaf.Raw, IssuerDER: c.Root.Raw}
	pref := der.Seq(der.Seq(der.OID(asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 3})))
	request, err := pki.CreateOCSPRequestMessage(t.Context(), []pki.OCSPTarget{target}, pki.OCSPRequestOptions{PreferredSignatures: [][]byte{pref}})
	if err != nil {
		t.Fatal(err)
	}
	msg, err := pki.ParseOCSPRequestMessage(request)
	if err != nil {
		t.Fatal(err)
	}
	now := testcert.Now()
	for _, tc := range []struct {
		hash   crypto.Hash
		marker string
	}{{0, "ecdsa-with-SHA384"}, {crypto.SHA256, "ecdsa-with-SHA256"}} {
		raw, err := pki.CreateOCSPBatchResponse(t.Context(), msg, []pki.OCSPResponseEntry{{Target: target, Status: pki.OCSPGood, ThisUpdate: now, NextUpdate: now.Add(time.Hour)}}, c.Root.Raw, c.RootKey, pki.OCSPBatchResponseOptions{ProducedAt: now, Hash: tc.hash})
		if err != nil {
			t.Fatal(err)
		}
		path := write(t, filepath.Join(dir, "response.der"), raw)
		out, _ := command(t, fixture, true, nil, "openssl", "ocsp", "-respin", path, "-verify_other", root, "-CAfile", root, "-attime", strconv.FormatInt(now.Unix(), 10), "-resp_text", "-no_nonce")
		if !bytes.Contains(out, []byte("Signature Algorithm: "+tc.marker)) {
			t.Fatalf("expected %s: %s", tc.marker, out)
		}
	}
}
