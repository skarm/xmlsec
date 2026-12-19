package xmldsig_test

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"github.com/skarm/xmlsec/c14n"
	"github.com/skarm/xmlsec/xmldsig"
)

const (
	oldRSA       = "http://www.w3.org/2007/05/xmldsig-more#rsa-sha224"
	oldCanonical = "http://www.w3.org/2006/12/xmlc12n11#"
)

func aliasInput(t *testing.T, c signatureCase) (string, []byte, []byte) {
	t.Helper()
	opt := c.options()
	opt.AllowedCanonicalizationMethods = []string{c14n.Canonical11}
	raw := coreTemplate("s", c.method, c14n.Canonical11, coreRef(dataReferenceURI, c14n.Exclusive), signedObject)
	xml := coreXML(t, coreSign(t, coreParse(t, raw), c.key, opt))
	if !strings.Contains(xml, xmldsig.RSASHA224) || !strings.Contains(xml, c14n.Canonical11) {
		t.Fatal(xml)
	}
	xml = strings.NewReplacer(xmldsig.RSASHA224, oldRSA, c14n.Canonical11, oldCanonical).Replace(xml)
	d := coreParse(t, xml)
	var data bytes.Buffer
	if err := c14n.WriteElement(t.Context(), &data, d.Root().Children()[0], c14n.Options{Algorithm: c14n.Canonical11}); err != nil {
		t.Fatal(err)
	}
	sig, err := xmldsig.SignMessage(t.Context(), data.Bytes(), c.key, c.method, opt.Policy)
	if err != nil {
		t.Fatal(err)
	}
	start, tail, _ := strings.Cut(xml, "<ds:SignatureValue>")
	_, end, _ := strings.Cut(tail, "</ds:SignatureValue>")
	return start + "<ds:SignatureValue>" + base64.StdEncoding.EncodeToString(sig) + "</ds:SignatureValue>" + end, data.Bytes(), sig
}

func TestRFC6931Aliases(t *testing.T) {
	c := signatureCase{xmldsig.RSASHA224, xmldsig.SHA256, rsaKey(t)}
	xml, _, _ := aliasInput(t, c)
	d := coreParse(t, xml)
	opt := c.options()
	opt.AllowedCanonicalizationMethods = []string{c14n.Canonical11}
	if c.verify(t, d, opt) == nil {
		t.Fatal("implicit alias acceptance")
	}
	opt.AllowRFC6931Aliases = true
	r, err := xmldsig.VerifySignature(t.Context(), d, d.Root(), c.key.Public(), opt)
	if err != nil || r.SignatureMethod() != oldRSA || coreXML(t, d) != xml {
		t.Fatalf("alias: %v", err)
	}
	if c.verify(t, coreParse(t, strings.Replace(xml, oldRSA, c.method, 1)), opt) == nil {
		t.Fatal("rewritten signature accepted")
	}
	opt.Policy = xmldsig.DefaultPolicy()
	if c.verify(t, d, opt) == nil {
		t.Fatal("alias bypassed policy")
	}
}

func TestRSASigningMinimum(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	p := xmldsig.DefaultPolicy()
	if _, err := xmldsig.SignMessage(t.Context(), []byte("size"), key, xmldsig.RSASHA256, p); err == nil {
		t.Fatal("1024-bit key accepted")
	}
	if err := xmldsig.VerifyMessage(t.Context(), []byte("size"), make([]byte, 128), key.Public(), xmldsig.RSASHA256, p); !errors.Is(err, xmldsig.ErrKey) {
		t.Fatal(err)
	}
	p.MinRSABits = 1024
	if _, err := xmldsig.SignMessage(t.Context(), []byte("size"), key, xmldsig.RSASHA256, p); !errors.Is(err, xmldsig.ErrPolicy) {
		t.Fatal(err)
	}
}

func TestMACOctets(t *testing.T) {
	message := []byte("vector 88")
	key := testMACKey()
	for _, c := range signatureCases(t) {
		if c.key != nil {
			continue
		}
		p := c.options().Policy
		p.AllowHMACTruncation = true
		tag, err := xmldsig.ComputeHMAC(t.Context(), message, key, c.method, 0, p)
		if err != nil {
			t.Fatal(err)
		}
		if c.method == xmldsig.HMACSHA256 && hex.EncodeToString(tag) != "005dbc202a6550a9f33d5c04151733c5f2ac92b6ca3657d1b98db5942e3c3bfe" {
			t.Fatal("leading octet lost")
		}
		bits := max(128, len(tag)*4)
		short, err := xmldsig.ComputeHMAC(t.Context(), message, key, c.method, bits, p)
		if err != nil || !bytes.Equal(short, tag[:bits/8]) {
			t.Fatalf("%s %v", c.method, err)
		}
		for _, bad := range []int{72, bits - 8, bits + 1, len(tag)*8 + 8} {
			if _, err := xmldsig.ComputeHMAC(t.Context(), message, key, c.method, bad, p); err == nil {
				t.Errorf("%s accepted %d", c.method, bad)
			}
		}
		if err := xmldsig.VerifyHMAC(t.Context(), message, tag[1:], key, c.method, 0, p); err == nil {
			t.Error("short tag accepted")
		}
	}
}

// These are exclusion checks, never evidence of implementation.
func TestExcludedSignatureFamilies(t *testing.T) {
	const more = "http://www.w3.org/2001/04/xmldsig-more#"
	const later = "http://www.w3.org/2007/05/xmldsig-more#"
	const recent = "http://www.w3.org/2021/04/xmldsig-more#"
	for _, uri := range []string{more + "md5", later + "whirlpool"} {
		p := xmldsig.DefaultPolicy()
		p.AllowedDigestMethods = []string{uri}
		if _, err := xmldsig.IntersectPolicies(p, p); !errors.Is(err, xmldsig.ErrAlgorithm) {
			t.Errorf("%s: %v", uri, err)
		}
	}
	for _, uri := range []string{more + "hmac-md5", recent + "siphash-2-4", recent + "xmss-sha2-10-256", recent + "xmssmt-shake256-20-4-192", more + "rsa-md5", more + "rsa-ripemd160", more + "esign-sha1", later + "rsa-whirlpool", later + "md5-rsa-MGF1"} {
		p := xmldsig.DefaultPolicy()
		p.AllowedSignatureMethods = []string{uri}
		if _, err := xmldsig.IntersectPolicies(p, p); !errors.Is(err, xmldsig.ErrAlgorithm) {
			t.Errorf("%s: %v", uri, err)
		}
	}
}
