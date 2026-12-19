package pki

import (
	"bytes"
	"crypto"
	"crypto/x509/pkix"
	"encoding/asn1"
	"strings"
	"testing"

	"github.com/skarm/xmlsec/internal/der"
	"github.com/skarm/xmlsec/internal/signature"
	"github.com/skarm/xmlsec/internal/testutil"
	"github.com/skarm/xmlsec/internal/testutil/testcert"
)

func TestLegacyCRLIssuerVersions(t *testing.T) {
	c := testcert.New(t)
	list, err := parseCRL(t.Context(), testcert.CRL(t, c))
	if err != nil {
		t.Fatal(err)
	}
	value, err := der.Read(c.Root.RawTBSCertificate, len(c.Root.RawTBSCertificate))
	if err != nil {
		t.Fatal(err)
	}
	f, err := der.Sequence(value, 8, 8)
	if err != nil {
		t.Fatal(err)
	}
	alg, err := signature.Select(c.Root.PublicKey, crypto.SHA256, false)
	if err != nil {
		t.Fatal(err)
	}
	for version := 1; version <= 3; version++ {
		var prefix []byte
		if version > 1 {
			prefix = der.Ctx(0, der.Int(version-1))
		}
		body := der.Seq(prefix, f[1].FullBytes, f[2].FullBytes, f[3].FullBytes, f[4].FullBytes, f[5].FullBytes, f[6].FullBytes)
		sig, err := signature.Sign(t.Context(), c.RootKey, alg, body)
		if err != nil {
			t.Fatal(err)
		}
		raw := der.Seq(body, signature.EncAlgorithm(alg), der.Wrap(0, asn1.TagBitString, false, append([]byte{0}, sig...)))
		issuer, err := parseCertificate(raw)
		if err != nil || issuer.Version != version || issuer.KeyUsage != 0 || issuer.CheckSignatureFrom(c.Root) != nil || list.verifySignature(issuer.PublicKey) != nil {
			t.Fatal(version, err)
		}
		matches, err := list.signerMatches(t.Context(), issuer)
		if err != nil || matches != (version < 3) {
			t.Fatal(version, matches, err)
		}
	}
}

func TestCRLInformationAccess(t *testing.T) {
	oid := asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 1}
	access := der.Seq(der.Seq(der.OID(asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 2}), der.Wrap(2, 6, false, []byte("https://ca.example.org/issuer"))))
	var list parsedCRL
	for i, e := range []pkix.Extension{{Id: oid, Value: access}, {Id: oid, Value: der.Seq()}, {Id: oid, Critical: true, Value: access}} {
		if err := list.parseExtension(t.Context(), e); (err == nil) != (i == 0) {
			t.Fatal(i, err)
		}
	}
}

func TestInternationalizedGeneralNames(t *testing.T) {
	for _, tc := range []struct {
		tag         int
		a, b, wrong string
	}{
		{2, "XN--BCHER-KVA.example", "xn--bcher-kva.EXAMPLE", "xn--bcher-kva.example.net"},
		{1, "Alice@XN--BCHER-KVA.example", "Alice@xn--bcher-kva.EXAMPLE", "alice@xn--bcher-kva.example"},
		{6, "https://XN--BCHER-KVA.example/%7Ea", "https://xn--bcher-kva.example/~a", "https://xn--bcher-kva.example/~A"},
	} {
		read := func(s string) crlGeneralName {
			n, err := parseCRLGeneralName(t.Context(), asn1.RawValue{Class: 2, Tag: tc.tag, Bytes: []byte(s)})
			if err != nil {
				t.Fatal(err)
			}
			return n
		}
		if !equalCRLGeneralName(read(tc.a), read(tc.b)) || equalCRLGeneralName(read(tc.a), read(tc.wrong)) {
			t.Fatal(tc.tag)
		}
		if _, err := parseCRLGeneralName(t.Context(), asn1.RawValue{Class: 2, Tag: tc.tag, Bytes: []byte("bücher.example")}); err == nil {
			t.Fatal("unencoded internationalized name")
		}
	}
}

func TestOCSPResponseWireProfile(t *testing.T) {
	c := testcert.New(t)
	req, err := CreateOCSPRequest(c.Leaf.Raw, c.Root.Raw, crypto.SHA256, nil)
	if err != nil {
		t.Fatal(err)
	}
	now := testcert.Now()
	raw, err := CreateOCSPResponse(t.Context(), req, c.Leaf.Raw, c.Root.Raw, c.Root.Raw, c.RootKey, OCSPResponseTemplate{ProducedAt: now, ThisUpdate: now, Status: OCSPGood})
	if err != nil {
		t.Fatal(err)
	}
	data, err := ocspResponseBytes(raw, len(raw))
	if err != nil {
		t.Fatal(err)
	}
	p, response, err := parseBasicOCSP(data, len(data))
	if err != nil || !bytes.Equal(p.tbs, response.FullBytes) || p.parseResponseData(response) != nil {
		t.Fatal(err)
	}
	for _, version := range []int{0, 1} {
		val := der.Seq(der.Ctx(0, der.Int(version)), response.Bytes)
		v, _ := der.Read(val, len(val))
		if p.parseResponseData(v) == nil {
			t.Fatal("explicit or unknown response version")
		}
	}
	other := bytes.Replace(raw, der.OID(oidOCSPBasic()), der.OID(oidOCSPNonce()), 1)
	if _, err := parseOCSP(other, len(other)); err == nil {
		t.Fatal("unknown response type")
	}
	for reason := 0; reason <= 11; reason++ {
		x, _ := asn1.Marshal(asn1.Enumerated(reason))
		entry := singleResponse{status: OCSPRevoked}
		ext := pkix.Extension{Id: asn1.ObjectIdentifier{2, 5, 29, 21}, Value: x}
		err := entry.parseEntryMetadata(ext)
		if (err == nil) != (reason <= 10 && reason != 7) || err == nil && entry.reason != reason {
			t.Fatal(reason, err)
		}
	}
}

func TestCertificateScalarProfile(t *testing.T) {
	c := testcert.New(t)
	v, err := NewVerifier(Config{Roots: [][]byte{c.Root.Raw}})
	if err != nil {
		t.Fatal(err)
	}
	value, err := der.Read(c.Leaf.RawTBSCertificate, len(c.Leaf.RawTBSCertificate))
	if err != nil {
		t.Fatal(err)
	}
	f, err := der.Sequence(value, 8, 8)
	if err != nil {
		t.Fatal(err)
	}
	alg, err := signature.Select(c.Root.PublicKey, crypto.SHA256, false)
	if err != nil {
		t.Fatal(err)
	}
	utc := der.Wrap(0, asn1.TagUTCTime, false, []byte("201201000000Z"))
	future := der.Wrap(0, asn1.TagGeneralizedTime, false, []byte("20500101000000Z"))
	for _, tc := range []struct {
		name  string
		pos   int
		field []byte
		ok    bool
	}{
		{"both times", 4, der.Seq(utc, future), true},
		{"UTC minute precision", 4, der.Seq(der.Wrap(0, asn1.TagUTCTime, false, []byte("2012010000Z")), future), false},
		{"fractional end", 4, der.Seq(utc, der.Wrap(0, asn1.TagGeneralizedTime, false, []byte("20500101000000.1Z"))), false},
		{"serial", 1, der.Int(17), true},
		{"zero serial", 1, der.Int(0), false},
		{"negative serial", 1, der.Int(-1), false},
		{"large serial", 1, der.Wrap(0, asn1.TagInteger, false, bytes.Repeat([]byte{1}, 21)), false},
		{"empty issuer", 3, der.Seq(), false},
		{"wrong signature algorithm", 2, der.Seq(der.OID(signature.RSA())), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fields := make([][]byte, len(f))
			for i, x := range f {
				fields[i] = x.FullBytes
			}
			fields[tc.pos] = tc.field
			body := der.Seq(fields...)
			sig, err := signature.Sign(t.Context(), c.RootKey, alg, body)
			if err != nil {
				t.Fatal(err)
			}
			raw := der.Seq(body, signature.EncAlgorithm(alg), der.Wrap(0, asn1.TagBitString, false, append([]byte{0}, sig...)))
			got, _, err := v.Verify(t.Context(), raw, testcert.Now(), Evidence{})
			if (got != nil) != tc.ok || (err == nil) != tc.ok {
				t.Fatal(err)
			}
		})
	}
}

func TestIndependentCRLIssuerVersions(t *testing.T) {
	vectors := testutil.ReadPKIXVectors(t, "..")
	list, err := parseCRL(t.Context(), vectors.Get(t, "crl-good"))
	if err != nil {
		t.Fatal(err)
	}
	for i, label := range []string{"v1-ca", "v2-ca", "v3-no-usage"} {
		issuer, err := parseCertificate(vectors.Get(t, label))
		if err != nil || issuer.Version != i+1 || issuer.KeyUsage != 0 || list.verifySignature(issuer.PublicKey) != nil {
			t.Fatal(label, err)
		}
		matched, err := list.signerMatches(t.Context(), issuer)
		if err != nil || matched != (i < 2) {
			t.Fatal(label, err)
		}
	}
}

func TestGeneralNameDomainLimits(t *testing.T) {
	label := strings.Repeat("x", 63)
	longest := strings.Repeat(label+".", 3) + label[:61]
	for _, name := range []string{"1.example", "*.example.org", "xn--bcher-kva.example", longest} {
		if !validDNSName(name, true) {
			t.Fatal(name)
		}
	}
	for _, name := range []string{"", "x..example", ".example", "example.", "a-.example", "-a.example", "a.*.example", "x_y.example", longest + "z", label + "x.example"} {
		if validDNSName(name, true) {
			t.Fatal(name)
		}
	}
	for _, name := range []string{"user@[192.0.2.1]", "user@[IPv6:2001:db8::1]", `"a@b"@example.org`} {
		if !validMailboxDomain(name) {
			t.Fatal(name)
		}
	}
	for _, name := range []string{"user@-host", "user@*.example", "user@", "user@[IPv6:127.0.0.1]", "user@[bad]", "a@b@c"} {
		if validMailboxDomain(name) {
			t.Fatal(name)
		}
	}
}
