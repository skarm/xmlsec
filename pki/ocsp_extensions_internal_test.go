package pki

import (
	"bytes"
	"crypto"
	"crypto/dsa" //nolint:staticcheck // RFC 6960 historical DSA/SHA-1 verification only.
	"crypto/fips140"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"testing"
	"time"

	"github.com/skarm/xmlsec/internal/der"
	"github.com/skarm/xmlsec/internal/signature"
	"github.com/skarm/xmlsec/internal/testutil/testcert"
)

func TestOCSPNegotiation(t *testing.T) {
	c := testcert.New(t)
	targets := []OCSPTarget{{CertificateDER: c.Leaf.Raw, IssuerDER: c.Root.Raw}}
	alg, err := signature.Select(c.Root.PublicKey, crypto.SHA384, false)
	if err != nil {
		t.Fatal(err)
	}
	pref := der.Seq(signature.EncAlgorithm(alg))
	wrongKey := der.Seq(signature.EncAlgorithm(alg), der.Seq(der.OID(signature.RSA())))
	wrong, _ := der.Read(wrongKey, len(wrongKey))
	var selected OCSPBatchResponseOptions
	ocspNegotiation{preferences: []asn1.RawValue{wrong}}.selectSignature(c.Root, &selected)
	if selected.Hash != 0 {
		t.Fatal("mismatched public key algorithm selected")
	}
	opt := OCSPRequestOptions{IncludeServiceLocator: true, AcceptableResponses: []asn1.ObjectIdentifier{oidOCSPBasic()}, PreferredSignatures: [][]byte{pref}}
	raw, err := CreateOCSPRequestMessage(t.Context(), targets, opt)
	if err != nil {
		t.Fatal(err)
	}
	msg, err := ParseOCSPRequestMessage(raw)
	if err != nil {
		t.Fatal(err)
	}
	explicit := OCSPBatchResponseOptions{Hash: crypto.SHA512}
	msg.negotiation.selectSignature(c.Root, &explicit)
	if explicit.Hash != crypto.SHA512 {
		t.Fatal("explicit hash overridden")
	}
	name, _ := msg.ServiceLocator(0)
	if !bytes.Equal(name, c.Leaf.RawIssuer) || !msg.AcceptableResponses()[0].Equal(oidOCSPBasic()) || !bytes.Equal(msg.PreferredSignatures()[0], pref) {
		t.Fatal("request hints lost")
	}
	name[0] ^= 1
	got, _ := msg.ServiceLocator(0)
	if !bytes.Equal(got, c.Leaf.RawIssuer) {
		t.Fatal("borrowed name")
	}
	now := testcert.Now()
	response, err := CreateOCSPBatchResponse(t.Context(), msg, []OCSPResponseEntry{{Target: targets[0], Status: OCSPGood, ThisUpdate: now, NextUpdate: now.Add(time.Hour)}}, c.Root.Raw, c.RootKey, OCSPBatchResponseOptions{ProducedAt: now})
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := parseOCSP(response, len(response))
	if err != nil || !parsed.alg.Algorithm.Equal(alg.Algorithm) {
		t.Fatal("preference ignored", err)
	}
	if _, err := VerifyOCSPBatch(t.Context(), msg, response, targets, now, OCSPBatchVerifyOptions{}); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []OCSPRequestOptions{{AcceptableResponses: []asn1.ObjectIdentifier{{1, 2, 3}}}, {PreferredSignatures: [][]byte{der.Seq(der.Int(1))}}} {
		if _, err := CreateOCSPRequestMessage(t.Context(), targets, bad); err == nil {
			t.Fatal("invalid negotiation accepted")
		}
	}
	if _, err := ParseOCSPRequestMessage(bytes.Replace(raw, c.Leaf.RawIssuer, append([]byte{0x31}, c.Leaf.RawIssuer[1:]...), 1)); err == nil {
		t.Fatal("invalid locator accepted")
	}
}

func TestOCSPStatusExtensions(t *testing.T) {
	c := testcert.New(t)
	req, err := CreateOCSPRequest(c.Leaf.Raw, c.Root.Raw, crypto.SHA256, nil)
	if err != nil {
		t.Fatal(err)
	}
	now := testcert.Now()
	ref := OCSPCRLReference{URL: "https://example.org/crl", Number: "42", Time: now}
	opt := OCSPResponseTemplate{ProducedAt: now, ThisUpdate: now, NextUpdate: now.Add(time.Hour), Status: OCSPGood, CRLReference: &ref}
	issue := func() ([]byte, error) {
		return CreateOCSPResponse(t.Context(), req, c.Leaf.Raw, c.Root.Raw, c.Root.Raw, c.RootKey, opt)
	}
	raw, err := issue()
	if err != nil {
		t.Fatal(err)
	}
	_, report, err := VerifyOCSP(t.Context(), raw, c.Leaf.Raw, c.Root.Raw, now, OCSPOptions{})
	if err != nil || !report.HasCRLReference || report.CRLReference != ref {
		t.Fatal(report, err)
	}
	opt.Status = OCSPRevoked
	opt.RevokedAt = time.Unix(0, 0)
	opt.RevocationReason = 6
	opt.ExtendedRevoked = true
	if _, err := issue(); err == nil {
		t.Fatal("CRL for never-issued certificate")
	}
	opt.CRLReference = nil
	for _, extended := range []bool{false, true} {
		opt.ExtendedRevoked = extended
		raw, err = issue()
		if err != nil {
			t.Fatal(err)
		}
		result, report, err := VerifyOCSP(t.Context(), raw, c.Leaf.Raw, c.Root.Raw, now, OCSPOptions{})
		if result != nil || !errors.Is(err, ErrRevoked) || report.NeverIssued != extended || report.Status != OCSPRevoked {
			t.Fatal(report, err)
		}
	}
}

func TestOCSPLegacySignatures(t *testing.T) {
	if fips140.Enabled() {
		t.Skip("legacy signatures disabled")
	}
	c := testcert.New(t)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := *c.Responder
	tmpl.ExtraExtensions = tmpl.Extensions
	responder := testcert.Issue(t, &tmpl, c.Root, &key.PublicKey, c.RootKey)
	now := testcert.Now()
	id, err := makeCertID(t.Context(), c.Leaf, c.Root, crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	entry, err := encodeOCSPResponseEntry(id, OCSPResponseTemplate{Status: OCSPGood, ProducedAt: now, ThisUpdate: now, NextUpdate: now.Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	produced, _ := genTime(now)
	p := parsedOCSP{tbs: der.Seq(der.Ctx(1, responder.RawSubject), produced, der.Seq(entry))}
	digest := sha1.Sum(p.tbs)
	p.alg.Algorithm = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 5}
	p.sig, err = rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA1, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	checkLegacySignature(t, c, responder, p, OCSPOptions{AllowLegacySHA1Signatures: true})
	var d dsa.PrivateKey
	if err := dsa.GenerateParameters(&d.Parameters, rand.Reader, dsa.L1024N160); err != nil {
		t.Fatal(err)
	}
	if err := dsa.GenerateKey(&d, rand.Reader); err != nil {
		t.Fatal(err)
	}
	r, s, err := dsa.Sign(rand.Reader, &d, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	p.alg.Algorithm = asn1.ObjectIdentifier{1, 2, 840, 10040, 4, 3}
	rb, _ := asn1.Marshal(r)
	sb, _ := asn1.Marshal(s)
	p.sig = der.Seq(rb, sb)
	if !legacyDSAKey(&d.PublicKey) {
		t.Fatal("DSA parameters")
	}
	// x509.CreateCertificate cannot encode DSA public keys. Replace the
	// SPKI in the fixture and re-sign the actual TBSCertificate with its CA.
	params, _ := asn1.Marshal(d.Parameters)
	y, _ := asn1.Marshal(d.Y)
	spki := der.Seq(der.Seq(der.OID(asn1.ObjectIdentifier{1, 2, 840, 10040, 4, 1}), params), der.Wrap(0, asn1.TagBitString, false, append([]byte{0}, y...)))
	v, _ := der.Read(responder.RawTBSCertificate, len(responder.RawTBSCertificate))
	body := der.Seq(bytes.Replace(v.Bytes, responder.RawSubjectPublicKeyInfo, spki, 1))
	alg, _ := signature.Select(c.Root.PublicKey, crypto.SHA256, false)
	sig, err := signature.Sign(t.Context(), c.RootKey, alg, body)
	if err != nil {
		t.Fatal(err)
	}
	raw := der.Seq(body, signature.EncAlgorithm(alg), der.Wrap(0, asn1.TagBitString, false, append([]byte{0}, sig...)))
	cert, err := x509.ParseCertificate(raw)
	if err != nil {
		t.Fatal(err)
	}
	opt := OCSPOptions{AllowLegacySHA1Signatures: true}
	if verifyOCSPSignature(cert, c.Root, p, opt) == nil {
		t.Fatal("unpinned DSA accepted")
	}
	opt.Authorities = []OCSPAuthority{{ResponderCertificateDER: raw, IssuerCertificateDER: c.Root.Raw}}
	checkLegacySignature(t, c, cert, p, opt)
}

func checkLegacySignature(t *testing.T, chain testcert.Chain, c *x509.Certificate, p parsedOCSP, opt OCSPOptions) {
	t.Helper()
	verify := func(o OCSPOptions) error {
		bits, _ := asn1.Marshal(asn1.BitString{Bytes: p.sig, BitLength: len(p.sig) * 8})
		basic := der.Seq(p.tbs, signature.EncAlgorithm(p.alg), bits, der.Ctx(0, der.Seq(c.Raw)))
		status, _ := asn1.Marshal(asn1.Enumerated(0))
		raw := der.Seq(status, der.Ctx(0, der.Seq(der.OID(oidOCSPBasic()), der.Octets(basic))))
		_, _, err := VerifyOCSP(t.Context(), raw, chain.Leaf.Raw, chain.Root.Raw, testcert.Now(), o)
		return err
	}
	if verify(OCSPOptions{}) == nil {
		t.Fatal("accepted by default")
	}
	if err := verify(opt); err != nil {
		t.Fatal(err)
	}
	p.sig[0] ^= 1
	if verify(opt) == nil {
		t.Fatal("bad signature accepted")
	}
}

func TestGeneratedOCSPNonce(t *testing.T) {
	c := testcert.New(t)
	targets := []OCSPTarget{{CertificateDER: c.Leaf.Raw, IssuerDER: c.Root.Raw}}
	for _, n := range []int{32, 64, 128} {
		var previous []byte
		for range 2 {
			raw, err := CreateOCSPRequestMessage(t.Context(), targets, OCSPRequestOptions{NonceSize: n})
			if err != nil {
				t.Fatal(err)
			}
			msg, err := ParseOCSPRequestMessage(raw)
			if err != nil || len(msg.Nonce()) != n || bytes.Equal(previous, msg.Nonce()) {
				t.Fatal(n, err)
			}
			previous = msg.Nonce()
		}
	}
	for _, opt := range []OCSPRequestOptions{{NonceSize: -1}, {NonceSize: 31}, {NonceSize: 129}, {NonceSize: 32, Nonce: make([]byte, 32)}} {
		if raw, err := CreateOCSPRequestMessage(t.Context(), targets, opt); raw != nil || !errors.Is(err, ErrPolicy) {
			t.Fatal(err)
		}
	}
}

func TestOCSPEntryMetadata(t *testing.T) {
	c := testcert.New(t)
	req, err := CreateOCSPRequest(c.Leaf.Raw, c.Root.Raw, crypto.SHA256, nil)
	if err != nil {
		t.Fatal(err)
	}
	now := testcert.Now()
	template := OCSPResponseTemplate{Status: OCSPRevoked, ProducedAt: now, ThisUpdate: now, NextUpdate: now.Add(time.Hour), RevokedAt: now, RevocationReason: 1, InvalidityDate: now.Add(-time.Hour), ArchiveCutoff: now.Add(-24 * time.Hour)}
	raw, err := CreateOCSPResponse(t.Context(), req, c.Leaf.Raw, c.Root.Raw, c.Root.Raw, c.RootKey, template)
	if err != nil {
		t.Fatal(err)
	}
	result, report, err := VerifyOCSP(t.Context(), raw, c.Leaf.Raw, c.Root.Raw, now, OCSPOptions{})
	if result != nil || !errors.Is(err, ErrRevoked) || report.InvalidityDate != template.InvalidityDate || report.ArchiveCutoff != template.ArchiveCutoff {
		t.Fatal(report, err)
	}
	if facts := report.Evidence(); len(facts) != 1 || !facts[0].InvalidityDate().Equal(template.InvalidityDate) {
		t.Fatal("missing authenticated invalidity date")
	}
	template.Status = OCSPGood
	if _, err := CreateOCSPResponse(t.Context(), req, c.Leaf.Raw, c.Root.Raw, c.Root.Raw, c.RootKey, template); !errors.Is(err, ErrPolicy) {
		t.Fatal(err)
	}
}

func TestOCSPRSASHA256Profile(t *testing.T) {
	c := testcert.New(t)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := *c.Responder
	tmpl.ExtraExtensions = tmpl.Extensions
	responder := testcert.Issue(t, &tmpl, c.Root, key.Public(), c.RootKey)
	req, err := CreateOCSPRequest(c.Leaf.Raw, c.Root.Raw, crypto.SHA256, nil)
	if err != nil {
		t.Fatal(err)
	}
	now := testcert.Now()
	raw, err := CreateOCSPResponse(t.Context(), req, c.Leaf.Raw, c.Root.Raw, responder.Raw, key, OCSPResponseTemplate{ProducedAt: now, ThisUpdate: now, NextUpdate: now.Add(time.Hour), Status: OCSPGood})
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := parseOCSP(raw, len(raw))
	if err != nil || !parsed.alg.Algorithm.Equal(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 11}) {
		t.Fatal(err)
	}
	if _, report, err := VerifyOCSP(t.Context(), raw, c.Leaf.Raw, c.Root.Raw, now, OCSPOptions{}); err != nil || report.Signature != Valid {
		t.Fatal(report, err)
	}
	raw[bytes.Index(raw, parsed.sig)] ^= 1
	if result, report, err := VerifyOCSP(t.Context(), raw, c.Leaf.Raw, c.Root.Raw, now, OCSPOptions{}); err == nil || result != nil || report.Signature != Invalid {
		t.Fatal(report, err)
	}
}
