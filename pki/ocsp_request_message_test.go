package pki_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/skarm/xmlsec/internal/der"
	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/pki"
)

func TestOCSPRequestMessageSignedMultipleTargets(t *testing.T) {
	t.Parallel()
	first, second := testcert.New(t), testcert.New(t)
	targets := []pki.OCSPTarget{{CertificateDER: first.TSA.Raw, IssuerDER: first.Root.Raw}, {CertificateDER: second.Leaf.Raw, IssuerDER: second.Root.Raw}}
	nonce := bytes.Repeat([]byte{0xac}, 32)
	options := pki.OCSPRequestOptions{
		Hash: crypto.SHA384, Nonce: nonce, Signer: first.LeafKey, SignerCertificateDER: first.Leaf.Raw,
		SignatureHash: crypto.SHA512, AdditionalCertificatesDER: [][]byte{first.Root.Raw},
	}
	raw, err := pki.CreateOCSPRequestMessage(t.Context(), targets, options)
	if err != nil {
		t.Fatal(err)
	}

	request, err := pki.ParseOCSPRequestMessage(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !request.Signed() || !bytes.Equal(request.Nonce(), nonce) || !bytes.Equal(request.DER(), raw) {
		t.Fatal("request metadata did not round-trip")
	}
	if !bytes.Equal(request.RequestorNameDER(), der.Ctx(4, first.Leaf.RawSubject)) {
		t.Fatal("signed request did not assert the signer subject")
	}
	ids := request.CertIDs()
	if len(ids) != 2 || ids[0].Hash != crypto.SHA384 || ids[1].Hash != crypto.SHA384 || ids[0].SerialNumber.Cmp(first.TSA.SerialNumber) != 0 || ids[1].SerialNumber.Cmp(second.Leaf.SerialNumber) != 0 || bytes.Equal(ids[0].IssuerKeyHash, ids[1].IssuerKeyHash) {
		t.Fatalf("unexpected CertIDs: %+v", ids)
	}
	hints := request.SignerCertificates()
	if len(hints) != 2 || !bytes.Equal(hints[0], first.Leaf.Raw) || !bytes.Equal(hints[1], first.Root.Raw) {
		t.Fatal("unexpected request certificate hints")
	}
	if err := request.VerifySignature(t.Context(), first.Leaf.Raw); err != nil {
		t.Fatal(err)
	}
	if err := request.VerifySignature(t.Context(), second.Leaf.Raw); !errors.Is(err, pki.ErrEvidence) {
		t.Fatalf("different key with same subject: %v", err)
	}
	if err := request.VerifySignature(t.Context(), nil); !errors.Is(err, pki.ErrPolicy) {
		t.Fatalf("embedded certificate implicitly selected: %v", err)
	}

	tampered := bytes.Clone(raw)
	offset := bytes.Index(tampered, nonce)
	if offset < 0 {
		t.Fatal("nonce absent in DER")
	}
	tampered[offset] ^= 1
	altered, err := pki.ParseOCSPRequestMessage(tampered)
	if err != nil {
		t.Fatal(err)
	}
	if err := altered.VerifySignature(t.Context(), first.Leaf.Raw); !errors.Is(err, pki.ErrEvidence) {
		t.Fatalf("signed nonce modification: %v", err)
	}

	stored := bytes.Clone(raw)
	clear(raw)
	clear(hints[0])
	clear(ids[0].IssuerNameHash)
	clear(ids[0].IssuerKeyHash)
	ids[0].SerialNumber.SetInt64(0)
	clear(request.Nonce())
	clear(request.RequestorNameDER())
	clear(request.DER())
	if !bytes.Equal(request.DER(), stored) || !bytes.Equal(request.Nonce(), nonce) || !bytes.Equal(request.SignerCertificates()[0], first.Leaf.Raw) || request.CertIDs()[0].SerialNumber.Cmp(first.TSA.SerialNumber) != 0 || bytes.Equal(request.CertIDs()[0].IssuerNameHash, ids[0].IssuerNameHash) || bytes.Equal(request.CertIDs()[0].IssuerKeyHash, ids[0].IssuerKeyHash) {
		t.Fatal("parsed request exposed mutable state")
	}
	if err := request.VerifySignature(t.Context(), first.Leaf.Raw); err != nil {
		t.Fatal("signature bytes changed through input or accessor", err)
	}
}

func TestOCSPRequestMessageSignerAlternativeNameAndOmittedHint(t *testing.T) {
	t.Parallel()
	chain := testcert.New(t)
	issue := func(serial int64, subject, dns string) *x509.Certificate {
		return testcert.Issue(t, &x509.Certificate{
			SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: subject}, DNSNames: []string{dns},
			KeyUsage: x509.KeyUsageDigitalSignature, NotBefore: testcert.Now().Add(-time.Hour), NotAfter: testcert.Now().Add(time.Hour),
		}, chain.Root, chain.Leaf.PublicKey, chain.RootKey)
	}
	signer := issue(23, "authorized requester", "query.example")
	sameKeyOtherName := issue(24, "other requester", "other.example")
	options := pki.OCSPRequestOptions{
		Signer: chain.LeafKey, SignerCertificateDER: signer.Raw, OmitSignerCertificate: true,
		RequestorNameDER: der.Wrap(asn1.ClassContextSpecific, 2, false, []byte("QUERY.EXAMPLE")),
	}
	targets := []pki.OCSPTarget{{CertificateDER: chain.Leaf.Raw, IssuerDER: chain.Root.Raw}}
	raw, err := pki.CreateOCSPRequestMessage(t.Context(), targets, options)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := pki.ParseOCSPRequestMessage(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !parsed.Signed() || len(parsed.SignerCertificates()) != 0 {
		t.Fatal("signature or omitted certificate hint did not round-trip")
	}
	if err := parsed.VerifySignature(t.Context(), signer.Raw); err != nil {
		t.Fatal(err)
	}
	if err := parsed.VerifySignature(t.Context(), sameKeyOtherName.Raw); !errors.Is(err, pki.ErrEvidence) {
		t.Fatalf("same-key certificate with another name accepted: %v", err)
	}
	options.SignerCertificateDER = sameKeyOtherName.Raw
	if _, err := pki.CreateOCSPRequestMessage(t.Context(), targets, options); !errors.Is(err, pki.ErrPolicy) {
		t.Fatalf("created a request with an unrelated name: %v", err)
	}
}

func TestOCSPRequestMessageDERProfile(t *testing.T) {
	t.Parallel()
	chain := testcert.New(t)
	legacy, err := pki.CreateOCSPRequest(chain.Leaf.Raw, chain.Root.Raw, crypto.SHA256, nil)
	if err != nil {
		t.Fatal(err)
	}
	created, err := pki.CreateOCSPRequestMessage(t.Context(), []pki.OCSPTarget{{CertificateDER: chain.Leaf.Raw, IssuerDER: chain.Root.Raw}}, pki.OCSPRequestOptions{})
	if err != nil || !bytes.Equal(created, legacy) {
		t.Fatal("unsigned single-certificate compatibility", err)
	}

	value, err := der.Read(legacy, len(legacy))
	if err != nil {
		t.Fatal(err)
	}
	outer, err := der.Sequence(value, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	tbs, err := der.Sequence(outer[0], 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	entries, err := der.Sequence(tbs[0], 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	entry, err := der.Sequence(entries[0], 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	list := tbs[0].FullBytes
	oid := der.OID(asn1.ObjectIdentifier{1, 2, 3, 5})
	valueDER := der.Octets(der.Int(1))
	noncritical := der.Seq(der.Seq(oid, valueDER))
	critical := der.Seq(der.Seq(oid, []byte{1, 1, 0xff}, valueDER))
	contract := []struct {
		name string
		raw  []byte
		want error
	}{
		{"unsigned requestor name", der.Seq(der.Seq(der.Ctx(1, der.Ctx(4, chain.Leaf.RawSubject)), list)), nil},
		{"unknown request extension", der.Seq(der.Seq(list, der.Ctx(2, noncritical))), nil},
		{"unknown per-entry extension", der.Seq(der.Seq(der.Seq(der.Seq(entry[0].FullBytes, der.Ctx(0, noncritical))))), nil},
		{"critical request extension", der.Seq(der.Seq(list, der.Ctx(2, critical))), pki.ErrUnsupported},
		{"critical per-entry extension", der.Seq(der.Seq(der.Seq(der.Seq(entry[0].FullBytes, der.Ctx(0, critical))))), pki.ErrUnsupported},
		{"empty request list", der.Seq(der.Seq(der.Seq())), pki.ErrEvidence},
		{"duplicate CertID", der.Seq(der.Seq(der.Seq(entries[0].FullBytes, entries[0].FullBytes))), pki.ErrEvidence},
		{"explicit default version", der.Seq(der.Seq(der.Ctx(0, der.Int(0)), list)), pki.ErrEvidence},
		{"unsupported version", der.Seq(der.Seq(der.Ctx(0, der.Int(1)), list)), pki.ErrUnsupported},
		{"signature without name", der.Seq(outer[0].FullBytes, der.Ctx(0, der.Seq())), pki.ErrEvidence},
		{"trailing data", append(bytes.Clone(legacy), 0), pki.ErrEvidence},
		{"oversized input", make([]byte, (64<<10)+1), pki.ErrLimit},
	}
	for _, tc := range contract {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			parsed, err := pki.ParseOCSPRequestMessage(tc.raw)
			if tc.want != nil {
				if parsed != nil || !errors.Is(err, tc.want) {
					t.Fatalf("ParseOCSPRequestMessage = (%v, %v), want %v", parsed, err, tc.want)
				}
				return
			}

			if err != nil || parsed.Signed() || len(parsed.CertIDs()) != 1 {
				t.Fatalf("valid unsigned request: %v", err)
			}
			if err := parsed.VerifySignature(t.Context(), chain.Leaf.Raw); !errors.Is(err, pki.ErrEvidence) {
				t.Fatalf("unsigned request authenticated: %v", err)
			}
		})
	}
}

func TestOCSPRequestMessageRejectsInvalidCreationPolicy(t *testing.T) {
	t.Parallel()
	chain := testcert.New(t)
	target := pki.OCSPTarget{CertificateDER: chain.Leaf.Raw, IssuerDER: chain.Root.Raw}
	signed := pki.OCSPRequestOptions{Signer: chain.LeafKey, SignerCertificateDER: chain.Leaf.Raw}
	wrongSigner := signed
	wrongSigner.Signer = chain.TSAKey
	tooManyHints := signed
	tooManyHints.AdditionalCertificatesDER = make([][]byte, 8)
	oversizedHints := signed
	oversizedHints.AdditionalCertificatesDER = [][]byte{make([]byte, 64<<10)}
	for _, tc := range []struct {
		name    string
		targets []pki.OCSPTarget
		options pki.OCSPRequestOptions
		want    error
	}{
		{"empty inputs", nil, pki.OCSPRequestOptions{}, pki.ErrPolicy},
		{"too many targets", make([]pki.OCSPTarget, 65), pki.OCSPRequestOptions{}, pki.ErrPolicy},
		{"duplicate targets", []pki.OCSPTarget{target, target}, pki.OCSPRequestOptions{}, pki.ErrPolicy},
		{"short nonce", []pki.OCSPTarget{target}, pki.OCSPRequestOptions{Nonce: []byte{1}}, pki.ErrPolicy},
		{"missing signer", []pki.OCSPTarget{target}, pki.OCSPRequestOptions{SignerCertificateDER: chain.Leaf.Raw}, pki.ErrPolicy},
		{"missing signer certificate", []pki.OCSPTarget{target}, pki.OCSPRequestOptions{Signer: chain.LeafKey}, pki.ErrPolicy},
		{"different signing key", []pki.OCSPTarget{target}, wrongSigner, nil},
		{"too many certificate hints", []pki.OCSPTarget{target}, tooManyHints, pki.ErrLimit},
		{"too many hint bytes", []pki.OCSPTarget{target}, oversizedHints, pki.ErrLimit},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if raw, err := pki.CreateOCSPRequestMessage(t.Context(), tc.targets, tc.options); raw != nil || err == nil || tc.want != nil && !errors.Is(err, tc.want) {
				t.Fatalf("creation = (%x, %v), want failure %v", raw, err, tc.want)
			}
		})
	}

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if raw, err := pki.CreateOCSPRequestMessage(ctx, []pki.OCSPTarget{target}, signed); raw != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled creation = (%x, %v)", raw, err)
	}
}
