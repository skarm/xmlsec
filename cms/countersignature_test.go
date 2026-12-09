package cms_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/skarm/xmlsec/cms"
	"github.com/skarm/xmlsec/internal/der"
	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/pki"
)

func TestCMSCountersignatureDotNetFixture(t *testing.T) {
	t.Parallel()
	// SignedCms generated and verified both countersignatures. See the fixture
	// generator in testdata/countersignature-dotnet; no .NET runtime is needed here.
	raw, err := os.ReadFile("testdata/countersignature-dotnet.der")
	if err != nil {
		t.Fatal(err)
	}
	message := parseCountersignedTestMessage(t, raw)
	if message.SignerCount() != 1 || string(message.UnverifiedContent()) != "Independent .NET countersignature fixture" {
		t.Fatal("unexpected fixture message")
	}

	certificates := make(map[string][]byte)
	for _, raw := range message.Certificates() {
		certificate, err := x509.ParseCertificate(raw)
		if err != nil {
			t.Fatal(err)
		}
		certificates[certificate.Subject.CommonName] = raw
	}
	parent := verifyCounterParent(t, message, certificates["CMS fixture primary"])
	count, err := message.CountersignatureCount([]int{0})
	if err != nil || count != 2 {
		t.Fatalf("fixture countersignatures = %d, %v", count, err)
	}

	for name, hash := range map[string]crypto.Hash{"CMS fixture SHA256 counter": crypto.SHA256, "CMS fixture SHA384 counter": crypto.SHA384} {
		var matches int
		for i := range count {
			counter, err := message.VerifyCountersignature(t.Context(), []int{0, i}, parent, certificates[name], cms.CountersignatureVerifyOptions{})
			if errors.Is(err, cms.ErrCertificate) {
				continue
			}
			if err != nil || counter.SignatureHash() != hash {
				t.Fatalf(".NET countersignature %q = %s, %v", name, counter.SignatureHash(), err)
			}
			assertCMSCounterDigest(t, counter, parent.SignatureValue())
			matches++
		}
		if matches != 1 {
			t.Fatalf("countersigner %q matched %d entries", name, matches)
		}
	}
}

func TestCMSCountersignatureNestedRoundTrip(t *testing.T) {
	t.Parallel()
	chain := testcert.New(t)
	content := []byte("detached original message")
	raw, err := cms.Sign(t.Context(), content, []cms.Signer{{Key: chain.ResponderKey, CertificateDER: chain.Responder.Raw}}, cms.SignOptions{Detached: true})
	if err != nil {
		t.Fatal(err)
	}
	base := parseCountersignedTestMessage(t, raw)
	verifyOptions := cms.VerifyOptions{ExpectedContentType: cms.DataOID(), DetachedContent: &content, DiscardContent: true}
	verified, err := base.Verify(t.Context(), [][]byte{chain.Responder.Raw}, verifyOptions)
	if err != nil {
		t.Fatal(err)
	}
	originalParent := verified.Signers()[0]
	attached, err := base.Countersign(t.Context(), []int{0}, cms.Signer{Key: chain.LeafKey, CertificateDER: chain.Leaf.Raw, Hash: crypto.SHA384, SubjectKeyIdentifier: true}, cms.CountersignOptions{})
	if err != nil {
		t.Fatal(err)
	}
	first := parseCountersignedTestMessage(t, attached)
	nested, err := first.Countersign(t.Context(), []int{0, 0}, cms.Signer{Key: chain.TSAKey, CertificateDER: chain.TSA.Raw}, cms.CountersignOptions{OmitCertificate: true})
	if err != nil {
		t.Fatal(err)
	}
	message := parseCountersignedTestMessage(t, nested)
	if !message.Detached() || !bytes.Equal(base.DER(), raw) || len(message.Certificates()) != 2 || message.SignerCount() != 1 {
		t.Fatal("countersigning changed content placement, source DER, signer count or certificate hints")
	}
	for _, path := range [][]int{{0}, {0, 0}} {
		if n, err := message.CountersignatureCount(path); n != 1 || err != nil {
			t.Fatalf("CountersignatureCount(%v) = %d, %v", path, n, err)
		}
	}
	verified, err = message.Verify(t.Context(), [][]byte{chain.Responder.Raw}, verifyOptions)
	if err != nil {
		t.Fatal(err)
	}
	parent := verified.Signers()[0]
	if verified.TrustChecked() || !bytes.Equal(parent.SignatureValue(), originalParent.SignatureValue()) || len(verified.Content()) != 0 {
		t.Fatal("parent verification state changed after countersigning")
	}
	clear(parent.SignatureValue())
	if _, err := message.VerifyCountersignature(t.Context(), []int{0, 0}, originalParent, chain.Leaf.Raw, cms.CountersignatureVerifyOptions{}); !errors.Is(err, cms.ErrSignature) {
		t.Fatalf("attached counter accepted a parent result from another SignerInfo: %v", err)
	}
	if _, err := message.VerifyCountersignature(t.Context(), []int{0, 0, 0}, parent, chain.TSA.Raw, cms.CountersignatureVerifyOptions{}); !errors.Is(err, cms.ErrSignature) {
		t.Fatalf("grandchild accepted a result for the wrong parent: %v", err)
	}
	if _, err := message.VerifyCountersignature(t.Context(), []int{0, 0}, parent, nil, cms.CountersignatureVerifyOptions{}); !errors.Is(err, cms.ErrCertificate) {
		t.Fatalf("embedded certificate selected implicitly: %v", err)
	}

	child, err := message.VerifyCountersignature(t.Context(), []int{0, 0}, parent, chain.Leaf.Raw, cms.CountersignatureVerifyOptions{RequireCertificateBinding: true})
	if err != nil || child.Trust() != nil || !child.CertificateBound() || child.SignatureHash() != crypto.SHA384 {
		t.Fatalf("countersigner did not authenticate with its own digest/SID: %v", err)
	}
	assertCMSCounterDigest(t, child, parent.SignatureValue())
	grandchild, err := message.VerifyCountersignature(t.Context(), []int{0, 0, 0}, child, chain.TSA.Raw, cms.CountersignatureVerifyOptions{})
	if err != nil || grandchild.SignatureHash() != crypto.SHA256 || !bytes.Equal(grandchild.CertificateDER(), chain.TSA.Raw) {
		t.Fatalf("nested countersigner: %v", err)
	}
	assertCMSCounterDigest(t, grandchild, child.SignatureValue())
}

func assertCMSCounterDigest(t *testing.T, child cms.SignerResult, parentValue []byte) {
	t.Helper()
	state := child.SignatureHash().New()
	_, _ = state.Write(parentValue)
	expected := der.Octets(state.Sum(nil))
	hasDigest := false
	for _, attr := range child.SignedAttributes() {
		switch attr.OID.String() {
		case "1.2.840.113549.1.9.3":
			t.Fatal("contentType present in countersignature")
		case "1.2.840.113549.1.9.4":
			hasDigest = len(attr.ValuesDER) == 1 && bytes.Equal(attr.ValuesDER[0], expected)
		}
	}
	if !hasDigest {
		t.Fatal("messageDigest did not bind the exact parent SignatureValue octets")
	}
}

func TestCMSCountersignatureExplicitTrust(t *testing.T) {
	t.Parallel()
	chain := testcert.New(t)
	base, _ := countersignatureTestBase(t, chain)
	raw, err := base.Countersign(t.Context(), []int{0}, cms.Signer{Key: chain.LeafKey, CertificateDER: chain.Leaf.Raw}, cms.CountersignOptions{})
	if err != nil {
		t.Fatal(err)
	}
	message := parseCountersignedTestMessage(t, raw)
	parent := verifyCounterParent(t, message, chain.Responder.Raw)
	other := testcert.New(t)
	for _, tc := range []struct {
		name string
		root []byte
		at   time.Time
		want error
	}{
		{"trusted", chain.Root.Raw, testcert.Now(), nil},
		{"other trust anchor", other.Root.Raw, testcert.Now(), cms.ErrTrust},
		{"expired", chain.Root.Raw, testcert.Now().AddDate(2, 0, 0), cms.ErrTrust},
		{"missing explicit time", chain.Root.Raw, time.Time{}, cms.ErrPolicy},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			verifier, err := pki.NewVerifier(pki.Config{Roots: [][]byte{tc.root}})
			if err != nil {
				t.Fatal(err)
			}
			child, err := message.VerifyCountersignature(t.Context(), []int{0, 0}, parent, chain.Leaf.Raw, cms.CountersignatureVerifyOptions{
				Trust: &cms.TrustOptions{Verifier: verifier, VerificationTime: tc.at},
			})
			if !errors.Is(err, tc.want) {
				t.Fatalf("trust = %v, want %v", err, tc.want)
			}
			if tc.want == nil && (child.Trust() == nil || parent.Trust() != nil) || tc.want != nil && child.SignatureHash() != 0 {
				t.Fatal("unexpected trust or authentication state")
			}
		})
	}
}

func TestCMSCountersignatureRepeatedAttributesAndDirectSignatures(t *testing.T) {
	t.Parallel()
	chain := testcert.New(t)
	base, parent := countersignatureTestBase(t, chain)
	signatureOctets := parent.SignatureValue()
	leaf := counterSignerInfoFixture(t, chain.Leaf, chain.LeafKey, 1, signatureOctets, nil)
	tsa := counterSignerInfoFixture(t, chain.TSA, chain.TSAKey, 1, signatureOctets, nil)
	wrong := counterSignerInfoFixture(t, chain.TSA, chain.TSAKey, 1, der.Octets(signatureOctets), nil)
	raw := withCounterAttrs(t, base.DER(), counterAttribute(leaf, tsa), counterAttribute(wrong))
	message := parseCountersignedTestMessage(t, raw)
	parent = verifyCounterParent(t, message, chain.Responder.Raw)
	if n, err := message.CountersignatureCount([]int{0}); n != 3 || err != nil {
		t.Fatalf("counter attributes = %d, %v", n, err)
	}
	var leafOK, tsaOK, tsaInvalid int
	for i := range 3 {
		child, err := message.VerifyCountersignature(t.Context(), []int{0, i}, parent, chain.Leaf.Raw, cms.CountersignatureVerifyOptions{})
		if err == nil {
			leafOK++
			if len(child.SignedAttributes()) != 0 {
				t.Fatal("fixture unexpectedly contained signed attributes")
			}
			continue
		}
		if !errors.Is(err, cms.ErrCertificate) {
			t.Fatal(err)
		}

		_, err = message.VerifyCountersignature(t.Context(), []int{0, i}, parent, chain.TSA.Raw, cms.CountersignatureVerifyOptions{})
		switch {
		case err == nil:
			tsaOK++
		case errors.Is(err, cms.ErrSignature):
			tsaInvalid++
		default:
			t.Fatal(err)
		}
	}
	if leafOK != 1 || tsaOK != 1 || tsaInvalid != 1 {
		t.Fatalf("unexpected signatures: leaf=%d TSA=%d badTSA=%d", leafOK, tsaOK, tsaInvalid)
	}
}

func TestCMSCountersignatureRejectsMalformedAndExcessiveValues(t *testing.T) {
	t.Parallel()
	chain := testcert.New(t)
	base, parent := countersignatureTestBase(t, chain)
	value := parent.SignatureValue()
	messageDigestOID := asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 4}
	contentTypeOID := asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 3}
	digest := sha256.Sum256(value)
	md := der.Seq(der.OID(messageDigestOID), der.Set(der.Octets(digest[:])))
	ct := der.Seq(der.OID(contentTypeOID), der.Set(der.OID(cms.DataOID())))
	custom := der.Seq(der.OID(asn1.ObjectIdentifier{1, 2, 3, 4}), der.Set(der.Int(1)))
	direct := counterSignerInfoFixture(t, chain.Leaf, chain.LeafKey, 1, value, nil)
	// Build a legal ASN.1 tree with five countersignature edges. Each wrapper
	// surrounds the previous complete lower level.
	deep := direct
	directValue, _ := der.Read(direct, len(direct))
	for range 4 {
		deep = der.Seq(directValue.Bytes, der.Wrap(asn1.ClassContextSpecific, 1, true, counterAttribute(deep)))
	}
	wide := make([][]byte, 64)
	for i := range wide {
		wide[i] = direct
	}
	for _, tc := range []struct {
		name  string
		attrs [][]byte
		want  error
	}{
		{"non-SignerInfo value", [][]byte{counterAttribute(der.Int(1))}, cms.ErrSyntax},
		{"no attribute values", [][]byte{counterAttribute()}, cms.ErrSyntax},
		{"wrong version for issuer and serial", [][]byte{counterAttribute(counterSignerInfoFixture(t, chain.Leaf, chain.LeafKey, 3, value, nil))}, cms.ErrSyntax},
		{"content type forbidden", [][]byte{counterAttribute(counterSignerInfoFixture(t, chain.Leaf, chain.LeafKey, 1, value, [][]byte{md, ct}))}, cms.ErrSyntax},
		{"missing digest", [][]byte{counterAttribute(counterSignerInfoFixture(t, chain.Leaf, chain.LeafKey, 1, value, [][]byte{custom}))}, cms.ErrSyntax},
		{"digest duplicated", [][]byte{counterAttribute(counterSignerInfoFixture(t, chain.Leaf, chain.LeafKey, 1, value, [][]byte{md, md}))}, cms.ErrSyntax},
		{"digest wrong type", [][]byte{counterAttribute(counterSignerInfoFixture(t, chain.Leaf, chain.LeafKey, 1, value, [][]byte{der.Seq(der.OID(messageDigestOID), der.Set(der.Int(1)))}))}, cms.ErrSyntax},
		{"too many nested edges", [][]byte{counterAttribute(deep)}, cms.ErrPolicy},
		{"too many countersignatures across attributes", [][]byte{counterAttribute(wide...), counterAttribute(direct)}, cms.ErrPolicy},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			raw := withCounterAttrs(t, base.DER(), tc.attrs...)
			if parsed, err := cms.Parse(t.Context(), raw, cms.Limits{}); parsed != nil || !errors.Is(err, tc.want) {
				t.Fatalf("parse = %v, %v, wanted %v", parsed != nil, err, tc.want)
			}
		})
	}
}

func TestCMSCountersignatureCreationLimits(t *testing.T) {
	t.Parallel()
	chain := testcert.New(t)
	base, _ := countersignatureTestBase(t, chain)
	signer := cms.Signer{Key: chain.LeafKey, CertificateDER: chain.Leaf.Raw}
	for _, limit := range []cms.Limits{{MaxCertificates: 1}, {MaxBytes: base.Size()}} {
		parsed, err := cms.Parse(t.Context(), base.DER(), limit)
		if err != nil {
			t.Fatal(err)
		}
		if raw, err := parsed.Countersign(t.Context(), []int{0}, signer, cms.CountersignOptions{}); raw != nil || !errors.Is(err, cms.ErrPolicy) {
			t.Fatalf("creation limit %+v, size=%d error=%v", limit, len(raw), err)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if raw, err := base.Countersign(ctx, []int{0}, signer, cms.CountersignOptions{}); raw != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled countersigning = %x, %v", raw, err)
	}
	if raw, err := base.Countersign(t.Context(), []int{0, 0}, signer, cms.CountersignOptions{}); raw != nil || !errors.Is(err, cms.ErrPolicy) {
		t.Fatalf("invalid parent path = %x, %v", raw, err)
	}
}

func TestCMSCountersignatureRejectsRotatedProviderKey(t *testing.T) {
	t.Parallel()
	chain := testcert.New(t)
	base, _ := countersignatureTestBase(t, chain)
	provider := &rotatingCountersignatureProvider{Signer: chain.TSAKey, original: chain.LeafKey.Public()}
	signer := cms.Signer{Key: provider, CertificateDER: chain.Leaf.Raw}

	if raw, err := base.Countersign(t.Context(), []int{0}, signer, cms.CountersignOptions{}); raw != nil || !errors.Is(err, cms.ErrSignature) {
		t.Fatalf("countersigning with a rotated key returned %d bytes and %v", len(raw), err)
	}
}

type rotatingCountersignatureProvider struct {
	crypto.Signer
	original crypto.PublicKey
}

func (s *rotatingCountersignatureProvider) Public() crypto.PublicKey {
	if s.original == nil {
		return s.Signer.Public()
	}

	key := s.original
	s.original = nil

	return key
}

func countersignatureTestBase(t *testing.T, chain testcert.Chain) (*cms.SignedData, cms.SignerResult) {
	t.Helper()
	raw, err := cms.Sign(t.Context(), []byte("original message"), []cms.Signer{{Key: chain.ResponderKey, CertificateDER: chain.Responder.Raw}}, cms.SignOptions{})
	if err != nil {
		t.Fatal(err)
	}
	base := parseCountersignedTestMessage(t, raw)

	return base, verifyCounterParent(t, base, chain.Responder.Raw)
}

func parseCountersignedTestMessage(t *testing.T, raw []byte) *cms.SignedData {
	t.Helper()
	message, err := cms.Parse(t.Context(), raw, cms.Limits{})
	if err != nil {
		t.Fatal(err)
	}

	return message
}

func verifyCounterParent(t *testing.T, message *cms.SignedData, certificate []byte) cms.SignerResult {
	t.Helper()
	verified, err := message.Verify(t.Context(), [][]byte{certificate}, cms.VerifyOptions{ExpectedContentType: cms.DataOID()})
	if err != nil {
		t.Fatal(err)
	}

	return verified.Signers()[0]
}

func withCounterAttrs(t *testing.T, raw []byte, attrs ...[]byte) []byte {
	t.Helper()
	return rewriteSigner(t, raw, func(fields []asn1.RawValue) [][]byte {
		unsigned := der.Set(attrs...)
		unsigned[0] = 0xa1

		return append(signerBytes(fields), unsigned)
	})
}

func counterAttribute(values ...[]byte) []byte {
	return der.Seq(der.OID(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 6}), der.Set(values...))
}

func counterSignerInfoFixture(t *testing.T, certificate *x509.Certificate, key *ecdsa.PrivateKey, version int, content []byte, attrs [][]byte) []byte {
	t.Helper()
	serial, err := asn1.Marshal(certificate.SerialNumber)
	if err != nil {
		t.Fatal(err)
	}
	digestAI := der.Seq(der.OID(asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}))
	signerAI := der.Seq(der.OID(asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}))
	parts := [][]byte{der.Int(version), der.Seq(certificate.RawIssuer, serial), digestAI}
	if len(attrs) > 0 {
		content = der.Set(attrs...)
	}
	digest := sha256.Sum256(content)
	signature, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	if len(attrs) > 0 {
		content[0] = 0xa0
		parts = append(parts, content)
	}

	return der.Seq(append(parts, signerAI, der.Octets(signature))...)
}
