package xades_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/xades"
	"github.com/skarm/xmlsec/xmldsig"
)

func attributeFixture(t *testing.T) ([]byte, []byte, testcert.Chain, xades.BaselineVerifyOptions) {
	t.Helper()
	authority := testcert.New(t)
	signer := makeBaselinePath(t)
	src := input(t)
	opts := signer.options("")
	opts.Template.Certificates = append(opts.Template.Certificates, signer.root.Raw)
	opts.Validation.ValidationReferences = &xades.ValidationCertificateReferences{Complete: [][]byte{signer.issuer.Raw, signer.root.Raw}, Attribute: [][]byte{authority.Leaf.Raw, authority.Root.Raw}}
	digest := sha256.Sum256(signer.leaf.Raw)
	signature, err := ecdsa.SignASN1(rand.Reader, authority.LeafKey, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	opts.Properties.SignedAssertions = []xades.PropertyValue{{Text: base64.StdEncoding.EncodeToString(signature)}}
	opts.AttributeValidation = &xades.ValidationMaterial{Certificates: [][]byte{authority.Leaf.Raw, authority.Root.Raw}, CRLs: [][]byte{testcert.CRL(t, authority)}}
	doc, result, err := xades.SignBaseline(t.Context(), src, src.Root(), signer.signer, signer.leaf.Raw, opts)
	if err != nil {
		t.Fatal(err)
	}
	got := result.AttributeValidation()
	if len(got.Certificates) != 2 || len(got.CRLs) != 1 || !bytes.Equal(got.Certificates[0], authority.Leaf.Raw) || !bytes.Equal(got.Certificates[1], authority.Root.Raw) || !bytes.Equal(got.CRLs[0], opts.AttributeValidation.CRLs[0]) {
		t.Fatal("wrong role material")
	}
	got.Certificates[0][0] ^= 1
	if !bytes.Equal(result.AttributeValidation().Certificates[0], authority.Leaf.Raw) {
		t.Fatal("mutable result")
	}
	raw, err := doc.XML(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return raw, signer.leaf.Raw, authority, opts.Validation
}

func TestBaselineAttributeValidation(t *testing.T) {
	raw, leaf, _, _ := attributeFixture(t)
	for _, property := range []string{"AttrAuthoritiesCertValues", "AttributeRevocationValues"} {
		start := strings.Index(string(raw), "<xades:"+property)
		end := strings.Index(string(raw), "</xades:"+property+">") + len("</xades:"+property+">")
		if start < 0 || end <= start {
			t.Fatal("missing", property)
		}
		dup := baselineDocument(t, string(raw[:end])+string(raw[start:]))
		if result, err := xades.VerifyBaseline(t.Context(), dup, xmldsig.Signatures(dup)[0], leaf, xades.BaselineVerifyOptions{}); err == nil || result != nil {
			t.Fatal("duplicate property accepted", property)
		}
	}
	signer := makeBaselinePath(t)
	src := input(t)
	opts := signer.options("")
	opts.Properties.ClaimedRoles = []xades.PropertyValue{{Text: "no third party"}}
	for _, material := range []xades.ValidationMaterial{{Certificates: [][]byte{signer.root.Raw}}, {CRLs: [][]byte{testcert.CRL(t, testcert.New(t))}}} {
		opts.AttributeValidation = &material
		calls := 0
		if doc, _, err := xades.SignBaseline(t.Context(), src, src.Root(), baselineRecordingSigner{Signer: signer.signer, calls: &calls}, signer.leaf.Raw, opts); err == nil || calls != 0 || doc != nil {
			t.Fatal("attribute material without authority")
		}
	}
}

func TestBaselineCertificateReferences(t *testing.T) {
	raw, leaf, _, opts := attributeFixture(t)
	if bytes.Contains(raw, []byte("IssuerSerialV2")) {
		t.Fatal("unexpected issuer hint")
	}
	doc := baselineDocument(t, string(raw))
	verify := func(opts xades.BaselineVerifyOptions, ok bool) {
		t.Helper()
		got, err := xades.VerifyBaseline(t.Context(), doc, xmldsig.Signatures(doc)[0], leaf, opts)
		if (err == nil) != ok || (got != nil) != ok {
			t.Fatalf("expected %v, got %v", ok, err)
		}
	}
	refs := opts.ValidationReferences
	refs.Complete[0], refs.Complete[1] = refs.Complete[1], refs.Complete[0]
	verify(opts, true)
	for _, set := range []xades.ValidationCertificateReferences{
		{Complete: refs.Complete},
		{Complete: refs.Attribute, Attribute: refs.Complete},
		{Complete: [][]byte{leaf}, Attribute: refs.Attribute},
		{Complete: refs.Complete, Attribute: [][]byte{refs.Attribute[0], refs.Attribute[0]}},
	} {
		opts.ValidationReferences = &set
		verify(opts, false)
	}
	opts.ValidationReferences = refs
	// The authority values require every reference to be present in the signature.
	doc = baselineDocument(t, strings.Replace(string(raw), base64.StdEncoding.EncodeToString(refs.Complete[0]), base64.StdEncoding.EncodeToString(testcert.New(t).Root.Raw), 1))
	verify(opts, false)
	for _, der := range [][]byte{refs.Complete[0], refs.Attribute[0]} {
		sum := sha256.Sum256(der)
		bad := sum
		bad[1] ^= 1
		doc = baselineDocument(t, strings.Replace(string(raw), base64.StdEncoding.EncodeToString(sum[:]), base64.StdEncoding.EncodeToString(bad[:]), 1))
		verify(opts, false)
	}
	signer := makeBaselinePath(t)
	src := input(t)
	sign := signer.options("")
	for _, set := range []xades.ValidationCertificateReferences{
		{Complete: [][]byte{signer.leaf.Raw}},
		{Attribute: [][]byte{signer.root.Raw}},
	} {
		sign.Validation.ValidationReferences = &set
		calls := 0
		if _, _, err := xades.SignBaseline(t.Context(), src, src.Root(), baselineRecordingSigner{Signer: signer.signer, calls: &calls}, signer.leaf.Raw, sign); err == nil || calls != 0 {
			t.Fatal("invalid refs passed preflight")
		}
	}
}
