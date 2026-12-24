package xades_test

import (
	"bytes"
	"testing"

	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/xades"
)

func signerMaterialFixture(t *testing.T, c testcert.Chain, anyData bool) []byte {
	t.Helper()
	src := input(t)
	opts := makeBaselinePath(t).options("")
	opts.Template.Certificates = nil
	m := &xades.ValidationMaterial{Certificates: [][]byte{c.Root.Raw}, CRLs: [][]byte{testcert.CRL(t, c)}}
	opts.SignerValidation = m
	if anyData {
		opts.AnyValidation = m
		opts.SignerValidation = nil
	}
	doc, result, err := xades.SignBaseline(t.Context(), src, src.Root(), c.LeafKey, c.Leaf.Raw, opts)
	if err != nil {
		t.Fatal(err)
	}
	got := result.SignerValidation()
	if anyData {
		if len(got.Certificates)+len(got.CRLs) != 0 {
			t.Fatal("mixed signer and supplemental evidence")
		}
		extra, err := xades.ReadValidationData(t.Context(), result.UnsignedSignatureProperties()[0], xades.ValidationDataOptions{})
		if err != nil {
			t.Fatal(err)
		}
		got = extra.Material
	}
	if len(got.Certificates) != 1 || !bytes.Equal(got.Certificates[0], c.Root.Raw) || len(got.CRLs) != 1 || !bytes.Equal(got.CRLs[0], m.CRLs[0]) {
		t.Fatal("wrong signer evidence")
	}
	raw, err := doc.XML(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestBaselineSignerValidation(t *testing.T) {
	c := testcert.New(t)
	signerMaterialFixture(t, c, false)
	signerMaterialFixture(t, c, true)
	opts := makeBaselinePath(t).options("")
	opts.Template.Certificates = nil
	opts.SignerValidation = &xades.ValidationMaterial{Certificates: [][]byte{c.Root.Raw}, CRLs: [][]byte{testcert.CRL(t, c)}}
	src := input(t)
	for _, m := range []xades.ValidationMaterial{{Certificates: [][]byte{c.Leaf.Raw}}, {Certificates: opts.SignerValidation.Certificates}, {CRLs: opts.SignerValidation.CRLs}} {
		opts.AnyValidation = &m
		calls := 0
		if _, _, err := xades.SignBaseline(t.Context(), src, src.Root(), baselineRecordingSigner{Signer: c.LeafKey, calls: &calls}, c.Leaf.Raw, opts); err == nil || calls != 0 {
			t.Fatal("duplicate validation material")
		}
	}
}
