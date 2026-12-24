package xades_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"testing"
	"time"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/reference"
	"github.com/skarm/xmlsec/xades"
	"github.com/skarm/xmlsec/xmldsig"
)

const unsignedExtensions = `<x:UnsignedDataObjectProperties xmlns:x="http://uri.etsi.org/01903/v1.3.2#" xmlns:d="urn:domain" Id="extra"><x:UnsignedDataObjectProperty d:name="note">first<d:note>draft</d:note></x:UnsignedDataObjectProperty><x:UnsignedDataObjectProperty>second</x:UnsignedDataObjectProperty></x:UnsignedDataObjectProperties>`

func TestBaselineUnsignedData(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der := certificate(t, key, 1)
	src := input(t)
	options := xades.BaselineSignOptions{
		Template:                     xmldsig.SignatureTemplate{SignatureMethod: xmldsig.ECDSASHA256, References: []xmldsig.ReferenceTemplate{{URI: "#invoice-1", Transforms: []reference.Transform{{Algorithm: reference.EnvelopedSignature}}}}},
		Properties:                   xades.BaselineProperties{SigningTime: time.Now().UTC()},
		UnsignedDataObjectProperties: baselineDocument(t, unsignedExtensions).Root(),
	}
	signed, result, err := xades.SignBaseline(t.Context(), src, src.Root(), key, der, options)
	if err != nil {
		t.Fatal(err)
	}
	entries := result.UnsignedDataObjectProperties()
	if len(entries) != 2 || entries[0].Children()[0].Text() != "draft" || entries[1].Text() != "second" || len(result.UnsignedSignatureProperties()) != 0 || len(result.DataObjects()) != 1 {
		t.Fatal("unsigned extensions confused with other properties")
	}
	raw, err := signed.XML(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	changed := baselineDocument(t, string(bytes.ReplaceAll(raw, []byte(">draft<"), []byte(">edited<"))))
	got, err := xades.VerifyBaseline(t.Context(), changed, xmldsig.Signatures(changed)[0], der, xades.BaselineVerifyOptions{})
	if err != nil || got.UnsignedDataObjectProperties()[0].Children()[0].Text() != "edited" {
		t.Fatal("unverified extension should remain separate", err)
	}
	for _, bad := range []string{"", "text", "<x:SigningTime/>", "<UnsignedDataObjectProperty/>"} {
		options.UnsignedDataObjectProperties = baselineDocument(t, `<x:UnsignedDataObjectProperties xmlns:x="http://uri.etsi.org/01903/v1.3.2#">`+bad+`</x:UnsignedDataObjectProperties>`).Root()
		calls := 0
		if doc, out, err := xades.SignBaseline(t.Context(), src, src.Root(), baselineRecordingSigner{Signer: key, calls: &calls}, der, options); err == nil || out != nil || doc != nil || calls != 0 {
			t.Fatal("invalid extension reached signer", bad)
		}
	}
	invalid := baselineDocument(t, string(bytes.ReplaceAll(raw, []byte(":UnsignedDataObjectProperty"), []byte(":SigningTime"))))
	if out, err := xades.VerifyBaseline(t.Context(), invalid, xmldsig.Signatures(invalid)[0], der, xades.BaselineVerifyOptions{}); err == nil || out != nil {
		t.Fatal("invalid extension carrier accepted")
	}
}

func TestBaselineCertURIHint(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der := certificate(t, key, 1)
	src := input(t)
	opts := xades.BaselineSignOptions{Template: xmldsig.SignatureTemplate{SignatureMethod: xmldsig.ECDSASHA256, References: []xmldsig.ReferenceTemplate{{URI: "#invoice-1", Transforms: []reference.Transform{{Algorithm: reference.EnvelopedSignature}}}}}, Properties: xades.BaselineProperties{SigningTime: time.Now().UTC()}}
	signed, _, err := xades.SignBaseline(t.Context(), src, src.Root(), key, der, opts)
	if err != nil {
		t.Fatal(err)
	}
	const hint = "urn:legacy:certificate"
	changed, selected, _ := baselineResign(t, signed, key, func(root *tree.Node) {
		cert := baselineTestNode(root, xades.Namespace, "Cert")
		cert.Attrs = append(cert.Attrs, tree.Attribute{Name: document.Name{Local: "URI"}, Value: hint})
	}, xmldsig.SignatureOptions{})
	got, err := xades.VerifyBaseline(t.Context(), changed, selected, der, xades.BaselineVerifyOptions{})
	if err != nil || got.CertificateReferences()[0].URI() != hint {
		t.Fatal("imported hint lost", err)
	}
	opts.Properties.SigningTime = got.Basic().ClaimedSigningTime()
	regenerated, out, err := xades.SignBaseline(t.Context(), src, src.Root(), key, der, opts)
	if err != nil || out.CertificateReferences()[0].URI() != "" {
		t.Fatal("hint escaped into generation", err)
	}
	for _, a := range baselineTestNode(tree.Root(regenerated), xades.Namespace, "Cert").Attrs {
		if a.Name.Local == "URI" {
			t.Fatal("prohibited Cert URI generated")
		}
	}
}

func TestBaselineUnsignedReference(t *testing.T) {
	path := makeBaselinePath(t)
	src := input(t)
	opts := path.options("")
	opts.UnsignedDataObjectProperties = baselineDocument(t, unsignedExtensions).Root()
	opts.Template.References = append(opts.Template.References, xmldsig.ReferenceTemplate{ID: "unsigned-ref", URI: "#extra"})
	opts.Validation.Signature.AdditionalIDRules = []reference.IDAttributeRule{{Attribute: document.Name{Local: "Id"}, Elements: []document.Name{{Space: xades.Namespace, Local: "UnsignedDataObjectProperties"}}}}
	doc, result, err := xades.SignBaseline(t.Context(), src, src.Root(), path.signer, path.leaf.Raw, opts)
	if err == nil || result != nil || doc != nil {
		t.Fatal("unsigned content covered as data")
	}
}
