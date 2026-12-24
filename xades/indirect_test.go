package xades_test

import (
	"bytes"
	"context"
	"io"
	"strings"
	"testing"

	"github.com/skarm/xmlsec/c14n"
	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/reference"
	"github.com/skarm/xmlsec/xades"
	"github.com/skarm/xmlsec/xmldsig"
)

const indirectXML = `<x:QualifyingProperties xmlns:x="http://uri.etsi.org/01903/v1.3.2#" Target="sig.xml#sig" Id="qp"><x:SignedProperties Id="signed"><x:SignedSignatureProperties><x:SigningTime>2026-10-08T12:00:00Z</x:SigningTime></x:SignedSignatureProperties></x:SignedProperties></x:QualifyingProperties>`

func indirectFixture(t *testing.T) (*document.Document, []byte, xades.IncludeOptions) {
	t.Helper()
	c := testcert.New(t)
	src := input(t)
	qp := baselineDocument(t, indirectXML).Root()
	var buf bytes.Buffer
	if err := c14n.WriteElement(t.Context(), &buf, qp.Children()[0], c14n.Options{Algorithm: c14n.Exclusive}); err != nil {
		t.Fatal(err)
	}
	const uri = "other.xml#signed"
	source := &xmldsig.ExternalReferences{AllowedURIs: []string{uri}, Resolver: xmldsig.ResolverFunc(func(ctx context.Context, s string) (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(buf.Bytes())), ctx.Err()
	})}
	prop := baselineDocument(t, `<x:QualifyingPropertiesReference xmlns:x="http://uri.etsi.org/01903/v1.3.2#" URI="other.xml#qp"/>`)
	spec := xmldsig.SignatureTemplate{ID: "sig", SignatureMethod: xmldsig.ECDSASHA256, Certificates: [][]byte{c.Leaf.Raw}, References: []xmldsig.ReferenceTemplate{{ID: "invoice", URI: "#invoice-1", Transforms: []reference.Transform{{Algorithm: reference.EnvelopedSignature}}}, {ID: "binding", URI: uri, Type: xades.SignedPropertiesType, Transforms: []reference.Transform{{Algorithm: c14n.Exclusive}}}}, Objects: []xmldsig.ObjectTemplate{{XML: prop}}}
	draft, selected, err := xmldsig.BuildTemplate(t.Context(), src, src.Root(), spec)
	if err != nil {
		t.Fatal(err)
	}
	policy := xmldsig.SignatureOptions{ExpectedURIs: []string{"#invoice-1", uri}, External: source}
	doc, err := xmldsig.SignTemplate(t.Context(), draft, selected, c.LeafKey, xmldsig.TemplateSignOptions{Validation: policy})
	if err != nil {
		t.Fatal(err)
	}
	verified, err := xmldsig.VerifySignature(t.Context(), doc, xmldsig.Signatures(doc)[0], c.LeafKey.Public(), policy)
	if err != nil {
		t.Fatal(err)
	}
	opts := xades.IncludeOptions{Signature: verified, SignatureURI: "sig.xml", IDRules: []reference.IDAttributeRule{{Attribute: document.Name{Local: "Id"}}}, Properties: map[string]document.Element{"other.xml#qp": qp}}
	set, err := xades.ResolveQualifyingProperties(t.Context(), opts)
	if err != nil || len(set.Properties) != 1 || !set.Signed.Same(qp.Children()[0]) {
		t.Fatal("indirect binding", err)
	}
	return doc, c.Leaf.Raw, opts
}

func TestIndirectProperties(t *testing.T) {
	_, _, opts := indirectFixture(t)
	for _, changed := range []string{strings.Replace(indirectXML, "12:00", "13:00", 1), strings.Replace(indirectXML, "sig.xml#sig", "x.xml#sig", 1), strings.Replace(indirectXML, `Id="signed"`, `Id="other"`, 1), strings.Replace(indirectXML, `Id="qp"`, `Id="other"`, 1), strings.Replace(indirectXML, "<x:SigningTime>", `<x:SigningTime Id="signed">`, 1)} {
		opts.Properties["other.xml#qp"] = baselineDocument(t, changed).Root()
		if _, err := xades.ResolveQualifyingProperties(t.Context(), opts); err == nil {
			t.Fatal("unbound external snapshot", changed)
		}
	}
	opts.Properties = nil
	if _, err := xades.ResolveQualifyingProperties(t.Context(), opts); err == nil {
		t.Fatal("unavailable external snapshot")
	}
}
