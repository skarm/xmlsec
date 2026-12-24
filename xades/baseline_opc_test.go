package xades_test

import (
	"context"
	"io"
	"strconv"
	"strings"
	"testing"

	"github.com/skarm/xmlsec/c14n"
	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/reference"
	"github.com/skarm/xmlsec/transform"
	"github.com/skarm/xmlsec/xades"
	"github.com/skarm/xmlsec/xmldsig"
)

const relationshipsXML = `<z:Relationships xmlns:z="http://schemas.openxmlformats.org/package/2006/relationships" xmlns:extra="urn:unused">
<z:Relationship Id="rId3" Target="ignore" Type="urn:text"/>
<z:Relationship Id="rId2" Type="urn:image" TargetMode="External" Target="https://example.org/a"/>
<!-- ignore -->
<z:Relationship Id="rId10" Target="word/a&amp;b" Type="urn:doc"/>
</z:Relationships>`

func signedRelationships(t *testing.T) ([]byte, []byte) {
	t.Helper()
	ctx := t.Context()
	chain := testcert.New(t)
	src := input(t)
	const uri = "urn:package:rels"
	part := relationshipsXML
	auth := &xmldsig.ExternalReferences{AllowedURIs: []string{uri}, Resolver: xmldsig.ResolverFunc(func(ctx context.Context, _ string) (io.ReadCloser, error) {
		return io.NopCloser(strings.NewReader(part)), ctx.Err()
	})}
	processing := reference.DefaultOptions()
	processing.AllowedTransforms = append(processing.AllowedTransforms, reference.RelationshipTransform)
	verify := xades.BaselineVerifyOptions{Signature: xmldsig.SignatureOptions{Manifests: xmldsig.ManifestPolicy{Mode: xmldsig.ManifestRecursive}, External: auth, Processing: processing}}
	rel := reference.Transform{Algorithm: reference.RelationshipTransform, Relationships: []reference.RelationshipSelector{{SourceID: "rid10"}, {SourceType: "urn:IMAGE"}}}
	manifest := &xmldsig.ManifestTemplate{ID: "manifest", References: []xmldsig.ReferenceTemplate{{ID: "part", URI: uri, Transforms: []reference.Transform{rel, {Algorithm: c14n.Canonical10}}}}}
	opts := xades.BaselineSignOptions{Template: xmldsig.SignatureTemplate{SignatureMethod: xmldsig.ECDSASHA256, References: []xmldsig.ReferenceTemplate{{ID: "manifest-ref", URI: "#manifest", Type: xmldsig.ManifestType}}, Objects: []xmldsig.ObjectTemplate{{Manifest: manifest}}}, Properties: xades.BaselineProperties{SigningTime: testcert.Now()}, Validation: verify}
	doc, _, err := xades.SignBaseline(ctx, src, src.Root(), chain.LeafKey, chain.Leaf.Raw, opts)
	if err != nil {
		t.Fatal(err)
	}
	sig := xmldsig.Signatures(doc)[0]
	for _, change := range []string{"ignore", "word/a", "example.org"} {
		part = strings.Replace(relationshipsXML, change, "changed", 1)
		_, err := xades.VerifyBaseline(ctx, doc, sig, chain.Leaf.Raw, verify)
		if (err == nil) != (change == "ignore") {
			t.Fatal(change, err)
		}
	}
	part = relationshipsXML
	verify.Signature.Processing = reference.DefaultOptions()
	if _, err := xades.VerifyBaseline(ctx, doc, sig, chain.Leaf.Raw, verify); err == nil {
		t.Fatal("unapproved OPC transform")
	}
	raw, err := doc.XML(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return raw, chain.Leaf.Raw
}
func TestBaselineRelationships(t *testing.T) { signedRelationships(t) }

func signedPrograms(t *testing.T) ([]byte, []byte) {
	t.Helper()
	ctx := t.Context()
	chain := testcert.New(t)
	src := baselineDocument(t, `<r ID="root"><payload ID="payload"><fixed>SIGNED-VALUE</fixed><volatile>old-value</volatile></payload></r>`)
	ns := map[string]string{"ds": xmldsig.Namespace, "xml": document.XMLNamespace}
	xslt := `<xsl:stylesheet xmlns:xsl="http://www.w3.org/1999/XSL/Transform" xmlns:ds="` + xmldsig.Namespace + `" version="1.0"><xsl:output method="text"/><xsl:template match="/"><xsl:value-of select="//fixed"/></xsl:template></xsl:stylesheet>`
	programs := []reference.Transform{
		{Algorithm: reference.XPath, XPath: []reference.XPathExpression{{Expression: "not(ancestor-or-self::volatile)", Namespaces: ns}}},
		{Algorithm: reference.XPathFilter2, XPath: []reference.XPathExpression{{Expression: "//volatile", Filter: "subtract", Namespaces: map[string]string{"ds": xmldsig.Namespace, "xf": reference.XPathFilter2, "xml": document.XMLNamespace}}}},
		{Algorithm: reference.XSLT, Stylesheet: []byte(xslt)},
	}
	engine, err := transform.NewEngine(transform.Config{AllowedPrograms: programs})
	if err != nil {
		t.Fatal(err)
	}
	processing := reference.DefaultOptions()
	processing.Extension = engine
	processing.AllowedTransforms = append(processing.AllowedTransforms, reference.XPath, reference.XPathFilter2, reference.XSLT)
	verify := xades.BaselineVerifyOptions{Signature: xmldsig.SignatureOptions{Processing: processing}}
	opts := xades.BaselineSignOptions{Template: xmldsig.SignatureTemplate{SignatureMethod: xmldsig.ECDSASHA256}, Properties: xades.BaselineProperties{SigningTime: testcert.Now()}, Validation: verify}
	for i, program := range programs {
		opts.Template.References = append(opts.Template.References, xmldsig.ReferenceTemplate{ID: "data" + strconv.Itoa(i), URI: "#payload", Transforms: []reference.Transform{program}})
	}
	doc, _, err := xades.SignBaseline(ctx, src, src.Root(), chain.LeafKey, chain.Leaf.Raw, opts)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := doc.XML(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{"old-value", "SIGNED-VALUE"} {
		changed := baselineDocument(t, strings.Replace(string(raw), value, "changed", 1))
		_, err := xades.VerifyBaseline(ctx, changed, xmldsig.Signatures(changed)[0], chain.Leaf.Raw, verify)
		if (err == nil) != (value == "old-value") {
			t.Fatal(value, err)
		}
	}
	return raw, chain.Leaf.Raw
}

func TestBaselinePrograms(t *testing.T) { signedPrograms(t) }
