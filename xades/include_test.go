package xades_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/skarm/xmlsec/c14n"
	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/reference"
	"github.com/skarm/xmlsec/xades"
	"github.com/skarm/xmlsec/xmldsig"
)

func includePair(t *testing.T) (*document.Document, []byte, xades.IncludeOptions) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der := certificate(t, key, 1)
	src := input(t)
	qpRef := baselineDocument(t, `<x:QualifyingPropertiesReference xmlns:x="http://uri.etsi.org/01903/v1.3.2#" URI="other.xml#qp"/>`)
	spec := xmldsig.SignatureTemplate{ID: "sig", SignatureMethod: xmldsig.ECDSASHA256, References: []xmldsig.ReferenceTemplate{{ID: "data", URI: "#invoice-1", Transforms: []reference.Transform{{Algorithm: reference.EnvelopedSignature}}}}, Objects: []xmldsig.ObjectTemplate{{XML: qpRef}}}
	draft, selected, err := xmldsig.BuildTemplate(t.Context(), src, src.Root(), spec)
	if err != nil {
		t.Fatal(err)
	}
	validation := xmldsig.SignatureOptions{ExpectedURIs: []string{"#invoice-1"}}
	signed, err := xmldsig.SignTemplate(t.Context(), draft, selected, key, xmldsig.TemplateSignOptions{Validation: validation})
	if err != nil {
		t.Fatal(err)
	}
	result, err := xmldsig.VerifySignature(t.Context(), signed, xmldsig.Signatures(signed)[0], key.Public(), validation)
	if err != nil {
		t.Fatal(err)
	}
	other := baselineDocument(t, `<x:QualifyingProperties xmlns:x="http://uri.etsi.org/01903/v1.3.2#" Id="qp" Target="sig.xml#sig"><item Id="part">test</item></x:QualifyingProperties>`)
	return signed, der, xades.IncludeOptions{SignatureURI: "sig.xml", Signature: result, IDRules: []reference.IDAttributeRule{{Attribute: document.Name{Local: "Id"}}}, Properties: map[string]document.Element{"other.xml#qp": other.Root()}}
}

func includeSource(t *testing.T, includes string) document.Element {
	t.Helper()
	doc := baselineDocument(t, `<x:QualifyingProperties xmlns:x="http://uri.etsi.org/01903/v1.3.2#" Target="sig.xml#sig"><item Id="local">before<!--omit--><?pi data?>after</item><x:XAdESTimeStamp>`+includes+`</x:XAdESTimeStamp></x:QualifyingProperties>`)
	return doc.Root().Children()[1]
}

func TestExplicitIncludes(t *testing.T) {
	_, _, opts := includePair(t)
	const direct = `<x:Include URI="#local"/>`
	const replay = `<x:Include URI="sig.xml#data" referencedData="true"/>`
	const literal = `<x:Include URI="sig.xml#data" referencedData="0"/>`
	const other = `<x:Include URI="other.xml#part"/>`
	process := func(xml string) string {
		t.Helper()
		var output bytes.Buffer
		n, err := xades.WriteIncludeInput(t.Context(), &output, includeSource(t, xml), opts)
		if err != nil || n != int64(output.Len()) {
			t.Fatal(n, err)
		}
		return output.String()
	}
	a, b, c, d := process(direct), process(replay), process(literal), process(other)
	if strings.Contains(a, "omit") || !strings.Contains(a, "before<?pi data?>after") || !strings.Contains(b, "<Amount>123</Amount>") || !strings.Contains(c, "Reference") || !strings.Contains(d, ">test</item>") {
		t.Fatal(a, b, c, d)
	}
	if process(direct+replay+other+literal+direct) != a+b+d+c+a {
		t.Fatal("order or duplicate lost")
	}
	if process(strings.Replace(replay, "true", "1", 1)) != b || process(strings.Replace(literal, "0", "false", 1)) != c || process(strings.Replace(literal, ` referencedData="0"`, "", 1)) != c {
		t.Fatal("boolean handling")
	}
	if strings.Contains(process(direct+`<ds:CanonicalizationMethod xmlns:ds="http://www.w3.org/2000/09/xmldsig#" Algorithm="`+c14n.ExclusiveWithComments+`"/>`), "omit") {
		t.Fatal("bare-name included comment")
	}
	for _, bad := range []string{"", `<x:Include/>`, `<x:Include URI="#local" referencedData="0"/>`, `<x:Include URI="#local">bad</x:Include>`, `<x:Include URI="#xpointer(/)"/>`, `<x:Include URI="other.xml#missing"/>`, `<x:Include URI="unbound#data"/>`, `<x:Include URI="sig.xml#data" referencedData="yes"/>`, `<x:Include URI="sig.xml#data" junk="1"/>`, strings.Repeat(direct, 257)} {
		if _, err := xades.WriteIncludeInput(t.Context(), io.Discard, includeSource(t, bad), opts); err == nil {
			t.Fatal("invalid include accepted", bad)
		}
	}
	wrong := opts
	wrong.SignatureURI = "different.xml"
	if _, err := xades.WriteIncludeInput(t.Context(), io.Discard, includeSource(t, replay), wrong); err == nil {
		t.Fatal("unbound source")
	}
	wrong = opts
	wrong.Properties = nil
	if _, err := xades.WriteIncludeInput(t.Context(), io.Discard, includeSource(t, other), wrong); err == nil {
		t.Fatal("unbound properties")
	}
	opts.MaxInputBytes = len(a)
	if _, err := xades.WriteIncludeInput(t.Context(), io.Discard, includeSource(t, direct+direct), opts); err == nil {
		t.Fatal("aggregate limit ignored")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := xades.WriteIncludeInput(ctx, io.Discard, includeSource(t, direct), opts); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}
