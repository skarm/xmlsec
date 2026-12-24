package xades_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"io"
	"strings"
	"testing"

	"github.com/skarm/xmlsec/c14n"
	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/xades"
	"github.com/skarm/xmlsec/xmldsig"
)

func otherTimestamp(t *testing.T, method string) (*document.Document, []xades.TimestampObject) {
	t.Helper()
	objects := []xades.TimestampObject{{URI: "urn:first", Data: []byte("first")}, {Data: []byte("second")}}
	raw := `<x:OtherTimeStamp xmlns:x="http://uri.etsi.org/01903/v1.3.2#" xmlns:ds="http://www.w3.org/2000/09/xmldsig#">`
	var rawSb21 strings.Builder
	for _, obj := range objects {
		rawSb21.WriteString(`<x:ReferenceInfo`)
		if obj.URI != "" {
			rawSb21.WriteString(` URI="` + obj.URI + `"`)
		}
		sum := sha256.Sum256(obj.Data)
		rawSb21.WriteString(`><!--note--><ds:DigestMethod Algorithm="` + xmldsig.SHA256 + `"/><ds:DigestValue>` + base64.StdEncoding.EncodeToString(sum[:]) + `</ds:DigestValue></x:ReferenceInfo>`)
	}
	raw += rawSb21.String()
	if method != "" {
		raw += `<ds:CanonicalizationMethod Algorithm="` + method + `"/>`
	}
	raw += `<x:XMLTimeStamp><claim xmlns="urn:external"/></x:XMLTimeStamp></x:OtherTimeStamp>`
	return baselineDocument(t, raw), objects
}

func TestOtherTimestampInput(t *testing.T) {
	for _, method := range baselineMethods() {
		doc, objects := otherTimestamp(t, method)
		var output bytes.Buffer
		n, err := xades.WriteOtherTimestampInput(t.Context(), &output, doc.Root(), objects, xades.DataTimestampLimits{})
		if err != nil || n != int64(output.Len()) || strings.Count(output.String(), "<x:ReferenceInfo") != 2 || strings.Contains(output.String(), "<!--note-->") != strings.HasSuffix(method, "WithComments") {
			t.Fatal(method, n, err, output.String())
		}
	}
	doc, objects := otherTimestamp(t, c14n.Exclusive)
	for _, changed := range [][]xades.TimestampObject{
		objects[:1], {objects[1], objects[0]}, {{URI: "urn:wrong", Data: objects[0].Data}, objects[1]}, {objects[0], {Data: []byte("changed")}},
	} {
		if _, err := xades.WriteOtherTimestampInput(t.Context(), io.Discard, doc.Root(), changed, xades.DataTimestampLimits{}); err == nil {
			t.Fatal("unbound external data")
		}
	}
	if _, err := xades.WriteOtherTimestampInput(t.Context(), io.Discard, doc.Root(), objects, xades.DataTimestampLimits{MaxInputBytes: 10}); err == nil {
		t.Fatal("input budget ignored")
	}
}

func signatureTimestampFixture(t *testing.T, method, content string) (*document.Document, *xades.BaselineResult, error) {
	t.Helper()
	path := makeBaselinePath(t)
	src := input(t)
	doc, _, err := xades.SignBaseline(t.Context(), src, src.Root(), path.signer, path.leaf.Raw, path.options(""))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := doc.XML(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	const end = "</xades:QualifyingProperties>"
	header := ""
	if method != "" {
		header = `<ds:CanonicalizationMethod Algorithm="` + method + `"/>`
	}
	replacement := `<xades:UnsignedProperties><xades:UnsignedSignatureProperties><xades:SignatureTimeStamp>` + header + content + `</xades:SignatureTimeStamp></xades:UnsignedSignatureProperties></xades:UnsignedProperties>` + end
	if !bytes.Contains(raw, []byte(end)) {
		t.Fatal("missing property")
	}
	changed := baselineDocument(t, strings.Replace(string(raw), end, replacement, 1))
	result, err := xades.VerifyBaseline(t.Context(), changed, xmldsig.Signatures(changed)[0], path.leaf.Raw, xades.BaselineVerifyOptions{})
	return changed, result, err
}

const exampleXMLToken = `<xades:XMLTimeStamp><claim xmlns="urn:external"/></xades:XMLTimeStamp>`

func TestSignatureTimestampInput(t *testing.T) {
	for _, method := range baselineMethods() {
		_, result, err := signatureTimestampFixture(t, method, exampleXMLToken)
		if err != nil {
			t.Fatal(err)
		}
		stamp := result.UnsignedSignatureProperties()[0]
		var out bytes.Buffer
		n, err := xades.WriteSignatureTimestampInput(t.Context(), &out, result.Basic().Signature(), stamp, xades.DataTimestampLimits{})
		if err != nil || n != int64(out.Len()) || !strings.HasPrefix(out.String(), "<ds:SignatureValue") || !strings.HasSuffix(out.String(), "</ds:SignatureValue>") {
			t.Fatal(n, err)
		}
		if _, err := xades.WriteSignatureTimestampInput(t.Context(), io.Discard, result.Basic().Signature(), stamp, xades.DataTimestampLimits{MaxInputBytes: 16}); err == nil {
			t.Fatal("missing bound")
		}
	}
	for _, content := range []string{"", exampleXMLToken + exampleXMLToken, `<xades:Include URI="#bad"/>` + exampleXMLToken} {
		if _, result, err := signatureTimestampFixture(t, "", content); err == nil || result != nil {
			t.Fatal("invalid baseline signature timestamp accepted")
		}
	}
}
