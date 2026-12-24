package xades_test

import (
	"bytes"
	"crypto"
	"encoding/base64"
	"io"
	"strings"
	"testing"

	"github.com/skarm/xmlsec/c14n"
	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/reference"
	"github.com/skarm/xmlsec/timestamp"
	"github.com/skarm/xmlsec/xades"
	"github.com/skarm/xmlsec/xmldsig"
)

const (
	stampArchive = "ArchiveTimeStamp"
	stampBoth    = "SigAndRefsTimeStampV2"
	stampRefs    = "RefsOnlyTimeStampV2"
)

func validationTimeFixture(t *testing.T, kind string, distributed bool, alter func(string) string) (*document.Document, testcert.Chain, document.Element, xades.IncludeOptions) {
	t.Helper()
	c := testcert.New(t)
	src := input(t)
	const ns = ` xmlns:x="http://uri.etsi.org/01903/v1.3.2#" xmlns:v="http://uri.etsi.org/01903/v1.4.1#" xmlns:ds="http://www.w3.org/2000/09/xmldsig#"`
	const start = `<x:UnsignedProperties><x:UnsignedSignatureProperties>`
	const end = `</x:UnsignedSignatureProperties></x:UnsignedProperties></x:QualifyingProperties>`
	const cert = `<v:CompleteCertificateRefsV2 Id="cert"><!--marker--></v:CompleteCertificateRefsV2>`
	const rest = `<x:CompleteRevocationRefs Id="status"/><x:SignatureTimeStamp Id="time"/><x:AttributeRevocationRefs Id="attr"/><v:AttributeCertificateRefsV2 Id="auth"/>`
	prefix := `<x:QualifyingProperties` + ns + ` Target="#sig">` + start + rest
	var external *document.Document
	var includes string
	if distributed {
		external = baselineDocument(t, `<x:QualifyingProperties`+ns+` Target="sig.xml#sig" Id="qp">`+start+cert+end)
		if kind != stampRefs {
			includes = `<x:Include URI="#time"/>`
		}
		includes += `<x:Include URI="other.xml#cert"/><x:Include URI="#status"/><x:Include URI="#auth"/><x:Include URI="#attr"/>`
		if alter != nil {
			includes = alter(includes)
		}
	} else {
		prefix += cert
	}
	prop := prefix + `<v:` + kind + `>` + includes + `<ds:CanonicalizationMethod Algorithm="` + c14n.ExclusiveWithComments + `"/></v:` + kind + `><x:CertificateValues Id="later"/>` + end
	objects := []xmldsig.ObjectTemplate{{XML: baselineDocument(t, prop)}, {XML: baselineDocument(t, `<extra>payload</extra>`)}}
	spec := xmldsig.SignatureTemplate{ID: "sig", SignatureMethod: xmldsig.ECDSASHA256, Certificates: [][]byte{c.Leaf.Raw}, References: []xmldsig.ReferenceTemplate{{ID: "invoice", URI: "#invoice-1", Transforms: []reference.Transform{{Algorithm: reference.EnvelopedSignature}, {Algorithm: c14n.Exclusive}}}}, Objects: objects}
	draft, selected, err := xmldsig.BuildTemplate(t.Context(), src, src.Root(), spec)
	if err != nil {
		t.Fatal(err)
	}
	if distributed {
		raw, err := draft.XML(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		draft = baselineDocument(t, strings.Replace(string(raw), "</x:QualifyingProperties>", `</x:QualifyingProperties><x:QualifyingPropertiesReference`+ns+` URI="other.xml#qp"/>`, 1))
		selected = xmldsig.Signatures(draft)[0]
	}
	policy := xmldsig.SignatureOptions{ExpectedURIs: []string{"#invoice-1"}}
	doc, err := xmldsig.SignTemplate(t.Context(), draft, selected, c.LeafKey, xmldsig.TemplateSignOptions{Validation: policy})
	if err != nil {
		t.Fatal(err)
	}
	sig := xmldsig.Signatures(doc)[0]
	verified, err := xmldsig.VerifySignature(t.Context(), doc, sig, c.LeafKey.Public(), policy)
	if err != nil {
		t.Fatal(err)
	}
	opts := xades.IncludeOptions{Signature: verified, SignatureURI: "sig.xml", IDRules: []reference.IDAttributeRule{{Attribute: document.Name{Local: "Id"}}}}
	if distributed {
		opts.Properties = map[string]document.Element{"other.xml#qp": external.Root()}
	}
	if alter == nil {
		draftStamp := validationStamp(t, sig, kind)
		var data bytes.Buffer
		if _, err := xades.WriteValidationTimestampInput(t.Context(), &data, draftStamp, opts); err != nil {
			t.Fatal(err)
		}
		tsa := timeOptions(t, c)
		req, err := timestamp.CreateRequest(t.Context(), data.Bytes(), timestamp.RequestOptions{Hash: crypto.SHA256, Policy: tsaPolicy()})
		if err != nil {
			t.Fatal(err)
		}
		stamp, err := tsa.TSA.Fetch(t.Context(), &localTSA{chain: c}, req, tsa.At, tsa.Evidence)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := doc.XML(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		closing := "</v:" + kind + ">"
		doc = baselineDocument(t, strings.Replace(string(raw), closing, "<x:EncapsulatedTimeStamp>"+base64.StdEncoding.EncodeToString(stamp.TokenDER())+"</x:EncapsulatedTimeStamp>"+closing, 1))
		sig = xmldsig.Signatures(doc)[0]
		opts.Signature, err = xmldsig.VerifySignature(t.Context(), doc, sig, c.LeafKey.Public(), policy)
		if err != nil {
			t.Fatal(err)
		}
		if err := xades.CheckTimestampImprints(t.Context(), validationStamp(t, sig, kind), xades.TimestampInputs{Includes: opts}); err != nil {
			t.Fatal(err)
		}
	}
	return doc, c, validationStamp(t, sig, kind), opts
}

func validationStamp(t *testing.T, sig document.Element, kind string) document.Element {
	t.Helper()
	for _, object := range sig.Children() {
		if object.Name().Local == "Object" {
			for _, entry := range object.Children()[0].Children()[0].Children()[0].Children() {
				if entry.Name().Local == kind {
					return entry
				}
			}
		}
	}
	t.Fatal("missing timestamp")
	return document.Element{}
}

func TestValidationTimeInputs(t *testing.T) {
	for _, kind := range []string{stampArchive, stampBoth, stampRefs} {
		for _, distributed := range []bool{false, true} {
			_, _, stamp, opts := validationTimeFixture(t, kind, distributed, nil)
			var buf bytes.Buffer
			n, err := xades.WriteValidationTimestampInput(t.Context(), &buf, stamp, opts)
			if err != nil || n != int64(buf.Len()) {
				t.Fatal(kind, distributed, err)
			}
			raw := buf.String()
			if strings.Contains(raw, "later") || strings.Contains(raw, "marker") == distributed || strings.Contains(raw, "payload") != (kind == stampArchive) || strings.Contains(raw, "SignatureValue") != (kind != stampRefs) || strings.Contains(raw, "SignatureTimeStamp") != (kind != stampRefs) {
				t.Fatal(kind, raw)
			}
			opts.MaxInputBytes = buf.Len() - 1
			if _, err := xades.WriteValidationTimestampInput(t.Context(), io.Discard, stamp, opts); err == nil {
				t.Fatal("limit")
			}
		}
		if kind != stampArchive {
			_, _, stamp, opts := validationTimeFixture(t, kind, true, func(in string) string { return strings.NewReplacer("#attr", "#auth", "#auth", "#attr").Replace(in) })
			if _, err := xades.WriteValidationTimestampInput(t.Context(), io.Discard, stamp, opts); err == nil {
				t.Fatal("reference order")
			}
		}
		for _, replace := range []string{`#status`, `#later`, `#invoice`, `other.xml#unknown`} {
			_, _, stamp, opts := validationTimeFixture(t, kind, true, func(in string) string { return strings.Replace(in, "other.xml#cert", replace, 1) })
			if _, err := xades.WriteValidationTimestampInput(t.Context(), io.Discard, stamp, opts); err == nil {
				t.Fatal("invalid distributed target", kind, replace)
			}
		}
	}
}
