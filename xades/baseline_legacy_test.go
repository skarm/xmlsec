package xades_test

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	"github.com/skarm/xmlsec/c14n"
	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/keyinfo"
	"github.com/skarm/xmlsec/reference"
	"github.com/skarm/xmlsec/xades"
	"github.com/skarm/xmlsec/xmldsig"
)

func legacyBaselineFixture(t *testing.T, c testcert.Chain, extra string, wrong bool) *document.Document {
	t.Helper()
	digest := sha256.Sum256(c.Leaf.Raw)
	issuer, err := keyinfo.FormatDistinguishedName(c.Leaf.RawIssuer)
	if err != nil {
		t.Fatal(err)
	}
	serial := c.Leaf.SerialNumber.String()
	if wrong {
		serial = "88"
	}
	prop := `<xades:QualifyingProperties xmlns:xades="` + xades.Namespace + `" xmlns:ds="` + xmldsig.Namespace + `" Target="#sig"><xades:SignedProperties Id="signed"><xades:SignedSignatureProperties><xades:SigningTime>2026-10-08T12:00:00Z</xades:SigningTime><xades:SigningCertificate><xades:Cert><xades:CertDigest><ds:DigestMethod Algorithm="` + xmldsig.SHA256 + `"/><ds:DigestValue>` + base64.StdEncoding.EncodeToString(digest[:]) + `</ds:DigestValue></xades:CertDigest><xades:IssuerSerial><ds:X509IssuerName>` + issuer + `</ds:X509IssuerName><ds:X509SerialNumber>` + serial + `</ds:X509SerialNumber></xades:IssuerSerial></xades:Cert></xades:SigningCertificate>` + extra + `</xades:SignedSignatureProperties><xades:SignedDataObjectProperties><xades:DataObjectFormat ObjectReference="#invoice"><xades:MimeType>text/xml</xades:MimeType></xades:DataObjectFormat></xades:SignedDataObjectProperties></xades:SignedProperties></xades:QualifyingProperties>`
	src := input(t)
	spec := xmldsig.SignatureTemplate{ID: "sig", SignatureMethod: xmldsig.ECDSASHA256, Certificates: [][]byte{c.Leaf.Raw}, References: []xmldsig.ReferenceTemplate{{ID: "invoice", URI: "#invoice-1", Transforms: []reference.Transform{{Algorithm: reference.EnvelopedSignature}}}, {URI: "#signed", Type: xades.SignedPropertiesType, Transforms: []reference.Transform{{Algorithm: c14n.Exclusive}}}}, Objects: []xmldsig.ObjectTemplate{{XML: baselineDocument(t, prop)}}}
	draft, selected, err := xmldsig.BuildTemplate(t.Context(), src, src.Root(), spec)
	if err != nil {
		t.Fatal(err)
	}
	policy := xmldsig.SignatureOptions{AdditionalIDRules: []reference.IDAttributeRule{{Attribute: document.Name{Local: "Id"}, Elements: []document.Name{{Space: xades.Namespace, Local: "SignedProperties"}}}}}
	doc, err := xmldsig.SignTemplate(t.Context(), draft, selected, c.LeafKey, xmldsig.TemplateSignOptions{Validation: policy})
	if err != nil {
		t.Fatal(err)
	}
	return doc
}

func legacyAugmented(t *testing.T) ([]byte, []byte, testcert.Chain) {
	t.Helper()
	c := testcert.New(t)
	doc := legacyBaselineFixture(t, c, "", false)
	sig := xmldsig.Signatures(doc)[0]
	if _, err := xades.VerifyBaseline(t.Context(), doc, sig, c.Leaf.Raw, xades.BaselineVerifyOptions{}); !errors.Is(err, xades.ErrDeprecatedProperty) {
		t.Fatal("legacy accepted as current", err)
	}
	legacy, err := xades.VerifyLegacyBaseline(t.Context(), doc, sig, c.Leaf.Raw, xades.BaselineVerifyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	augmented, checked, err := xades.AddLegacyValidationData(t.Context(), legacy, xades.ValidationMaterial{Certificates: [][]byte{c.Root.Raw}, CRLs: [][]byte{testcert.CRL(t, c)}}, xades.BaselineVerifyOptions{})
	if err != nil || checked.Signature() == nil {
		t.Fatal(err)
	}
	before, err := doc.XML(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	after, err := augmented.XML(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return before, after, c
}

func TestLegacyBaselineAugmentation(t *testing.T) {
	_, _, c := legacyAugmented(t)
	for _, tc := range []struct {
		extra string
		wrong bool
	}{{"", true}, {"<xades:SignerRole/>", false}, {"<xades:SignatureProductionPlace/>", false}} {
		doc := legacyBaselineFixture(t, c, tc.extra, tc.wrong)
		if _, err := xades.VerifyLegacyBaseline(t.Context(), doc, xmldsig.Signatures(doc)[0], c.Leaf.Raw, xades.BaselineVerifyOptions{}); err == nil {
			t.Fatal("legacy claim accepted", tc)
		}
	}
	current := basicDocument(t, c)
	if _, err := xades.VerifyLegacyBaseline(t.Context(), current, xmldsig.Signatures(current)[0], c.Leaf.Raw, xades.BaselineVerifyOptions{}); err == nil {
		t.Fatal("current accepted as legacy")
	}
	raw, err := current.XML(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, local := range []string{"CompleteCertificateRefs", "AttributeCertificateRefs", "SigAndRefsTimeStamp", "RefsOnlyTimeStamp", "ArchiveTimeStamp"} {
		changed := baselineDocument(t, strings.Replace(string(raw), "</xades:QualifyingProperties>", "<xades:UnsignedProperties><xades:UnsignedSignatureProperties><xades:"+local+"/></xades:UnsignedSignatureProperties></xades:UnsignedProperties></xades:QualifyingProperties>", 1))
		if _, err := xades.VerifyBaseline(t.Context(), changed, xmldsig.Signatures(changed)[0], c.Leaf.Raw, xades.BaselineVerifyOptions{}); !errors.Is(err, xades.ErrDeprecatedProperty) {
			t.Fatal(local, err)
		}
	}
}
