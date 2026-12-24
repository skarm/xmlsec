package xades_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"math/big"
	"testing"
	"time"

	"github.com/skarm/xmlsec/c14n"
	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/reference"
	"github.com/skarm/xmlsec/xades"
	"github.com/skarm/xmlsec/xmldsig"
)

type baselinePath struct {
	signer             *ecdsa.PrivateKey
	leaf, issuer, root *x509.Certificate
}

func makeBaselinePath(t *testing.T) baselinePath {
	t.Helper()
	chain := testcert.New(t)
	key := testcert.Key(t)
	issuer := testcert.Issue(t, &x509.Certificate{SerialNumber: big.NewInt(41), Subject: pkix.Name{CommonName: "intermediate"}, NotBefore: testcert.Now().Add(-time.Hour), NotAfter: testcert.Now().Add(time.Hour), KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true}, chain.Root, key.Public(), chain.RootKey)
	signer := testcert.Key(t)
	leaf := testcert.Issue(t, &x509.Certificate{SerialNumber: big.NewInt(42), Subject: pkix.Name{CommonName: "signer"}, NotBefore: testcert.Now().Add(-time.Minute), NotAfter: testcert.Now().Add(time.Minute), KeyUsage: x509.KeyUsageDigitalSignature}, issuer, signer.Public(), key)
	return baselinePath{signer, leaf, issuer, chain.Root}
}

func (path baselinePath) options(method string) xades.BaselineSignOptions {
	transforms := []reference.Transform{{Algorithm: reference.EnvelopedSignature}}
	if method != "" {
		transforms = append(transforms, reference.Transform{Algorithm: method})
	}
	return xades.BaselineSignOptions{
		Template:   xmldsig.SignatureTemplate{SignatureMethod: xmldsig.ECDSASHA256, Canonicalization: reference.Transform{Algorithm: method}, Certificates: [][]byte{path.issuer.Raw}, References: []xmldsig.ReferenceTemplate{{ID: "invoice-ref", URI: "#invoice-1", Transforms: transforms}}},
		Properties: xades.BaselineProperties{SigningTime: testcert.Now().In(time.FixedZone("claim", 3*3600))},
	}
}

func baselineMethods() []string {
	return []string{"", c14n.Canonical10, c14n.Canonical10WithComments, c14n.Canonical11, c14n.Canonical11WithComments, c14n.Exclusive, c14n.ExclusiveWithComments}
}

func TestBaselineGenerationRules(t *testing.T) {
	path := makeBaselinePath(t)
	src := input(t)
	for _, method := range baselineMethods() {
		opts := path.options(method)
		doc, result, err := xades.SignBaseline(t.Context(), src, src.Root(), path.signer, path.leaf.Raw, opts)
		if err != nil {
			t.Fatal(err)
		}
		data := baselineTestNode(tree.Root(doc), xmldsig.Namespace, "X509Data")
		if data == nil || len(data.Children) != 2 {
			t.Fatal("missing certificate path")
		}
		for i, raw := range [][]byte{path.leaf.Raw, path.issuer.Raw} {
			v := tree.Wrap(doc, data.Children[i])
			decoded, err := base64.StdEncoding.DecodeString(v.Text())
			if err != nil || !bytes.Equal(decoded, raw) {
				t.Fatal(i, err)
			}
		}
		if result.SigningTimeLexical() != testcert.Now().Format(time.RFC3339) || len(result.DataObjects()) != 1 || result.DataObjects()[0].ObjectReference != "#invoice-ref" || result.DataObjects()[0].MIMEType != "application/octet-stream" {
			t.Fatal("missing signed data properties")
		}
	}
	for _, tc := range []struct {
		name   string
		change func(*xades.BaselineSignOptions)
	}{
		{"missing signer", func(o *xades.BaselineSignOptions) {
			o.Template.Certificates = nil
			o.Template.KeyInfo = baselineDocument(t, `<ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:X509Data><ds:X509Certificate>`+base64.StdEncoding.EncodeToString(path.issuer.Raw)+`</ds:X509Certificate></ds:X509Data></ds:KeyInfo>`)
		}},
		{"invalid SignedInfo method", func(o *xades.BaselineSignOptions) { o.Template.Canonicalization.Algorithm = "urn:unsupported" }},
		{"invalid reference method", func(o *xades.BaselineSignOptions) {
			o.Template.References[0].Transforms = append(o.Template.References[0].Transforms, reference.Transform{Algorithm: "urn:unsupported"})
		}},
		{"no signing time", func(o *xades.BaselineSignOptions) { o.Properties.SigningTime = time.Time{} }},
		{"missing MIME type", func(o *xades.BaselineSignOptions) {
			o.Properties.DataObjects = []xades.DataObjectFormat{{ObjectReference: "#invoice-ref", Description: "text"}}
		}},
		{"missing format", func(o *xades.BaselineSignOptions) {
			o.Properties.DataObjects = []xades.DataObjectFormat{{ObjectReference: "#missing", MIMEType: "text/plain"}}
		}},
		{"duplicate format", func(o *xades.BaselineSignOptions) {
			v := xades.DataObjectFormat{ObjectReference: "#invoice-ref", MIMEType: "text/plain"}
			o.Properties.DataObjects = []xades.DataObjectFormat{v, v}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts := path.options("")
			tc.change(&opts)
			calls := 0
			signer := baselineRecordingSigner{Signer: path.signer, calls: &calls}
			if doc, out, err := xades.SignBaseline(t.Context(), src, src.Root(), signer, path.leaf.Raw, opts); err == nil || doc != nil || out != nil || calls != 0 {
				t.Fatal("invalid input reached signer", calls, err)
			}
		})
	}
}
