package xades_test

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/skarm/xmlsec/pki"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/xades"
)

const (
	signatureStamp = `<x:SignatureTimeStamp Id="sig"><x:XMLTimeStamp/></x:SignatureTimeStamp>`
	validationDoc  = `<x:QualifyingProperties xmlns:x="http://uri.etsi.org/01903/v1.3.2#" Target="#signature"><x:SignedProperties><x:SignedDataObjectProperties><x:AllDataObjectsTimeStamp Id="data"><x:XMLTimeStamp/></x:AllDataObjectsTimeStamp></x:SignedDataObjectProperties></x:SignedProperties><x:UnsignedProperties><x:UnsignedSignatureProperties>PROPS</x:UnsignedSignatureProperties></x:UnsignedProperties></x:QualifyingProperties>`
)

func validationFixture(t *testing.T, material xades.ValidationMaterial, ts bool, uri, before string) (*document.Document, document.Element) {
	t.Helper()
	property, err := xades.BuildValidationData(t.Context(), material, ts, uri)
	if err != nil {
		t.Fatal(err)
	}
	xml, err := property.XML(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	doc := baselineDocument(t, strings.Replace(validationDoc, "PROPS", before+string(xml), 1))
	entries := doc.Root().Children()[1].Children()[0].Children()
	return doc, entries[len(entries)-1]
}

func TestValidationDataBindings(t *testing.T) {
	c := testcert.New(t)
	m := xades.ValidationMaterial{Certificates: [][]byte{c.TSA.Raw}, CRLs: [][]byte{testcert.CRL(t, c)}}
	other := baselineDocument(t, strings.Replace(validationDoc, "PROPS", signatureStamp, 1))
	for _, tc := range []struct {
		name, uri, before, want string
		ts, indirect, generate  bool
	}{
		{"any", "", "", "", false, false, true},
		{"adjacent", "", signatureStamp, "SignatureTimeStamp", true, false, true},
		{"adjacent correct", "#sig", signatureStamp, "SignatureTimeStamp", true, false, true},
		{"adjacent wrong", "#data", signatureStamp, "SignatureTimeStamp", true, false, false},
		{"generator conflict", "#data", signatureStamp, "reject", true, false, true},
		{"signed data", "#data", "", "AllDataObjectsTimeStamp", true, false, true},
		{"missing hint", "", "", "reject", true, false, true},
		{"ignored hint", "#bad", "", "", true, false, false},
		{"bad placement", "#data", `<x:CertificateValues/>`, "reject", true, false, true},
		{"indirect", "other.xml#sig", "", "SignatureTimeStamp", true, true, true},
		{"indirect unknown", "unknown.xml#sig", "", "", true, true, false},
		{"direct external", "other.xml#sig", "", "reject", true, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, entry := validationFixture(t, m, tc.ts, tc.uri, tc.before)
			result, err := xades.ReadValidationData(t.Context(), entry, xades.ValidationDataOptions{Generating: tc.generate, Indirect: tc.indirect, ExternalProperties: map[string]document.Element{"other.xml": other.Root()}})
			if tc.want == "reject" {
				if err == nil {
					t.Fatal("expected placement rejection")
				}
				return
			}
			if err != nil || result.Timestamp.Name().Local != tc.want || len(result.Material.Certificates) != 1 || !bytes.Equal(m.Certificates[0], result.Material.Certificates[0]) || len(result.Material.CRLs) != 1 || !bytes.Equal(m.CRLs[0], result.Material.CRLs[0]) {
				t.Fatal(result.Timestamp.Name(), err)
			}
		})
	}
	if _, err := xades.BuildValidationData(t.Context(), m, false, "#data"); err == nil {
		t.Fatal("URI forbidden on AnyValidationData")
	}
	m.Certificates = append(m.Certificates, c.TSA.Raw)
	if _, err := xades.BuildValidationData(t.Context(), m, true, "#data"); err == nil {
		t.Fatal("duplicate certificate accepted")
	}
}

func TestValidationDataDeltaBases(t *testing.T) {
	c := testcert.New(t)
	makeList := func(number int64, delta bool) []byte {
		t.Helper()
		v := &x509.RevocationList{Number: big.NewInt(number), ThisUpdate: testcert.Now(), NextUpdate: testcert.Now().Add(time.Hour)}
		if delta {
			v.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 27}, Critical: true, Value: []byte{2, 1, 3}}}
		}
		raw, err := x509.CreateRevocationList(rand.Reader, v, c.Root, c.RootKey)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	request, err := pki.CreateOCSPRequest(c.TSA.Raw, c.Root.Raw, crypto.SHA256, nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := pki.CreateOCSPResponse(t.Context(), request, c.TSA.Raw, c.Root.Raw, c.Root.Raw, c.RootKey, pki.OCSPResponseTemplate{Status: pki.OCSPGood, ProducedAt: testcert.Now(), ThisUpdate: testcert.Now().Add(-time.Minute), NextUpdate: testcert.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	delta := makeList(5, true)
	for _, n := range []int64{2, 3, 4, 5} {
		m := xades.ValidationMaterial{CRLs: [][]byte{delta, makeList(n, false)}, OCSPResponses: [][]byte{response}}
		if n == 2 || n == 5 {
			if _, err := xades.BuildValidationData(t.Context(), m, false, ""); err == nil {
				t.Fatal("unusable complete CRL", n)
			}
			continue
		}
		_, entry := validationFixture(t, m, false, "", "")
		got, err := xades.ReadValidationData(t.Context(), entry, xades.ValidationDataOptions{})
		if err != nil || len(got.Material.CRLs) != 2 || len(got.Material.OCSPResponses) != 1 || !bytes.Equal(got.Material.OCSPResponses[0], response) {
			t.Fatal(n, err)
		}
	}
}
