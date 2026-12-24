package xades_test

import (
	"bytes"
	"crypto"
	"encoding/asn1"
	"encoding/base64"
	"testing"
	"time"

	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/pki"
	"github.com/skarm/xmlsec/xades"
	"github.com/skarm/xmlsec/xmldsig"
)

func revocationMaterial(t *testing.T, c testcert.Chain) xades.ValidationMaterial {
	t.Helper()
	q, err := pki.CreateOCSPRequest(c.Leaf.Raw, c.Root.Raw, crypto.SHA256, nil)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := pki.CreateOCSPResponse(t.Context(), q, c.Leaf.Raw, c.Root.Raw, c.Root.Raw, c.RootKey, pki.OCSPResponseTemplate{Status: pki.OCSPGood, ProducedAt: testcert.Now(), ThisUpdate: testcert.Now().Add(-time.Minute), NextUpdate: testcert.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	return xades.ValidationMaterial{CRLs: [][]byte{testcert.CRL(t, c)}, OCSPResponses: [][]byte{raw}}
}

func revRefsFixture(t *testing.T) ([]byte, testcert.Chain, testcert.Chain, xades.BaselineVerifyOptions) {
	t.Helper()
	c, authority := testcert.New(t), testcert.New(t)
	signer, attr := revocationMaterial(t, c), revocationMaterial(t, authority)
	opts := makeBaselinePath(t).options("")
	opts.Template.Certificates = nil
	opts.SignerValidation = &signer
	opts.AttributeValidation = &attr
	opts.Validation.RevocationReferences = &xades.ValidationRevocationReferences{Complete: signer, Attribute: attr}
	src := input(t)
	calls := 0
	if _, _, err := xades.SignBaseline(t.Context(), src, src.Root(), baselineRecordingSigner{Signer: c.LeafKey, calls: &calls}, c.Leaf.Raw, opts); err == nil || calls != 0 {
		t.Fatal("missing credential")
	}
	opts.Properties.SignedAssertions = []xades.PropertyValue{{Text: "application assertion"}}
	doc, _, err := xades.SignBaseline(t.Context(), src, src.Root(), c.LeafKey, c.Leaf.Raw, opts)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := doc.XML(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return raw, c, authority, opts.Validation
}

func TestRevocationReferences(t *testing.T) {
	raw, c, _, opts := revRefsFixture(t)
	reject := func(xml []byte, options xades.BaselineVerifyOptions) {
		t.Helper()
		doc := baselineDocument(t, string(xml))
		if got, err := xades.VerifyBaseline(t.Context(), doc, xmldsig.Signatures(doc)[0], c.Leaf.Raw, options); err == nil || got != nil {
			t.Fatal("invalid revocation refs")
		}
	}
	refs := opts.RevocationReferences
	for _, data := range []xades.ValidationMaterial{refs.Complete, refs.Attribute} {
		for _, der := range [][]byte{data.CRLs[0], data.OCSPResponses[0]} {
			sum := crypto.SHA256.New()
			sum.Write(der)
			encoded := base64.StdEncoding.EncodeToString(sum.Sum(nil))
			reject(bytes.Replace(raw, []byte(encoded), []byte("AAAA"), 1), opts)
		}
	}
	reject(bytes.Replace(raw, []byte("2026-10-08T12:00:00Z</xades:ProducedAt>"), []byte("2026-10-08T13:00:00Z</xades:ProducedAt>"), 1), opts)
	reject(bytes.Replace(raw, []byte("<xades:ByName>"), []byte("<xades:ByName>wrong"), 1), opts)
	var ocsp struct {
		Status asn1.Enumerated
		Bytes  struct {
			Type     asn1.ObjectIdentifier
			Response []byte
		} `asn1:"explicit,tag:0"`
	}
	full := refs.Complete.OCSPResponses[0]
	if _, err := asn1.Unmarshal(full, &ocsp); err != nil {
		t.Fatal(err)
	}
	digest := func(data []byte) []byte {
		h := crypto.SHA256.New()
		h.Write(data)
		return []byte(base64.StdEncoding.EncodeToString(h.Sum(nil)))
	}
	reject(bytes.Replace(raw, digest(full), digest(ocsp.Bytes.Response), 1), opts)
	opts.RevocationReferences = &xades.ValidationRevocationReferences{Complete: refs.Attribute, Attribute: refs.Complete}
	reject(raw, opts)
	opts.RevocationReferences = &xades.ValidationRevocationReferences{Complete: refs.Complete, Attribute: refs.Complete}
	reject(raw, opts)
}
