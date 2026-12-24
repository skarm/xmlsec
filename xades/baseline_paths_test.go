package xades_test

import (
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/pki"
	"github.com/skarm/xmlsec/reference"
	"github.com/skarm/xmlsec/xades"
	"github.com/skarm/xmlsec/xmldsig"
)

func selectedPath(t *testing.T, c testcert.Chain, mode pki.RevocationMode, evidence pki.Evidence) xades.ValidationPath {
	t.Helper()
	v, err := pki.NewVerifier(pki.Config{Roots: [][]byte{c.Root.Raw}, Revocation: mode, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}})
	if err != nil {
		t.Fatal(err)
	}
	result, _, err := v.Verify(t.Context(), c.Leaf.Raw, testcert.Now(), evidence)
	if err != nil {
		t.Fatal(err)
	}
	return xades.ValidationPath{Result: result}
}

func deltaPath(t *testing.T, c testcert.Chain) xades.ValidationPath {
	t.Helper()
	var evidence pki.Evidence
	for i := range 2 {
		crl := &x509.RevocationList{Number: big.NewInt(int64(i + 1)), ThisUpdate: testcert.Now().Add(time.Duration(i-2) * time.Minute), NextUpdate: testcert.Now().Add(time.Hour)}
		if i != 0 {
			crl.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 27}, Critical: true, Value: []byte{2, 1, 1}}}
		}
		raw, err := x509.CreateRevocationList(rand.Reader, crl, c.Root, c.RootKey)
		if err != nil {
			t.Fatal(err)
		}
		evidence.CRLs = append(evidence.CRLs, raw)
	}
	return selectedPath(t, c, pki.RequireCRL, evidence)
}

func verifiedCounter(t *testing.T, c, other testcert.Chain) (*xades.BaselineResult, *xades.BaselineResult) {
	t.Helper()
	doc := basicDocument(t, c)
	draft, err := tree.Clone(t.Context(), doc)
	if err != nil {
		t.Fatal(err)
	}
	value := baselineTestNode(tree.Root(draft), xmldsig.Namespace, "SignatureValue")
	value.Attrs = append(value.Attrs, tree.Attribute{Name: document.Name{Local: "Id"}, Value: "parent-value"})
	qp := baselineTestNode(tree.Root(draft), xades.Namespace, "QualifyingProperties")
	unsigned := baselineTestAppend(qp, xades.Namespace, "UnsignedProperties", "xades")
	usp := baselineTestAppend(unsigned, xades.Namespace, "UnsignedSignatureProperties", "xades")
	baselineTestAppend(usp, xades.Namespace, "CounterSignature", "xades")
	raw, err := draft.XML(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	draft = baselineDocument(t, string(raw))
	container := baselineTestNode(tree.Root(draft), xades.Namespace, "CounterSignature")
	preserve := xmldsig.SignatureRequirement{Signature: xmldsig.Signatures(draft)[0], PublicKey: c.LeafKey.Public(), Options: xmldsig.SignatureOptions{AdditionalIDRules: []reference.IDAttributeRule{{Attribute: document.Name{Local: "Id"}, Elements: []document.Name{{Space: xades.Namespace, Local: signedPropertiesLocal}}}}}}
	template := xmldsig.SignatureTemplate{ID: "counter", SignatureMethod: xmldsig.ECDSASHA256, References: []xmldsig.ReferenceTemplate{{URI: "#parent-value", Type: xades.CountersignedSignatureType}}}
	signed, child, err := xades.SignBaseline(t.Context(), draft, tree.Wrap(draft, container), other.LeafKey, other.Leaf.Raw, xades.BaselineSignOptions{Template: template, SignedPropertiesID: "child-props", Properties: xades.BaselineProperties{SigningTime: testcert.Now()}, Preserve: []xmldsig.SignatureRequirement{preserve}})
	if err != nil {
		t.Fatal(err)
	}
	parent, err := xades.VerifyBaseline(t.Context(), signed, xmldsig.Signatures(signed)[0], c.Leaf.Raw, xades.BaselineVerifyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return parent, child
}

func pathValues(t *testing.T) ([]byte, testcert.Chain, testcert.Chain) {
	t.Helper()
	c, other := testcert.New(t), testcert.New(t)
	parent, child := verifiedCounter(t, c, other)
	signer := deltaPath(t, c)
	status := revocationMaterial(t, other)
	counter := selectedPath(t, other, pki.RequireOCSP, pki.Evidence{OCSPResponses: status.OCSPResponses})
	options := xades.BaselineVerifyOptions{}
	ctx := t.Context()
	for _, bad := range []xades.ValidationPath{counter, {}, {Result: signer.Result, StatusSigners: []*pki.Result{counter.Result}}} {
		if _, err := xades.SignerValues(ctx, parent, bad, nil); err == nil {
			t.Fatal("unbound signer or delegated evidence")
		}
	}
	paths := []xades.CounterPath{{Signature: child, Path: counter}}
	doc, checked, err := xades.AddSignerValues(ctx, parent, options, signer, paths)
	if err != nil {
		t.Fatal(err)
	}
	values := checked.SignerValidation()
	if len(values.Certificates) != 2 || len(values.CRLs) != 2 || len(values.OCSPResponses) != 1 {
		t.Fatal("incomplete values")
	}
	if xades.CheckSignerValues(ctx, checked, signer, paths) == nil || xades.CheckSignerValues(ctx, checked, signer, nil) == nil {
		t.Fatal("old counter snapshot or omitted counter accepted")
	}
	check := func(doc *document.Document) error {
		base, err := xades.VerifyBaseline(ctx, doc, xmldsig.Signatures(doc)[0], c.Leaf.Raw, options)
		if err != nil {
			return err
		}
		sub, err := xades.VerifyBaseline(ctx, doc, base.CounterSignatures()[0], other.Leaf.Raw, options)
		if err != nil {
			return err
		}
		return xades.CheckSignerValues(ctx, base, signer, []xades.CounterPath{{Signature: sub, Path: counter}})
	}
	if err := check(doc); err != nil {
		t.Fatal(err)
	}
	raw, err := doc.XML(ctx)
	if err != nil {
		t.Fatal(err)
	}
	foreign := testcert.New(t)
	for _, pair := range [][2][]byte{{other.Root.Raw, foreign.Root.Raw}, {status.OCSPResponses[0], revocationMaterial(t, foreign).OCSPResponses[0]}} {
		enc := base64.StdEncoding.EncodeToString
		changed := baselineDocument(t, strings.Replace(string(raw), enc(pair[0]), enc(pair[1]), 1))
		if check(changed) == nil {
			t.Fatal("foreign role")
		}
	}
	return raw, c, other
}

func TestSignerValues(t *testing.T) { pathValues(t) }
