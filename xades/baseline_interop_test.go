//go:build interop

package xades_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/reference"
	"github.com/skarm/xmlsec/xades"
	"github.com/skarm/xmlsec/xmldsig"
)

func TestBaselineJDKProperties(t *testing.T) {
	dir := t.TempDir()
	save := func(name string, doc *document.Document) {
		t.Helper()
		raw, err := doc.XML(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	path := makeBaselinePath(t)
	for i, uri := range []string{"", testLocalPolicy} {
		src := input(t)
		signed, _, err := xades.SignBaseline(t.Context(), src, src.Root(), path.signer, path.leaf.Raw, policyOptions(path, uri))
		if err != nil {
			t.Fatal(err)
		}
		save("policy-"+strconv.Itoa(i)+".xml", signed)
	}
	for i, method := range baselineMethods() {
		src := input(t)
		signed, _, err := xades.SignBaseline(t.Context(), src, src.Root(), path.signer, path.leaf.Raw, path.options(method))
		if err != nil {
			t.Fatal(err)
		}
		save("path-"+strconv.Itoa(i)+".xml", signed)
	}
	for name, raw := range map[string][]byte{"leaf.der": path.leaf.Raw, "root.der": path.root.Raw} {
		if err := os.WriteFile(filepath.Join(dir, name), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	mixed, _, mixedDER, _ := baselineCounterPair(t, true)
	save("mixed.xml", mixed)
	if err := os.WriteFile(filepath.Join(dir, "mixed.der"), mixedDER, 0o600); err != nil {
		t.Fatal(err)
	}
	pair, _, counterDER, _ := baselineCounterPair(t, false)
	save("counter.xml", pair)
	if err := os.WriteFile(filepath.Join(dir, "counter.der"), counterDER, 0o600); err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der := certificate(t, key, 2)
	if err := os.WriteFile(filepath.Join(dir, "claims.der"), der, 0o600); err != nil {
		t.Fatal(err)
	}
	role := baselineDocument(t, `<x:ClaimedRole xmlns:x="http://uri.etsi.org/01903/v1.3.2#" xmlns:r="urn:roles" r:id="17">first<r:name>editor</r:name>last</x:ClaimedRole>`)
	certified := baselineDocument(t, `<x:CertifiedRole xmlns:x="http://uri.etsi.org/01903/v1.3.2#"><x:OtherAttributeCertificate xmlns:r="urn:roles" r:kind="private"><r:name>director</r:name></x:OtherAttributeCertificate></x:CertifiedRole>`)
	authority, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "authority.der"), certificate(t, authority, 3), 0o600); err != nil {
		t.Fatal(err)
	}
	assertionHash := sha256.Sum256(der)
	assertion, err := ecdsa.SignASN1(rand.Reader, authority, assertionHash[:])
	if err != nil {
		t.Fatal(err)
	}
	fixture, err := os.ReadFile("testdata/bouncycastle-attribute-certificate.json")
	if err != nil {
		t.Fatal(err)
	}
	var witness struct {
		XML    string `json:"xml"`
		Signer []byte `json:"signer"`
	}
	if err := json.Unmarshal(fixture, &witness); err != nil {
		t.Fatal(err)
	}
	save("witness.xml", baselineDocument(t, witness.XML))
	if err := os.WriteFile(filepath.Join(dir, "witness.der"), witness.Signer, 0o600); err != nil {
		t.Fatal(err)
	}
	args := []string{"testdata/BaselineProperties.java", dir}
	ref := time.Date(2026, 1, 1, 0, 0, 0, 123456789, time.UTC)
	valid := []string{
		"2026-01-01T00:00:00.123456789000000001Z",
		"2026-01-01T00:00:00.123456788999999999Z",
		"2026-01-01T00:00:00.123456789000+00:00",
		"2025-12-31T24:00:00-00:00",
		"-100000000000000000000-01-01T00:00:00Z",
		"100000000000000000000-01-01T00:00:00Z",
	}
	invalid := []string{"0000-01-01T00:00:00Z", "2026-02-29T00:00:00Z", "2026-12-01T26:00:00Z"}
	for i, lexical := range append(valid, invalid...) {
		src := input(t)
		doc, _, signErr := xades.SignBaseline(t.Context(), src, src.Root(), key, der, xades.BaselineSignOptions{
			UnsignedDataObjectProperties: baselineDocument(t, unsignedExtensions).Root(),
			Template:                     xmldsig.SignatureTemplate{SignatureMethod: xmldsig.ECDSASHA256, References: []xmldsig.ReferenceTemplate{{URI: "#invoice-1", Transforms: []reference.Transform{{Algorithm: reference.EnvelopedSignature}}}}},
			Properties:                   xades.BaselineProperties{SigningTimeLexical: lexical, ClaimedRoles: []xades.PropertyValue{{XML: role.Root()}}, CertifiedRoles: []xades.PropertyValue{{XML: certified.Root()}}, SignedAssertions: []xades.PropertyValue{{Text: base64.StdEncoding.EncodeToString(assertion)}}},
		})
		args = append(args, lexical)
		if i >= len(valid) {
			if signErr == nil || doc != nil {
				t.Fatal("accepted", lexical)
			}
			args = append(args, "invalid")
			continue
		}
		if signErr != nil {
			t.Fatal(signErr)
		}
		save(strconv.Itoa(i)+".xml", doc)
		got, err := xades.VerifyBaseline(t.Context(), doc, xmldsig.Signatures(doc)[0], der, xades.BaselineVerifyOptions{})
		if err != nil {
			t.Fatal(err)
		}
		cmp, err := got.CompareSigningTime(ref)
		if err != nil || got.SigningTimeLexical() != lexical {
			t.Fatal(lexical, err)
		}
		args = append(args, strconv.Itoa(cmp))
	}
	if out, err := exec.CommandContext(t.Context(), "java", args...).CombinedOutput(); err != nil {
		t.Fatalf("JDK properties: %v\n%s", err, out)
	}
}
