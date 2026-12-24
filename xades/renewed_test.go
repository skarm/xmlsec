package xades_test

import (
	"bytes"
	"context"
	"crypto/sha512"
	"encoding/base64"
	"io"
	"strings"
	"testing"

	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/reference"
	"github.com/skarm/xmlsec/xades"
	"github.com/skarm/xmlsec/xmldsig"
)

func renewalFixture(t *testing.T) ([]byte, []byte, xades.BaselineVerifyOptions, map[string]string) {
	t.Helper()
	c := testcert.New(t)
	src := input(t)
	data := map[string]string{"urn:one": "first detached object", "urn:two": "c2Vjb25k"}
	auth := &xmldsig.ExternalReferences{AllowedURIs: []string{"urn:one", "urn:two"}, Resolver: xmldsig.ResolverFunc(func(ctx context.Context, uri string) (io.ReadCloser, error) {
		return io.NopCloser(strings.NewReader(data[uri])), ctx.Err()
	})}
	verify := xades.BaselineVerifyOptions{Signature: xmldsig.SignatureOptions{Manifests: xmldsig.ManifestPolicy{Mode: xmldsig.ManifestRecursive}, External: auth}}
	manifest := &xmldsig.ManifestTemplate{ID: "manifest", References: []xmldsig.ReferenceTemplate{{ID: "first", URI: "urn:one"}, {ID: "second", URI: "urn:two", Transforms: []reference.Transform{{Algorithm: reference.Base64}}}}}
	opts := xades.BaselineSignOptions{Template: xmldsig.SignatureTemplate{SignatureMethod: xmldsig.ECDSASHA256, References: []xmldsig.ReferenceTemplate{{ID: "manifest-ref", URI: "#manifest", Type: xmldsig.ManifestType}}, Objects: []xmldsig.ObjectTemplate{{Manifest: manifest}}}, Properties: xades.BaselineProperties{SigningTime: testcert.Now()}, Validation: verify}
	_, base, err := xades.SignBaseline(t.Context(), src, src.Root(), c.LeafKey, c.Leaf.Raw, opts)
	if err != nil {
		t.Fatal(err)
	}
	for _, policy := range []xades.DigestRenewal{{DigestMethod: xmldsig.SHA256}, {DigestMethod: xmldsig.SHA384, MaxInputBytes: 16}, {DigestMethod: xmldsig.SHA512, OriginalMethods: []string{xmldsig.SHA384}}} {
		if doc, result, err := xades.AddRenewedDigests(t.Context(), base, verify, policy); err == nil || result != nil || doc != nil {
			t.Fatal("invalid renewal")
		}
	}
	var raw []byte
	for i, alg := range []string{xmldsig.SHA384, xmldsig.SHA512} {
		policy := xades.DigestRenewal{DigestMethod: alg}
		doc, r, err := xades.AddRenewedDigests(t.Context(), base, verify, policy)
		if err != nil {
			t.Fatal(err)
		}
		if len(r.UnsignedSignatureProperties()) != i+1 {
			t.Fatal("renewal count")
		}
		if err := xades.CheckRenewedDigests(t.Context(), r, r.UnsignedSignatureProperties()[i], policy); err != nil {
			t.Fatal(err)
		}
		raw, err = doc.XML(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		base = r
	}
	return raw, c.Leaf.Raw, verify, data
}

func TestRenewedManifestDigests(t *testing.T) {
	raw, leaf, verify, data := renewalFixture(t)
	policy := xades.DigestRenewal{DigestMethod: xmldsig.SHA384}
	for _, element := range []string{"NewSDODigestValue", "OriginalRefDigest", ""} {
		changed := bytes.Clone(raw)
		if element != "" {
			needle := []byte(":" + element)
			i := bytes.Index(changed, needle)
			if i < 0 {
				t.Fatal(element)
			}
			i += bytes.IndexByte(changed[i:], '>') + 1
			if changed[i] == 'A' {
				changed[i] = 'B'
			} else {
				changed[i] = 'A'
			}
		}
		doc := baselineDocument(t, string(changed))
		base, err := xades.VerifyBaseline(t.Context(), doc, xmldsig.Signatures(doc)[0], leaf, verify)
		if err != nil {
			t.Fatal(err)
		}
		if element == "" {
			data["urn:one"] = "changed"
		}
		if err := xades.CheckRenewedDigests(t.Context(), base, base.UnsignedSignatureProperties()[0], policy); err == nil {
			t.Fatal("accepted altered renewal", element)
		}
	}
}

func legacyRenewalXML(raw []byte, order string) []byte {
	a := sha512.Sum384([]byte("first detached object"))
	b := sha512.Sum384([]byte("second"))
	value := `<v:RenewedDigests xmlns:v="` + xades.Namespace141 + `" xmlns:ds="` + xmldsig.Namespace + `"><ds:DigestMethod Algorithm="` + xmldsig.SHA384 + `"/><v:RecomputedDigestValue Order="4">` + base64.StdEncoding.EncodeToString(b[:]) + `</v:RecomputedDigestValue><v:RecomputedDigestValue Order="` + order + `">` + base64.StdEncoding.EncodeToString(a[:]) + `</v:RecomputedDigestValue></v:RenewedDigests>`
	const end = "</xades:UnsignedSignatureProperties>"
	return bytes.Replace(raw, []byte(end), []byte(value+end), 1)
}

func TestLegacyRenewedDigests(t *testing.T) {
	raw, leaf, verify, _ := renewalFixture(t)
	if bytes.Contains(raw, []byte(":RenewedDigests>")) {
		t.Fatal("generated legacy property")
	}
	for _, order := range []string{"3", "1", "0", "4", "5", "3.0"} {
		doc := baselineDocument(t, string(legacyRenewalXML(raw, order)))
		base, err := xades.VerifyBaseline(t.Context(), doc, xmldsig.Signatures(doc)[0], leaf, verify)
		if err != nil {
			t.Fatal(err)
		}
		props := base.UnsignedSignatureProperties()
		if len(props) != 3 {
			t.Fatal("missing legacy property")
		}
		policy := xades.DigestRenewal{DigestMethod: xmldsig.SHA384}
		if err := xades.CheckLegacyRenewedDigests(t.Context(), base, props[2], policy); (err == nil) != (order == "3") {
			t.Fatal(order, err)
		}
		if xades.CheckLegacyRenewedDigests(t.Context(), base, props[0], policy) == nil || xades.CheckRenewedDigests(t.Context(), base, props[2], policy) == nil {
			t.Fatal("mixed renewal versions")
		}
	}
}
