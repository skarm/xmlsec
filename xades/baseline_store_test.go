package xades_test

import (
	"bytes"
	"encoding/base64"
	"testing"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/xades"
	"github.com/skarm/xmlsec/xmldsig"
)

const (
	testLocalPolicy   = "file:///offline/policy.txt"
	testPolicyContent = "policy bytes"
)

func policyOptions(path baselinePath, uri string) xades.BaselineSignOptions {
	opts := path.options("")
	spec := xades.ObjectIdentifier{Identifier: "urn:format:text"}
	opts.Properties.Policy = &xades.SignaturePolicy{Identifier: xades.ObjectIdentifier{Identifier: "urn:policy:1"}, Qualifiers: []xades.PolicyQualifier{{Specification: &spec}}}
	opts.Validation.PolicyDocument = []byte(testPolicyContent)
	opts.Validation.LocalPolicyURI = uri
	opts.PolicyStore = &xades.PolicyStore{Specification: spec, LocalURI: uri}
	return opts
}

func TestPolicyStore(t *testing.T) {
	path := makeBaselinePath(t)
	src := input(t)
	for _, uri := range []string{"", testLocalPolicy} {
		opts := policyOptions(path, uri)
		doc, _, err := xades.SignBaseline(t.Context(), src, src.Root(), path.signer, path.leaf.Raw, opts)
		if err != nil {
			t.Fatal(err)
		}
		verify := func(d *document.Document, opt xades.BaselineVerifyOptions, valid bool) {
			t.Helper()
			got, err := xades.VerifyBaseline(t.Context(), d, xmldsig.Signatures(d)[0], path.leaf.Raw, opt)
			if (err == nil) != valid || (got != nil) != valid {
				t.Fatal(uri, valid, err)
			}
			if valid && (len(got.UnsignedSignatureProperties()) != 1 || got.SignaturePolicy().Identifier.Identifier != "urn:policy:1") {
				t.Fatal("missing policy")
			}
		}
		verify(doc, opts.Validation, true)
		verify(doc, xades.BaselineVerifyOptions{}, false)
		verify(doc, xades.BaselineVerifyOptions{UseEmbeddedPolicy: true}, uri == "")
		verify(doc, xades.BaselineVerifyOptions{PolicyDocument: []byte("altered"), LocalPolicyURI: uri}, false)
		raw, err := doc.XML(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if uri == "" {
			base := base64.StdEncoding
			changed := bytes.ReplaceAll(raw, []byte(base.EncodeToString([]byte(testPolicyContent))), []byte(base.EncodeToString([]byte("edited policy"))))
			verify(baselineDocument(t, string(changed)), xades.BaselineVerifyOptions{UseEmbeddedPolicy: true}, false)
		} else {
			verify(doc, xades.BaselineVerifyOptions{PolicyDocument: []byte(testPolicyContent), LocalPolicyURI: "other"}, false)
		}
	}
	for _, change := range []func(*xades.BaselineSignOptions){
		func(o *xades.BaselineSignOptions) { o.Properties.Policy = nil },
		func(o *xades.BaselineSignOptions) { o.Properties.Policy = &xades.SignaturePolicy{Implied: true} },
		func(o *xades.BaselineSignOptions) { o.PolicyStore.Specification.Identifier = "urn:format:wrong" },
		func(o *xades.BaselineSignOptions) {
			o.PolicyStore.LocalURI = "https://invalid.test/policy"
			o.Validation.LocalPolicyURI = o.PolicyStore.LocalURI
		},
		func(o *xades.BaselineSignOptions) {
			o.PolicyStore.LocalURI = "//host/path"
			o.Validation.LocalPolicyURI = o.PolicyStore.LocalURI
		},
	} {
		opts := policyOptions(path, "")
		change(&opts)
		calls := 0
		if doc, _, err := xades.SignBaseline(t.Context(), src, src.Root(), baselineRecordingSigner{Signer: path.signer, calls: &calls}, path.leaf.Raw, opts); err == nil || calls != 0 || doc != nil {
			t.Fatal("invalid policy store reached signer")
		}
	}
}
