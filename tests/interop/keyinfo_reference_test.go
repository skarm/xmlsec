//go:build interop

package interop_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"path/filepath"
	"testing"

	"github.com/skarm/xmlsec/c14n"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/keyinfo"
	"github.com/skarm/xmlsec/reference"
	"github.com/skarm/xmlsec/xmldsig"
)

func TestXMLSecKeyInfoReference(t *testing.T) {
	selected(t, "xmlsec")
	fixture := newInteropFixture(t)
	key := generateKey(t, fixture.work, nameRSASHA256)
	target, err := keyinfo.Build(t.Context(), keyinfo.Template{ID: "shared", Certificates: [][]byte{key.cert.Raw}})
	if err != nil {
		t.Fatal(err)
	}
	resource := xmlBytes(t, target)
	path := write(t, filepath.Join(fixture.work, "key.xml"), resource)
	args := append([]string{"--enabled-key-info-reference-uris", "same-doc,remote", "--url-map:urn:key", path, flagInsecure, flagMixedCaseIDAttribute, ds + ":KeyInfo"}, idArgs()...)
	options := xmldsig.KeyInfoVerifyOptions{
		Signature: xmldsig.SignatureOptions{ExpectedURIs: []string{uriSignedPayload}},
		KeyInfo: keyinfo.Options{External: &keyinfo.ExternalResources{AllowedURIs: []string{uriRetrievalKey}, Resolver: xmldsig.ResolverFunc(func(_ context.Context, uri string) (io.ReadCloser, error) {
			if uri != uriRetrievalKey {
				t.Fatal(uri)
			}
			return io.NopCloser(bytes.NewReader(resource)), nil
		})}},
		SelectTrustedKey: func(_ context.Context, result *keyinfo.Result) (int, error) {
			if len(result.Candidates()) != 1 || !bytes.Equal(result.Candidates()[0].SPKI(), key.cert.RawSubjectPublicKeyInfo) {
				return -1, errors.New("unexpected key")
			}
			return 0, nil
		},
	}
	for _, uri := range []string{"#shared", uriRetrievalKey} {
		t.Run(uri, func(t *testing.T) {
			info, err := keyinfo.Build(t.Context(), keyinfo.Template{KeyInfoReferences: []string{uri}})
			if err != nil {
				t.Fatal(err)
			}
			input := xmlDoc(t, []byte(`<root><payload ID="payload">data</payload>`+string(resource)+`</root>`))
			draft, sig, err := xmldsig.BuildTemplate(t.Context(), input, input.Root(), xmldsig.SignatureTemplate{SignatureMethod: key.method, KeyInfo: info, References: []xmldsig.ReferenceTemplate{{URI: uriSignedPayload, Transforms: []reference.Transform{{Algorithm: c14n.Exclusive}}}}})
			if err != nil {
				t.Fatal(err)
			}
			signed, err := xmldsig.SignTemplate(t.Context(), draft, sig, key.signer, xmldsig.TemplateSignOptions{})
			if err != nil {
				t.Fatal(err)
			}
			raw := xmlBytes(t, signed)
			attr := `URI="` + uri + `"`
			for _, tc := range []struct {
				name, replacement string
				valid             bool
			}{
				{"valid", attr, true},
				{"missing", "", false},
				{"wrong-target", `URI="#payload"`, false},
				{"transforms", attr, false},
			} {
				t.Run(tc.name, func(t *testing.T) {
					xml := bytes.Replace(raw, []byte(attr), []byte(tc.replacement), 1)
					doc := xmlDoc(t, xml)
					if tc.name == "transforms" {
						root := tree.Root(doc)
						ref := one(t, root, keyinfo.Namespace11, "KeyInfoReference")
						chain := tree.ImportSubtree(one(t, root, ds, "Transforms"))
						chain.Parent = ref
						ref.Children = []*tree.Node{chain}
						xml = xmlBytes(t, doc)
						doc = xmlDoc(t, xml)
					}
					result, err := xmldsig.VerifySignatureWithKeyInfo(t.Context(), doc, xmldsig.Signatures(doc)[0], options)
					if (result != nil) != tc.valid || (err == nil) != tc.valid {
						t.Fatalf("expected valid=%v: %v", tc.valid, err)
					}
					file := write(t, filepath.Join(t.TempDir(), "signed.xml"), xml)
					native(t, fixture, tc.valid, nameVerify, append(args, file)...)
				})
			}
		})
	}
}
