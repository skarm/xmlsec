package xmldsig_test

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/skarm/xmlsec/c14n"
	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/reference"
	"github.com/skarm/xmlsec/xmldsig"
)

func TestRFCTransforms(t *testing.T) {
	if _, _, err := xmldsig.BuildTemplate(t.Context(), nil, document.Element{}, xmldsig.SignatureTemplate{Canonicalization: reference.Transform{Algorithm: c14n.Minimal}, SignatureMethod: xmldsig.ECDSASHA256, References: []xmldsig.ReferenceTemplate{{URI: "urn:separate"}}}); err == nil {
		t.Fatal("minimal SignedInfo without source octets")
	}
	const uri = "urn:separate"
	const wire = "<root>\r\n<first/><last>signed</last></root>"
	for _, tc := range []struct {
		tr   reference.Transform
		want string
	}{
		{reference.Transform{Algorithm: c14n.Minimal}, strings.ReplaceAll(wire, "\r\n", "\n")},
		{reference.Transform{Algorithm: reference.XPointerTransform, XPointer: "element(/1/2)"}, "<last>signed</last>"},
	} {
		t.Run(tc.tr.Algorithm, func(t *testing.T) {
			key := graphKey(t)
			chain := []reference.Transform{tc.tr}
			if _, err := reference.Process(t.Context(), reference.Octets([]byte(wire)), chain, reference.Options{}); !errors.Is(err, reference.ErrPolicy) {
				t.Fatal(err)
			}
			opts := reference.Options{AllowedTransforms: []string{tc.tr.Algorithm, c14n.Canonical10}}
			out, err := reference.Process(t.Context(), reference.Octets([]byte(wire)), chain, opts)
			if err != nil || string(out.Bytes()) != tc.want {
				t.Fatal(out, err)
			}
			draft, selected, err := xmldsig.BuildTemplate(t.Context(), nil, document.Element{}, xmldsig.SignatureTemplate{SignatureMethod: xmldsig.ECDSASHA256, References: []xmldsig.ReferenceTemplate{{URI: uri, Transforms: chain}}})
			if err != nil {
				t.Fatal(err)
			}
			resource := wire
			resolver := xmldsig.ResolverFunc(func(ctx context.Context, _ string) (io.ReadCloser, error) {
				return io.NopCloser(strings.NewReader(resource)), ctx.Err()
			})
			opt := xmldsig.SignatureOptions{ExpectedURIs: []string{uri}, Processing: opts, External: &xmldsig.ExternalReferences{AllowedURIs: []string{uri}, Resolver: resolver}}
			signed, err := xmldsig.SignTemplate(t.Context(), draft, selected, key, xmldsig.TemplateSignOptions{Validation: opt})
			if err != nil {
				t.Fatal(err)
			}
			signed = coreParse(t, coreXML(t, signed))
			if _, err := xmldsig.VerifySignature(t.Context(), signed, signed.Root(), key.Public(), opt); err != nil {
				t.Fatal(err)
			}
			resource = strings.Replace(wire, "signed", "altered", 1)
			if _, err := xmldsig.VerifySignature(t.Context(), signed, signed.Root(), key.Public(), opt); !errors.Is(err, xmldsig.ErrDigest) {
				t.Fatal(err)
			}
		})
	}
	for _, bad := range []reference.Transform{{Algorithm: reference.XPointerTransform}, {Algorithm: reference.XPointerTransform, XPointer: "#abc"}, {Algorithm: reference.XPointerTransform, XPointer: "\x00"}, {Algorithm: reference.Base64, XPointer: "abc"}} {
		if reference.ValidateTransformParameters(bad) == nil {
			t.Error(bad)
		}
	}
}
