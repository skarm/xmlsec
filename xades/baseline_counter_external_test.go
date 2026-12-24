package xades_test

import (
	"bytes"
	"context"
	"io"
	"testing"

	"github.com/skarm/xmlsec/c14n"
	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/reference"
	"github.com/skarm/xmlsec/xades"
	"github.com/skarm/xmlsec/xmldsig"
)

func detachedCounterFixture(t *testing.T) ([]byte, []byte, []byte, []byte) {
	t.Helper()
	parent, _, der, _ := baselineCounterPair(t, false)
	verified, err := xades.VerifyBaseline(t.Context(), parent, xmldsig.Signatures(parent)[0], der, xades.BaselineVerifyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	value := tree.Wrap(parent, baselineTestNode(tree.Root(parent), xmldsig.Namespace, "SignatureValue"))
	var buf bytes.Buffer
	if err := c14n.WriteElement(t.Context(), &buf, value, c14n.Options{Algorithm: c14n.Exclusive}); err != nil {
		t.Fatal(err)
	}
	c := testcert.New(t)
	const uri = "parent.xml#parent-value"
	external := &xmldsig.ExternalReferences{AllowedURIs: []string{uri}, Resolver: xmldsig.ResolverFunc(func(ctx context.Context, _ string) (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(buf.Bytes())), ctx.Err()
	})}
	opts := xades.BaselineSignOptions{Template: xmldsig.SignatureTemplate{ID: "detached", SignatureMethod: xmldsig.ECDSASHA256, References: []xmldsig.ReferenceTemplate{{ID: "counter-reference", URI: uri, Type: xades.CountersignedSignatureType, Transforms: []reference.Transform{{Algorithm: c14n.Exclusive}}}}}, Properties: xades.BaselineProperties{SigningTime: testcert.Now()}, Validation: xades.BaselineVerifyOptions{Signature: xmldsig.SignatureOptions{External: external}, DetachedCounterTargets: map[string]*xmldsig.SignatureResult{uri: verified.Basic().Signature()}}}
	doc, result, err := xades.SignBaseline(t.Context(), nil, document.Element{}, c.LeafKey, c.Leaf.Raw, opts)
	if err != nil || len(result.DataObjects()) != 0 {
		t.Fatal(err)
	}
	other, _, otherDER, _ := baselineCounterPair(t, false)
	unrelated, err := xades.VerifyBaseline(t.Context(), other, xmldsig.Signatures(other)[0], otherDER, xades.BaselineVerifyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for _, targets := range []map[string]*xmldsig.SignatureResult{nil, {uri: unrelated.Basic().Signature()}, {"wrong.xml#parent-value": verified.Basic().Signature()}} {
		opts.Validation.DetachedCounterTargets = targets
		if got, err := xades.VerifyBaseline(t.Context(), doc, xmldsig.Signatures(doc)[0], c.Leaf.Raw, opts.Validation); err == nil || got != nil {
			t.Fatal("unbound external countersignature")
		}
	}
	original, err := parent.XML(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	raw, err := doc.XML(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return original, der, raw, c.Leaf.Raw
}

func TestDetachedCounterSignature(t *testing.T) {
	detachedCounterFixture(t)
}
