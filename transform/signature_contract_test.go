package transform_test

import (
	"strings"
	"testing"

	"github.com/skarm/xmlsec/c14n"
	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/transformxml"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/reference"
	"github.com/skarm/xmlsec/transform"
)

const signatureFixture = `<r xmlns:d="` + ds + `" xmlns:f="` + reference.XPathFilter2 + `" xmlns:p="urn:p"><p:item a="1">A<!--ok--><skip>B<keep/></skip></p:item><tail/>`

func filterDocument(body string) string {
	return signatureFixture + `<d:Transform Algorithm="` + reference.XPathFilter2 + `">` + body + `</d:Transform></r>`
}

func TestSignatureFilterContracts(t *testing.T) {
	const all = `<f:XPath Filter="intersect">/</f:XPath>`
	for _, body := range []string{"", `<f:XPath>/</f:XPath>`, `<f:XPath Filter="replace">/</f:XPath>`, `<d:XPath Filter="union">/</d:XPath>`, `<f:XPath Filter="subtract">$unknown</f:XPath>`, `<f:XPath Filter="intersect">false()</f:XPath>`} {
		if _, ok := signatureSelection(t, filterDocument(body)); ok {
			t.Errorf("accepted %q", body)
		}
	}
	for _, expr := range []string{`//p:item`, `here()/../../p:item`, `/r/p:item[count(skip)=1]`} {
		xml := filterDocument(all + `<f:XPath Filter="intersect">` + expr + `</f:XPath><f:XPath Filter="subtract">//skip</f:XPath><f:XPath Filter="union">//keep</f:XPath>`)
		set, ok := signatureSelection(t, xml)
		if !ok {
			t.Fatal(expr)
		}
		item := set.Document().Root().Children()[0]
		for _, node := range append(item.NamespaceNodes(), item.AttributeNodes()...) {
			if !set.Contains(node) {
				t.Fatal("lost node", node.Name())
			}
		}
		skip := item.Children()[0]
		if set.Contains(skip.Node()) || !set.Contains(skip.Children()[0].Node()) {
			t.Fatal(expr)
		}
	}
	tr := f2(filter("intersect", "//p:item"))
	tr.XPath[0].Namespaces = map[string]string{"p": "urn:p"}
	opts := reference.DefaultOptions()
	opts.Extension = newProcessor(t, tr)
	opts.AllowedTransforms = append(opts.AllowedTransforms, reference.XPathFilter2)
	out, err := reference.Process(t.Context(), reference.Octets([]byte(filterDocument(all))), []reference.Transform{tr, {Algorithm: c14n.ExclusiveWithComments}}, opts)
	if err != nil || string(out.Bytes()) != `<p:item xmlns:p="urn:p" a="1">A<!--ok--><skip>B<keep></keep></skip></p:item>` {
		t.Fatal(out, err)
	}
}

func signatureSelection(t *testing.T, xml string) (document.NodeSet, bool) {
	t.Helper()
	d := parse(t, xml)
	target := d.Root().Children()[2]
	_, n := tree.Unwrap(target)
	tr, err := transformxml.ParseProgram(t.Context(), n, d)
	if err != nil {
		return document.NodeSet{}, false
	}
	p, err := transform.NewEngine(transform.Config{AllowedPrograms: []reference.Transform{tr}})
	if err != nil {
		return document.NodeSet{}, false
	}
	if strings.Contains(xml, `foreign="1"`) {
		d = parse(t, xml)
	}
	in := input(t, d)
	if strings.Contains(xml, `sparse="1"`) || strings.Contains(xml, `empty="1"`) {
		var list []document.Node
		if strings.Contains(xml, `sparse="1"`) {
			list = append(list, d.Root().Children()[0].Children()[0].Children()[0].Node())
		}
		set, err := document.NewNodeSet(d, list...)
		if err != nil {
			t.Fatal(err)
		}
		in, err = reference.Nodes(set)
		if err != nil {
			t.Fatal(err)
		}
	}
	out, err := p.Apply(t.Context(), tr, in, reference.ExtensionContext{})
	if err != nil {
		return document.NodeSet{}, false
	}
	set, ok := out.Nodes()
	if tr.Algorithm == reference.XPathFilter2 && ok {
		for _, alg := range []string{c14n.Exclusive, c14n.Canonical10, c14n.Canonical11WithComments} {
			var got, want strings.Builder
			opt := c14n.Options{Algorithm: alg}
			if err := c14n.WriteNodeSet(t.Context(), &want, set, opt); err != nil {
				t.Fatal(err)
			}
			if err := p.WriteFilter2(t.Context(), &got, tr, in, reference.ExtensionContext{}, opt); err != nil || got.String() != want.String() {
				t.Fatalf("%s fused output %q, want %q: %v", alg, got.String(), want.String(), err)
			}
		}
	}
	return set, ok
}
