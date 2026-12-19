//go:build interop

package transform_test

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os/exec"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/reference"
)

func signaturePeer(t *testing.T, lines []string) []string {
	t.Helper()
	java, err := exec.LookPath("java")
	if err != nil {
		t.Skip("Java required")
	}
	cmd := exec.CommandContext(t.Context(), java, "testdata/SignatureTransforms.java")
	cmd.Stdin = strings.NewReader(strings.Join(lines, "\n") + "\n")
	var diag bytes.Buffer
	cmd.Stderr = &diag
	result, err := cmd.Output()
	if err != nil {
		t.Fatal(err, diag.String())
	}
	rows := strings.Split(strings.TrimSuffix(string(result), "\n"), "\n")
	if len(rows) != len(lines) {
		t.Fatalf("got %d rows, expected %d", len(rows), len(lines))
	}
	return rows
}

func TestBase64SignatureJDK(t *testing.T) {
	raw := make([]byte, 256)
	for i := range raw {
		raw[i] = byte(i)
	}
	cases := []string{"", "TQ==", "TR==", "TWE=", "TWF=", "TWFu", "AA=A", "=AAA", "TQ==AA==", "S!G#V$s%bG8=\xff", "\rT\nQ=\t="}
	for i := 0; i < 3; i++ {
		cases = append(cases, base64.StdEncoding.EncodeToString(raw[:len(raw)-i]))
	}
	lines := make([]string, 0, len(cases))
	for _, s := range cases {
		lines = append(lines, base64.StdEncoding.EncodeToString([]byte(s)))
	}
	ops := []reference.Transform{{Algorithm: reference.Base64}}
	for i, want := range signaturePeer(t, lines) {
		var dst bytes.Buffer
		_, err := reference.WriteReader(t.Context(), &dst, iotest.OneByteReader(strings.NewReader(cases[i])), ops, reference.Options{})
		if want == "reject" {
			if !errors.Is(err, reference.ErrInput) {
				t.Error(i, err)
			}
		} else if err != nil || hex.EncodeToString(dst.Bytes()) != want {
			t.Error(i, dst.Bytes(), err, want)
		}
		if cases[i] == "TWFu" {
			d := parse(t, `<r a="bad">TW<!--xxx--><b>Fu</b><?pi foo?><omit>TQ==</omit></r>`)
			set, err := document.NewNodeSet(d, d.Root().Children()[0].Node().Children()[0], d.Root().Node().Children()[0])
			if err != nil {
				t.Fatal(err)
			}
			data, err := reference.Nodes(set)
			if err != nil {
				t.Fatal(err)
			}
			out, err := reference.Process(t.Context(), data, ops, reference.Options{})
			if err != nil || hex.EncodeToString(out.Bytes()) != want {
				t.Error("selected text", out, err, want)
			}
		}
	}
}

func TestSignatureFiltersJAXP(t *testing.T) {
	const all = `<f:XPath Filter="intersect">/</f:XPath>`
	const item = `<f:XPath Filter="intersect">//p:item</f:XPath>`
	const remove = `<f:XPath Filter="subtract">//skip</f:XPath>`
	const add = `<f:XPath Filter="union">//keep</f:XPath>`
	const here = `<f:XPath Filter="intersect">here()/../../p:item</f:XPath>`
	lines := make([]string, 0, 24)
	for _, body := range []string{
		all, item, remove, add, item + remove + add, add + remove + item, here,
		`<f:XPath Filter="intersect">self::node()[not(parent::node()) and position()=1 and last()=1]</f:XPath>`,
		`<f:XPath Filter="intersect">//p:item[starts-with(normalize-space(.),'A') and count(skip)=1]</f:XPath>`,
		`<f:XPath xmlns:p="urn:other" Filter="intersect">//p:item</f:XPath>`,
		"", `<f:XPath Filter="wrong">/</f:XPath>`, `<d:XPath Filter="subtract">/</d:XPath>`,
		`<f:XPath Filter="intersect">$x</f:XPath>`, `<f:XPath Filter="intersect">true()</f:XPath>`,
	} {
		lines = append(lines, filterDocument(body))
	}
	for _, attr := range []string{"sparse", "foreign", "empty"} {
		lines = append(lines, strings.Replace(filterDocument(here+remove+add), "<r ", `<r `+attr+`="1" `, 1))
	}
	for _, expr := range []string{"position()=1 and last()=1", "not(ancestor-or-self::skip)", "0", "'abc'", "ancestor-or-self::p:item", "count(here()/ancestor::r)=1"} {
		lines = append(lines, signatureFixture+`<d:Transform Algorithm="`+reference.XPath+`"><d:XPath>`+expr+`</d:XPath></d:Transform></r>`)
	}
	for i, want := range signaturePeer(t, lines) {
		set, ok := signatureSelection(t, lines[i])
		if !ok {
			if want != "reject" {
				t.Errorf("%d: rejected, expected %q", i, want)
			}
			continue
		}
		var got strings.Builder
		for _, n := range set.Nodes() {
			name := n.Name().Local
			switch n.Kind() {
			case document.DocumentNode:
				name = "#document"
			case document.NamespaceNode:
				continue
			case document.CommentNode:
				name = "#comment"
			case document.TextNode:
				name = "#text"
			default:
				if n.Prefix() != "" {
					name = n.Prefix() + ":" + name
				}
			}
			got.WriteString(name + ";")
		}
		if got.String() != want {
			t.Errorf("%d: got %q want %q", i, got.String(), want)
		}
	}
}

func TestEnvelopedSignatureJAXP(t *testing.T) {
	lines := make([]string, 0, 2)
	for _, index := range []string{"1", "2"} {
		lines = append(lines, `<r xmlns:d="`+ds+`" target="`+index+`"><d:Signature ID="a"><a/></d:Signature><d:Signature ID="b"><b/></d:Signature></r>`)
	}
	for i, want := range signaturePeer(t, lines) {
		d := parse(t, lines[i])
		out, err := reference.Process(t.Context(), input(t, d), []reference.Transform{{Algorithm: reference.EnvelopedSignature}}, reference.Options{Signature: d.Root().Children()[i]})
		if err != nil {
			t.Fatal(err)
		}
		kids := parse(t, string(out.Bytes())).Root().Children()
		if len(kids) != 1 {
			t.Fatal(string(out.Bytes()))
		}
		id, _ := kids[0].Attribute(document.Name{Local: "ID"})
		if id != want || len(kids[0].Children()) != 1 || kids[0].Children()[0].Name().Local != want {
			t.Fatal(want, string(out.Bytes()))
		}
	}
}
