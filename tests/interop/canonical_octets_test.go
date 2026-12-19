//go:build interop

package interop_test

import (
	"bytes"
	"encoding/base64"
	byteorder "encoding/binary"
	"path/filepath"
	"testing"
	"unicode/utf16"

	"github.com/skarm/xmlsec/c14n"
	"github.com/skarm/xmlsec/document"
)

func TestCanonicalOctetsLibXML(t *testing.T) {
	selected(t, "portable")
	fixture := newInteropFixture(t)
	inputs := append(make([][]byte, 0, 5), []byte("<!DOCTYPE r [<!ATTLIST r a NMTOKENS ' x   y '><!ENTITY name 'A&amp;B'>]><r>&name;</r>"), []byte("<?xml version='1.0' encoding='ISO-8859-1'?><r>caf\xe9</r>"), []byte("\xef\xbb\xbf<r z='2' a='1'>a\u0301</r>"))
	for _, order := range []byteorder.ByteOrder{byteorder.LittleEndian, byteorder.BigEndian} {
		var buf bytes.Buffer
		if err := byteorder.Write(&buf, order, utf16.Encode([]rune("\ufeff<r>é</r>"))); err != nil {
			t.Fatal(err)
		}
		inputs = append(inputs, buf.Bytes())
	}
	for _, tc := range []struct{ alg, flag string }{{c14n.Canonical10, "--c14n"}, {c14n.Canonical11, "--c14n11"}, {c14n.Exclusive, "--exc-c14n"}} {
		command(t, fixture, false, []byte("<r xmlns:p='relative'/>"), "xmllint", "--nonet", tc.flag, "-")
		for _, raw := range inputs {
			want, _ := command(t, fixture, true, raw, "xmllint", "--nonet", "--noent", "--dtdattr", tc.flag, "-")
			for _, in := range [][]byte{raw, want} {
				var b bytes.Buffer
				if err := c14n.WriteOctets(t.Context(), &b, bytes.NewReader(in), c14n.OctetOptions{Options: c14n.Options{Algorithm: tc.alg}}); err != nil || !bytes.Equal(b.Bytes(), want) {
					t.Fatalf("%s: %q vs %q: %v", tc.alg, b.Bytes(), want, err)
				}
			}
		}
	}
}

func TestCanonicalLegacyInputs(t *testing.T) {
	selected(t, "portable")
	fixture := newInteropFixture(t)
	legacy := bytes.Join([][]byte{[]byte("<r>a"), bytes.Repeat([]byte{0xec}, 64), []byte("</r>")}, nil)
	raw, _ := command(t, fixture, true, nil, "java", filepath.Join(fixture.root, "tests", "interop", "testdata", "CanonicalInputs.java"), base64.StdEncoding.EncodeToString(legacy))
	expected, base, ok := bytes.Cut(raw, []byte("\n"))
	if !ok || len(base) == 0 {
		t.Fatal("missing JDK reference")
	}
	d, err := document.Parse(t.Context(), []byte("<r xml:base='https://example.org/a b/' xml:id='root'><s xml:base='c d/../é f'/></r>"), document.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err = c14n.WriteElement(t.Context(), &out, d.Root().Children()[0], c14n.Options{Algorithm: c14n.Canonical11}); err != nil || out.String() != "<s xml:base=\""+string(base)+"\"></s>" {
		t.Fatal(out.String(), err)
	}
	for _, alg := range []string{c14n.Canonical10, c14n.Canonical11, c14n.Exclusive} {
		out.Reset()
		input := append([]byte("<?xml version='1.0' encoding='windows-1258'?>"), legacy...)
		if err := c14n.WriteOctets(t.Context(), &out, bytes.NewReader(input), c14n.OctetOptions{Options: c14n.Options{Algorithm: alg}}); err != nil || !bytes.Equal(out.Bytes(), expected) {
			t.Fatal(out.String(), err)
		}
	}
}
