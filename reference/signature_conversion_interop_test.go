//go:build interop

package reference_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"os/exec"
	"testing"
	"unicode/utf16"

	"github.com/skarm/xmlsec/c14n"
	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/reference"
)

func peerCanonical(t *testing.T, data []byte) []byte {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "xmllint", "--nonet", "--c14n", "-")
	cmd.Stdin = bytes.NewReader(data)
	b, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestSignatureOctetsLibXML(t *testing.T) {
	const src = "<r b='x\ty' a='é'>&amp;\r\n<![CDATA[<]]><?x y?><!--c--></r>"
	wide := []byte{0xff, 0xfe}
	for _, u := range utf16.Encode([]rune(src)) {
		wide = binary.LittleEndian.AppendUint16(wide, u)
	}
	for _, data := range [][]byte{[]byte(src), wide} {
		out := process(t, reference.Octets(data), []reference.Transform{{Algorithm: c14n.Canonical10WithComments}}, reference.Options{})
		if !bytes.Equal(peerCanonical(t, data), out.Bytes()) {
			t.Fatal(string(out.Bytes()))
		}
	}
}

func TestDecryptionXMLLibXML(t *testing.T) {
	const start = `<r xmlns:xenc="` + namespaceXEnc + `" xmlns:p="urn:p">`
	const except = `<xenc:EncryptedData Id="skip"/>`
	const active = `<xenc:EncryptedData Id="part" Type="` + namespaceXEnc + `Element"/>`
	const replacement = `<p:z b="2" a="1">é&amp;</p:z>`
	opt := decryptionOptions(reference.DecryptionProcessorFunc(func(_ context.Context, selected document.Element, _ int) ([]byte, error) {
		if decryptionID(selected) != "part" {
			t.Fatal("unexpected decryption target")
		}
		return []byte(replacement), nil
	}))
	result := process(t, reference.Octets([]byte(start+active+except+"</r>")), []reference.Transform{{Algorithm: reference.DecryptXML, ExceptURIs: []string{"#skip"}}}, opt)
	if !bytes.Equal(result.Bytes(), peerCanonical(t, []byte(start+replacement+except+"</r>"))) {
		t.Fatal(string(result.Bytes()))
	}
}

func TestSignatureInternalDTDLibXML(t *testing.T) {
	cmd := exec.CommandContext(t.Context(), "xmllint", "--nonet", "--noent", "--dtdattr", "--c14n", "-")
	cmd.Stdin = bytes.NewReader([]byte(dtdOctets))
	expected, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	opts := reference.DefaultOptions()
	opts.AllowXMLDTD = true
	got := process(t, reference.Octets([]byte(dtdOctets)), []reference.Transform{{Algorithm: c14n.Canonical10}}, opts)
	if !bytes.Equal(got.Bytes(), expected) {
		t.Fatalf("got %q, want %q", got.Bytes(), expected)
	}
}
