//go:build interop

package interop_test

import (
	"bytes"
	"context"
	"crypto/fips140"
	"encoding/base64"
	"encoding/hex"
	"io"
	"path/filepath"
	"strings"
	"testing"

	"github.com/skarm/xmlsec/c14n"
	"github.com/skarm/xmlsec/document"

	"github.com/skarm/xmlsec/internal/transformxml"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/reference"
	"github.com/skarm/xmlsec/transform"
	"github.com/skarm/xmlsec/xmlenc"
)

func TestCipherReferenceProgramsNative(t *testing.T) {
	selected(t, "portable")
	fixture := newInteropFixture(t)
	dir := t.TempDir()
	ctx := t.Context()
	key := bytes.Repeat([]byte{0x18}, 32)
	plaintext := []byte{0, 0x7f, 0x80, 0xff}
	symmetric := xmlenc.SymmetricOptions{Data: xmlenc.CipherOptions{MaxPlaintextBytes: len(plaintext)}}
	encrypted, err := xmlenc.EncryptBytesWithKey(ctx, plaintext, key, symmetric)
	if err != nil {
		t.Fatal(err)
	}

	const uri = "urn:interop:cipher-package"

	external, _, ciphertext, err := xmlenc.ExternalizeCiphertext(ctx, encrypted, encrypted.Root(), uri)
	if err != nil {
		t.Fatal(err)
	}

	encoded, err := external.XML(ctx)
	if err != nil {
		t.Fatal(err)
	}

	resource := `<package><unselected>ZmFrZQ==</unselected><cipher>` + base64.StdEncoding.EncodeToString(ciphertext) + `</cipher></package>`
	input := write(t, filepath.Join(dir, "package.xml"), []byte(resource))

	const xpath = `string(/package/cipher)`
	const sheet = `<xsl:stylesheet xmlns:xsl="http://www.w3.org/1999/XSL/Transform" version="1.0"><xsl:output method="text"/><xsl:template match="/"><xsl:value-of select="/package/cipher"/></xsl:template></xsl:stylesheet>`

	stylesheet := write(t, filepath.Join(dir, "extract.xsl"), []byte(sheet))
	for _, variant := range []struct {
		algorithm string
		parameter string
		tool      string
		args      []string
	}{
		{reference.XPath, `<ds:XPath>self::text() and parent::cipher</ds:XPath>`, "xmllint", []string{"--nonet", "--xpath", xpath, input}},
		{reference.XSLT, sheet, "xsltproc", []string{"--nonet", stylesheet, input}},
	} {
		t.Run(variant.tool, func(t *testing.T) {
			out, _ := command(t, fixture, true, nil, variant.tool, variant.args...)
			native, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(out)))
			if err != nil || !bytes.Equal(native, ciphertext) {
				t.Fatalf("native ciphertext = %x, %v; want %x", native, err, ciphertext)
			}

			const end = `"></xenc:CipherReference>`
			const ds = ` xmlns:ds="` + xmlenc.SignatureNamespace + `"`

			transforms := `<xenc:Transforms><ds:Transform` + ds + ` Algorithm="` + variant.algorithm + `">` + variant.parameter + `</ds:Transform>` +
				`<ds:Transform` + ds + ` Algorithm="` + reference.Base64 + `"/></xenc:Transforms>`
			wire := strings.Replace(string(encoded), uri+end, uri+`">`+transforms+`</xenc:CipherReference>`, 1)
			doc := xmlDoc(t, []byte(wire))
			treeDoc, node := tree.Unwrap(doc.Root().Children()[1].Children()[0].Children()[0].Children()[0])
			program, err := transformxml.ParseProgram(ctx, node, treeDoc)
			if err != nil {
				t.Fatal(err)
			}

			engine, err := transform.NewEngine(transform.Config{AllowedPrograms: []reference.Transform{program}})
			if err != nil {
				t.Fatal(err)
			}

			got, err := xmlenc.DecryptBytesWithKey(ctx, doc, key, symmetric, xmlenc.DecryptOptions{
				External: &xmlenc.ExternalCipherReference{URI: uri, Resolver: xmlenc.CipherResolverFunc(func(context.Context, string) (io.ReadCloser, error) {
					return io.NopCloser(strings.NewReader(resource)), nil
				})},
				CipherProcessing: &xmlenc.CipherReferenceProcessing{AllowedTransforms: []string{variant.algorithm, reference.Base64}, Extension: engine},
			})
			if err != nil || !bytes.Equal(got, plaintext) {
				t.Fatalf("Go decrypt = %x, %v; want %x", got, err, plaintext)
			}
		})
	}
}

func TestCanonicalCipherReferenceNative(t *testing.T) {
	selected(t, "portable")
	fixture := newInteropFixture(t)
	if fips140.Enabled() {
		t.Skip("CBC interop fixture")
	}
	secret := bytes.Repeat([]byte{0x0e}, 16)
	source := "<b z='z' xml:id='c' a='a'>AAAAAAAAAAAAAAAAAA</b>"
	for _, alg := range []string{c14n.Canonical10, c14n.Canonical10WithComments, c14n.Canonical11, c14n.Canonical11WithComments, c14n.Exclusive, c14n.ExclusiveWithComments} {
		t.Run(alg, func(t *testing.T) {
			wire := `<xenc:EncryptedData xmlns:xenc="` + xmlenc.Namespace + `"><xenc:EncryptionMethod Algorithm="` + xmlenc.AES128CBC + `"/><xenc:CipherData><xenc:CipherReference URI="urn:cipher"><xenc:Transforms><ds:Transform xmlns:ds="` + xmlenc.SignatureNamespace + `" Algorithm="` + alg + `"/></xenc:Transforms></xenc:CipherReference></xenc:CipherData></xenc:EncryptedData>`
			mode := "--c14n"
			if strings.HasPrefix(alg, c14n.Canonical11) {
				mode = "--c14n11"
			}
			if strings.HasPrefix(alg, c14n.Exclusive) {
				mode = "--exc-c14n"
			}
			frame, _ := command(t, fixture, true, []byte(source), "xmllint", "--nonet", mode, "-")
			if len(frame) != 48 {
				t.Fatal(len(frame))
			}
			raw, _ := command(t, fixture, true, frame[16:], "openssl", "enc", "-d", "-aes-128-cbc", "-nopad", "-K", hex.EncodeToString(secret), "-iv", hex.EncodeToString(frame[:16]))
			if len(raw) != 32 || raw[31] != 1 {
				t.Fatal("unexpected padding")
			}
			want := raw[:31]
			d, err := document.Parse(t.Context(), []byte(wire), document.DefaultLimits())
			if err != nil {
				t.Fatal(err)
			}
			opt := xmlenc.DecryptOptions{External: &xmlenc.ExternalCipherReference{URI: "urn:cipher", Resolver: xmlenc.CipherResolverFunc(func(context.Context, string) (io.ReadCloser, error) {
				return io.NopCloser(strings.NewReader(source)), nil
			})}}
			sym := xmlenc.SymmetricOptions{Data: xmlenc.CipherOptions{DataAlgorithm: xmlenc.AES128CBC, AllowLegacy: true, MaxPlaintextBytes: 64}}
			decrypt := func() ([]byte, error) { return xmlenc.DecryptBytesWithKey(t.Context(), d, secret, sym, opt) }

			opt.CipherProcessing = &xmlenc.CipherReferenceProcessing{AllowedTransforms: []string{alg}}
			if got, e := decrypt(); e != nil || !bytes.Equal(got, want) {
				t.Fatal(alg, e, got)
			}
		})
	}
}
