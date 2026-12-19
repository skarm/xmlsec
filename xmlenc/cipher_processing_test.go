package xmlenc_test

import (
	"bytes"
	"context"
	"crypto/fips140"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/skarm/xmlsec/c14n"
	"github.com/skarm/xmlsec/internal/transformxml"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/reference"
	"github.com/skarm/xmlsec/transform"
	"github.com/skarm/xmlsec/xmlenc"
)

func TestCipherReferenceApprovedPrograms(t *testing.T) {
	t.Parallel()

	const externalURI = "urn:authorized:cipher"
	const xpathParameter = `<ds:XPath>self::text() and parent::cipher</ds:XPath>`
	const filterParameter = `<xf:XPath xmlns:xf="http://www.w3.org/2002/06/xmldsig-filter2" Filter="intersect">/package/cipher | /r/package/cipher</xf:XPath>`
	const stylesheet = `<xsl:stylesheet xmlns:xsl="http://www.w3.org/1999/XSL/Transform" version="1.0"><xsl:output method="text"/><xsl:template match="/"><xsl:value-of select="/package/cipher"/></xsl:template></xsl:stylesheet>`
	secret := bytes.Repeat([]byte{0x31}, 32)
	content := []byte("transformed ciphertext package\x00")
	symmetric := xmlenc.SymmetricOptions{Data: xmlenc.CipherOptions{MaxPlaintextBytes: len(content)}}
	data, err := xmlenc.EncryptBytesWithKey(t.Context(), content, secret, symmetric)
	if err != nil {
		t.Fatal(err)
	}

	value := data.Root().Children()[1].Children()[0].Text()
	external, _, _, err := xmlenc.ExternalizeCiphertext(t.Context(), data, data.Root(), externalURI)
	if err != nil {
		t.Fatal(err)
	}

	encoded, err := external.XML(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	for _, test := range []struct {
		name      string
		algorithm string
		parameter string
	}{
		{name: "XPath", algorithm: reference.XPath, parameter: xpathParameter},
		{name: "XPath Filter 2", algorithm: reference.XPathFilter2, parameter: filterParameter},
		{name: "XSLT", algorithm: reference.XSLT, parameter: stylesheet},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			programXML := `<ds:Transform xmlns:ds="` + xmlenc.SignatureNamespace + `" Algorithm="` + test.algorithm + `">` + test.parameter + `</ds:Transform>`
			transforms := `<xenc:Transforms>` + programXML + `<ds:Transform xmlns:ds="` + xmlenc.SignatureNamespace + `" Algorithm="` + reference.Base64 + `"/></xenc:Transforms>`
			start := `<xenc:CipherReference URI="`
			end := `"></xenc:CipherReference>`
			wire := strings.Replace(string(encoded), start+externalURI+end, start+externalURI+`">`+transforms+`</xenc:CipherReference>`, 1)
			document := parse(t, []byte(wire))
			transformNode := document.Root().Children()[1].Children()[0].Children()[0].Children()[0]
			doc, node := tree.Unwrap(transformNode)
			program, err := transformxml.ParseProgram(t.Context(), node, doc)
			if err != nil {
				t.Fatal(err)
			}

			engine, err := transform.NewEngine(transform.Config{AllowedPrograms: []reference.Transform{program}})
			if err != nil {
				t.Fatal(err)
			}

			payload := `<package><unselected>ZmFrZQ==</unselected><cipher>` + value + `</cipher></package>`
			calls := 0
			options := xmlenc.DecryptOptions{
				External: &xmlenc.ExternalCipherReference{
					URI: externalURI,
					Resolver: xmlenc.CipherResolverFunc(func(_ context.Context, uri string) (io.ReadCloser, error) {
						calls++
						if uri != externalURI {
							t.Fatalf("wrong ciphertext URI: %s", uri)
						}

						return io.NopCloser(strings.NewReader(payload)), nil
					}),
				},
			}

			if out, err := xmlenc.DecryptBytesWithKey(t.Context(), document, secret, symmetric, options); err == nil || out != nil || calls != 0 {
				t.Fatalf("unconfigured transform = %x, %v; resolver calls %d", out, err, calls)
			}

			options.CipherProcessing = &xmlenc.CipherReferenceProcessing{
				AllowedTransforms: []string{test.algorithm, reference.Base64, c14n.Canonical10}, Extension: engine,
			}
			if got, err := xmlenc.DecryptBytesWithKey(t.Context(), document, secret, symmetric, options); err != nil || !bytes.Equal(got, content) || calls != 1 {
				t.Fatalf("external decrypt = %q, %v; resolver calls %d", got, err, calls)
			}

			other, err := transform.NewEngine(transform.Config{})
			if err != nil {
				t.Fatal(err)
			}

			config := *options.CipherProcessing
			config.Extension = other
			denied := options
			denied.CipherProcessing = &config
			if out, err := xmlenc.DecryptBytesWithKey(t.Context(), document, secret, symmetric, denied); out != nil || !errors.Is(err, xmlenc.ErrPolicy) || calls != 1 {
				t.Fatalf("unapproved transform = %x, %v; resolver calls %d", out, err, calls)
			}

			graph := xmlenc.KeyGraphOptions{
				Data:       symmetric.Data,
				Keys:       []xmlenc.KeyGraphKey{{Algorithm: xmlenc.AES256GCM, Secret: secret}},
				Decryption: options,
			}
			if got, err := xmlenc.DecryptBytesWithKeyGraph(t.Context(), document, document.Root(), graph); err != nil || !bytes.Equal(got, content) || calls != 2 {
				t.Fatalf("external graph decrypt = %q, %v; resolver calls %d", got, err, calls)
			}

			localWire := `<r>` + strings.Replace(payload, "<package>", `<package xml:id="cipher-resource">`, 1) +
				strings.Replace(wire, start+externalURI, start+"#cipher-resource", 1) + `</r>`
			local := parse(t, []byte(localWire))
			graph.Decryption.External = nil
			if got, err := xmlenc.DecryptBytesWithKeyGraph(t.Context(), local, local.Root().Children()[1], graph); err != nil || !bytes.Equal(got, content) || calls != 2 {
				t.Fatalf("local graph decrypt = %q, %v; resolver calls %d", got, err, calls)
			}

			if test.algorithm != reference.XSLT {
				// With the final Base64 stage removed, this chain needs implicit
				// canonicalization before any external ciphertext may be fetched.
				onlyNodes := parse(t, []byte(strings.Replace(wire, `<ds:Transform xmlns:ds="`+xmlenc.SignatureNamespace+`" Algorithm="`+reference.Base64+`"/>`, "", 1)))
				denied = options
				denied.CipherProcessing = &xmlenc.CipherReferenceProcessing{AllowedTransforms: []string{test.algorithm}, Extension: engine}
				if out, err := xmlenc.DecryptBytesWithKey(t.Context(), onlyNodes, secret, symmetric, denied); out != nil || !errors.Is(err, xmlenc.ErrPolicy) || calls != 2 {
					t.Fatalf("missing implicit canonicalization = %x, %v; resolver calls %d", out, err, calls)
				}

				graph.Decryption = denied
				if out, err := xmlenc.DecryptBytesWithKeyGraph(t.Context(), onlyNodes, onlyNodes.Root(), graph); out != nil || !errors.Is(err, xmlenc.ErrPolicy) || calls != 2 {
					t.Fatalf("graph missing implicit canonicalization = %x, %v; resolver calls %d", out, err, calls)
				}
			}

			// A resolved ciphertext document is still subject to the cipher's
			// authentication after transform processing.
			raw, err := base64.StdEncoding.DecodeString(value)
			if err != nil {
				t.Fatal(err)
			}

			raw[len(raw)-1] ^= 1
			payload = strings.Replace(payload, value, base64.StdEncoding.EncodeToString(raw), 1)
			if got, err := xmlenc.DecryptBytesWithKey(t.Context(), document, secret, symmetric, options); got != nil || !errors.Is(err, xmlenc.ErrDecrypt) {
				t.Fatalf("damaged resolved ciphertext = %q, %v", got, err)
			}
		})
	}
}

func TestCanonicalCipherReference(t *testing.T) {
	if fips140.Enabled() {
		t.Skip("CBC interop fixture")
	}
	secret := bytes.Repeat([]byte{0x0e}, 16)
	source := "<b z='z' xml:id='c' a='a'>AAAAAAAAAAAAAAAAAA</b>"
	want, err := hex.DecodeString("cea85e37d6cbce0572990f541088335ab8d6e8d01f385d6d19ad35c8d0fa0a")
	if err != nil {
		t.Fatal(err)
	}
	for _, alg := range []string{c14n.Canonical10, c14n.Canonical10WithComments, c14n.Canonical11, c14n.Canonical11WithComments, c14n.Exclusive, c14n.ExclusiveWithComments} {
		t.Run(alg, func(t *testing.T) {
			wire := `<xenc:EncryptedData xmlns:xenc="` + xmlenc.Namespace + `"><xenc:EncryptionMethod Algorithm="` + xmlenc.AES128CBC + `"/><xenc:CipherData><xenc:CipherReference URI="urn:cipher"><xenc:Transforms><ds:Transform xmlns:ds="` + xmlenc.SignatureNamespace + `" Algorithm="` + alg + `"/></xenc:Transforms></xenc:CipherReference></xenc:CipherData></xenc:EncryptedData>`
			d := parse(t, []byte(wire))
			payload := source
			opt := xmlenc.DecryptOptions{External: &xmlenc.ExternalCipherReference{URI: "urn:cipher", Resolver: xmlenc.CipherResolverFunc(func(context.Context, string) (io.ReadCloser, error) {
				return io.NopCloser(strings.NewReader(payload)), nil
			})}}
			sym := xmlenc.SymmetricOptions{Data: xmlenc.CipherOptions{DataAlgorithm: xmlenc.AES128CBC, AllowLegacy: true, MaxPlaintextBytes: 64}}
			decrypt := func() ([]byte, error) { return xmlenc.DecryptBytesWithKey(t.Context(), d, secret, sym, opt) }
			if got, e := decrypt(); got != nil || e == nil {
				t.Fatal("unapproved transform")
			}
			opt.CipherProcessing = &xmlenc.CipherReferenceProcessing{AllowedTransforms: []string{alg}}
			if got, e := decrypt(); e != nil || !bytes.Equal(got, want) {
				t.Fatal(alg, e, got)
			}
			// Retaining the extra comment makes the frame non-block-aligned.
			payload = strings.Replace(source, "</b>", "<!--a--></b>", 1)
			got, e := decrypt()
			if strings.HasSuffix(alg, "WithComments") {
				if e == nil || got != nil {
					t.Fatal("comment was discarded")
				}
			} else if e != nil || !bytes.Equal(got, want) {
				t.Fatal("comment was retained", e)
			}
			payload = source
			opt.External.MaxBytes = len(source) - 1
			if got, e := decrypt(); got != nil || e == nil {
				t.Fatal("source limit")
			}
		})
	}
}
