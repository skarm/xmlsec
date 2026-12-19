package xmldsig_test

import (
	"crypto"
	"crypto/elliptic"
	"errors"
	"strings"
	"testing"

	"github.com/skarm/xmlsec/c14n"
	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/xmldsig"
)

type signatureCase struct {
	method, digest string
	key            crypto.Signer
}

func signatureCases(t *testing.T) []signatureCase {
	rsa := rsaKey(t)
	ec := coreEC(t)
	return []signatureCase{
		{xmldsig.RSASHA224, xmldsig.SHA224, rsa},
		{xmldsig.RSASHA256, xmldsig.SHA256, rsa},
		{xmldsig.RSASHA384, xmldsig.SHA384, rsa},
		{xmldsig.RSASHA512, xmldsig.SHA512, rsa},
		{xmldsig.RSAPSSSHA224, xmldsig.SHA224, rsa},
		{xmldsig.RSAPSSSHA256, xmldsig.SHA256, rsa},
		{xmldsig.RSAPSSSHA384, xmldsig.SHA384, rsa},
		{xmldsig.RSAPSSSHA512, xmldsig.SHA512, rsa},
		{xmldsig.RSAPSSSHA3Bits224, xmldsig.SHA3Bits224, rsa},
		{xmldsig.RSAPSSSHA3Bits256, xmldsig.SHA3Bits256, rsa},
		{xmldsig.RSAPSSSHA3Bits384, xmldsig.SHA3Bits384, rsa},
		{xmldsig.RSAPSSSHA3Bits512, xmldsig.SHA3Bits512, rsa},
		{xmldsig.ECDSASHA224, xmldsig.SHA224, ec},
		{xmldsig.ECDSASHA256, xmldsig.SHA256, ec},
		{xmldsig.ECDSASHA384, xmldsig.SHA384, ecKey(t, elliptic.P384())},
		{xmldsig.ECDSASHA512, xmldsig.SHA512, ecKey(t, elliptic.P521())},
		{xmldsig.ECDSASHA3Bits224, xmldsig.SHA3Bits224, ec},
		{xmldsig.ECDSASHA3Bits256, xmldsig.SHA3Bits256, ec},
		{xmldsig.ECDSASHA3Bits384, xmldsig.SHA3Bits384, ec},
		{xmldsig.ECDSASHA3Bits512, xmldsig.SHA3Bits512, ec},
		{xmldsig.HMACSHA224, xmldsig.SHA224, nil},
		{xmldsig.HMACSHA256, xmldsig.SHA256, nil},
		{xmldsig.HMACSHA384, xmldsig.SHA384, nil},
		{xmldsig.HMACSHA512, xmldsig.SHA512, nil},
	}
}

func (c signatureCase) options() xmldsig.SignatureOptions {
	p := xmldsig.DefaultPolicy()
	p.AllowedSignatureMethods = []string{c.method}
	p.AllowedDigestMethods = []string{c.digest}
	return xmldsig.SignatureOptions{Policy: p, ExpectedURIs: []string{dataReferenceURI}}
}

const signedObject = `<ds:Object Id="data" MimeType="application/xml" Encoding="urn:raw"><p:item xmlns:p="urn:item">original</p:item><?check original?></ds:Object>`

func (c signatureCase) build(t *testing.T) *document.Document {
	t.Helper()
	ref := strings.Replace(coreRef(dataReferenceURI, c14n.Exclusive), xmldsig.SHA256, c.digest, 1)
	d := coreParse(t, coreTemplate("s", c.method, c14n.Exclusive, ref, signedObject))
	if c.key != nil {
		return coreSign(t, d, c.key, c.options())
	}
	signed, err := xmldsig.SignHMACTemplate(t.Context(), d, d.Root(), testMACKey(), xmldsig.TemplateSignOptions{Validation: c.options()})
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

func (c signatureCase) verify(t *testing.T, d *document.Document, opt xmldsig.SignatureOptions) error {
	if c.key != nil {
		_, err := xmldsig.VerifySignature(t.Context(), d, d.Root(), c.key.Public(), opt)
		return err
	}
	_, err := xmldsig.VerifyHMACSignature(t.Context(), d, d.Root(), testMACKey(), opt)
	return err
}

func TestSignatureContracts(t *testing.T) {
	for _, c := range signatureCases(t) {
		t.Run(c.method, func(t *testing.T) {
			d := c.build(t)
			if err := c.verify(t, d, c.options()); err != nil {
				t.Fatal(err)
			}
			raw := coreXML(t, d)
			if err := c.verify(t, coreParse(t, alterSignature(t, raw)), c.options()); err == nil {
				t.Error("accepted modified signature")
			}
			wrapped := strings.Replace(raw, "<ds:SignatureValue>", "<ds:SignatureValue>\n ", 1)
			if err := c.verify(t, coreParse(t, wrapped), c.options()); err != nil {
				t.Fatal(err)
			}
			for _, part := range []string{"original", "<?check original?>", "application/xml", "urn:raw"} {
				changed := strings.Replace(raw, part, strings.ReplaceAll(part, "original", "changed"), 1)
				if changed == raw {
					changed = strings.Replace(raw, part, "modified", 1)
				}
				if err := c.verify(t, coreParse(t, changed), c.options()); !errors.Is(err, xmldsig.ErrDigest) {
					t.Errorf("%s: %v", part, err)
				}
			}
			if c.digest == xmldsig.SHA224 || strings.Contains(c.digest, "#sha3-") {
				opt := c.options()
				opt.Policy = xmldsig.ModernPolicy()
				if err := c.verify(t, d, opt); !errors.Is(err, xmldsig.ErrPolicy) {
					t.Errorf("default accepted %s: %v", c.method, err)
				}
			}
		})
	}
}

func alterSignature(t *testing.T, raw string) string {
	t.Helper()
	const marker = "<ds:SignatureValue>"
	before, after, ok := strings.Cut(raw, marker)
	if !ok || len(after) == 0 {
		t.Fatal("missing SignatureValue")
	}
	symbol := "A"
	if after[0] == 'A' {
		symbol = "B"
	}
	return before + marker + symbol + after[1:]
}

func invalidTemplates() []string {
	ref := coreRef(dataReferenceURI, c14n.Exclusive)
	raw := coreTemplate("s", xmldsig.RSASHA256, c14n.Exclusive, ref, signedObject)
	bad := make([]string, 0, 11)
	for _, p := range [][2]string{
		{"<ds:SignatureValue/>", ""},
		{"<ds:SignatureValue/>", "<ds:SignatureValue Bad='1'/>"},
		{ref, ""},
		{` Algorithm="` + c14n.Exclusive + `"`, ""},
		{` Algorithm="` + xmldsig.RSASHA256 + `"`, ""},
		{"<ds:DigestValue/>", ""},
		{`<ds:Transform Algorithm="` + c14n.Exclusive + `"/>`, ""},
		{"<ds:Transform Algorithm=\"" + c14n.Exclusive + "\"/>", "<ds:Transform/>"},
		{` Algorithm="` + xmldsig.SHA256 + `"`, ""},
		{"<ds:DigestValue/>", "<ds:DigestValue Bad='1'/>"},
		{"<ds:Object ", "<ds:Object Bad='1' "},
	} {
		bad = append(bad, strings.Replace(raw, p[0], p[1], 1))
	}
	return bad
}

func TestSignatureGrammar(t *testing.T) {
	c := signatureCase{xmldsig.RSASHA256, xmldsig.SHA256, rsaKey(t)}
	for i, s := range invalidTemplates() {
		d := coreParse(t, s)
		if _, err := xmldsig.SignTemplate(t.Context(), d, d.Root(), c.key, xmldsig.TemplateSignOptions{Validation: c.options()}); err == nil {
			t.Errorf("accepted case %d", i)
		}
	}
	raw := coreTemplate("s", c.method, c14n.Exclusive, coreRef(dataReferenceURI, c14n.Exclusive), signedObject)
	raw = strings.NewReplacer("xmlns:ds=", "xmlns:z=", "ds:", "z:").Replace(raw)
	d := coreSign(t, coreParse(t, raw), c.key, c.options())
	if err := c.verify(t, d, c.options()); err != nil {
		t.Fatal(err)
	}
}
