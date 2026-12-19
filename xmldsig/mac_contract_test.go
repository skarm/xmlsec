package xmldsig_test

import (
	"crypto/fips140"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"github.com/skarm/xmlsec/c14n"
	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/xmldsig"
)

func newOneTimeKey(t *testing.T, secret []byte) xmldsig.Poly1305Key {
	t.Helper()
	k, err := xmldsig.NewPoly1305Key(secret)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func polyDocument(t *testing.T) (*document.Document, []byte, xmldsig.SignatureOptions) {
	t.Helper()
	if fips140.Enabled() {
		t.Skip("Poly1305 unavailable in FIPS mode")
	}
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		t.Fatal(err)
	}
	k := newOneTimeKey(t, secret)
	duplicate := k
	c := signatureCase{xmldsig.Poly1305, xmldsig.SHA256, nil}
	d := coreParse(t, coreTemplate("s", c.method, c14n.Exclusive, coreRef(dataReferenceURI, c14n.Exclusive), signedObject))
	signed, err := k.SignTemplate(t.Context(), d, d.Root(), xmldsig.TemplateSignOptions{Validation: c.options()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := duplicate.SignTemplate(t.Context(), d, d.Root(), xmldsig.TemplateSignOptions{Validation: c.options()}); !errors.Is(err, xmldsig.ErrKey) {
		t.Fatal("key reused")
	}
	return signed, secret, c.options()
}

func TestOneTimeMAC(t *testing.T) {
	signed, secret, opt := polyDocument(t)
	if _, err := xmldsig.NewPoly1305Key(secret[1:]); !errors.Is(err, xmldsig.ErrKey) {
		t.Fatal("short key")
	}
	if _, err := newOneTimeKey(t, secret).VerifySignature(t.Context(), signed, signed.Root(), opt); err != nil {
		t.Fatal(err)
	}
	if _, err := xmldsig.VerifyHMACSignature(t.Context(), signed, signed.Root(), secret, opt); !errors.Is(err, xmldsig.ErrKey) {
		t.Fatal(err)
	}
	if _, err := newOneTimeKey(t, secret).VerifySignature(t.Context(), signed, signed.Root(), xmldsig.SignatureOptions{}); err == nil {
		t.Fatal("default policy")
	}
	damaged := coreParse(t, alterSignature(t, coreXML(t, signed)))
	k := newOneTimeKey(t, secret)
	if _, err := k.VerifySignature(t.Context(), damaged, damaged.Root(), opt); !errors.Is(err, xmldsig.ErrSignature) || !strings.Contains(err.Error(), "Poly1305") {
		t.Fatal(err)
	}
	if _, err := k.VerifySignature(t.Context(), signed, signed.Root(), opt); !errors.Is(err, xmldsig.ErrKey) {
		t.Fatal("reused failed key")
	}
}

func TestHMACRIPEMD(t *testing.T) {
	if fips140.Enabled() {
		t.Skip("RIPEMD unavailable in FIPS mode")
	}
	c := signatureCase{xmldsig.HMACRIPEMD160, xmldsig.RIPEMD160, nil}
	signed := c.build(t)
	if err := c.verify(t, signed, c.options()); err != nil {
		t.Fatal(err)
	}
	p := c.options().Policy
	p.AllowHMACTruncation = true
	for _, bits := range []int{0, 144} {
		value, err := xmldsig.ComputeHMAC(t.Context(), []byte("sample"), testMACKey(), c.method, bits, p)
		want := "4e74cd57c2b0652951e12b9a3cea142ff5ab61a1"
		if bits > 0 {
			want = want[:bits/4]
		}
		if err != nil || hex.EncodeToString(value) != want {
			t.Fatal(err, value)
		}
	}
	if _, err := xmldsig.ComputeHMAC(t.Context(), nil, testMACKey(), c.method, 96, p); err == nil {
		t.Fatal("short tag")
	}
	if c.verify(t, signed, xmldsig.SignatureOptions{}) == nil {
		t.Fatal("default accepted RIPEMD")
	}
}
