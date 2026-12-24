package xades_test

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"testing"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/xades"
)

func decodeCertificate(_ context.Context, encoding string, raw []byte) error {
	if encoding != xades.PKIDER && encoding != xades.PKIBER {
		return xades.ErrProfile
	}
	_, err := x509.ParseCertificate(raw)
	clear(raw)
	return err
}

func TestEncapsulatedPKI(t *testing.T) {
	c := testcert.New(t)
	for _, encoding := range []string{"", xades.PKIDER, xades.PKIBER} {
		p := xades.EncapsulatedPKI{ID: "Cert", Encoding: encoding, Raw: c.Leaf.Raw}
		d, err := p.Document(t.Context(), decodeCertificate)
		if err != nil {
			t.Fatal(err)
		}
		got, err := xades.DecodeEncapsulatedPKI(t.Context(), d.Root(), decodeCertificate)
		if err != nil || got.Encoding != encoding || got.ID != p.ID || !bytes.Equal(got.Raw, c.Leaf.Raw) {
			t.Fatal(encoding, err)
		}
	}
	for _, p := range []xades.EncapsulatedPKI{{Raw: testcert.CRL(t, c)}, {Raw: append(bytes.Clone(c.Leaf.Raw), 0)}, {ID: "1", Raw: c.Leaf.Raw}, {Encoding: "relative", Raw: c.Leaf.Raw}, {Raw: c.Leaf.Raw, Encoding: xades.PKIXER}, {Raw: c.Leaf.Raw, Encoding: xades.PKIPER}, {Raw: c.Leaf.Raw, Encoding: xades.PKICER}} {
		if _, err := p.Document(t.Context(), decodeCertificate); err == nil {
			t.Fatal("invalid encoding or certificate accepted")
		}
	}
	for _, body := range []string{` Encoding="">MAA=`, ` Id="">MAA=`, `>MAA=`, `>MAA=MAA=`, `>MAB=`, `><x/>`, ` other="x">MAA=`} {
		d, err := document.Parse(t.Context(), []byte(`<EncapsulatedPKIData xmlns="`+xades.Namespace+`"`+body+`</EncapsulatedPKIData>`), document.DefaultLimits())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := xades.DecodeEncapsulatedPKI(t.Context(), d.Root(), decodeCertificate); err == nil {
			t.Fatal(body)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	p := xades.EncapsulatedPKI{Raw: c.Leaf.Raw}
	if _, err := p.Document(ctx, func(context.Context, string, []byte) error { cancel(); return nil }); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}
