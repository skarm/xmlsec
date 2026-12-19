package cms_test

import (
	"bytes"
	"encoding/asn1"
	"testing"

	"github.com/skarm/xmlsec/cms"
	"github.com/skarm/xmlsec/internal/der"
	"github.com/skarm/xmlsec/internal/testutil/testcert"
)

func TestCMSBagChoices(t *testing.T) {
	c := testcert.New(t)
	raw, err := cms.Sign(t.Context(), []byte("content"), []cms.Signer{{Key: c.LeafKey, CertificateDER: c.Leaf.Raw}}, cms.SignOptions{})
	if err != nil {
		t.Fatal(err)
	}
	ci, f := cmsEnvelopeFields(t, raw)
	envelope := func(version int, choice, rev []byte) []byte {
		var extra []byte
		if rev != nil {
			extra = der.Ctx(1, rev)
		}
		return der.Seq(ci[0].FullBytes, der.Ctx(0, der.Seq(der.Int(version), f[1].FullBytes, f[2].FullBytes, der.Ctx(0, c.Leaf.Raw, choice), extra, f[len(f)-1].FullBytes)))
	}
	oid := der.OID(asn1.ObjectIdentifier{1, 2, 3})
	alg := der.Seq(oid)
	sig := der.Wrap(0, asn1.TagBitString, false, []byte{0, 1})
	names := der.Seq(der.Ctx(4, c.Leaf.RawIssuer))
	date, _ := asn1.MarshalWithParams(testcert.Now(), "generalized")
	attrs := der.Seq(der.Seq(oid, der.Set(der.Int(1))))
	tail := bytes.Join([][]byte{names, alg, der.Int(1), der.Seq(date, date), attrs}, nil)
	v1 := der.Ctx(1, der.Seq(der.Ctx(1, names), tail), alg, sig)
	v2 := der.Ctx(2, der.Seq(der.Int(1), der.Seq(der.Ctx(1, der.Ctx(4, c.Leaf.RawIssuer))), tail), alg, sig)
	extended := der.Ctx(0, der.Seq(der.Int(0), c.Leaf.Raw, der.Set()), alg, sig)
	other := der.Ctx(3, oid, der.Int(1))
	crl := testcert.CRL(t, c)
	for _, tc := range []struct {
		version, tag int
		choice, rev  []byte
	}{{1, 0, extended, crl}, {3, 1, v1, crl}, {4, 2, v2, crl}, {5, 3, other, der.Ctx(1, oid, der.Int(1))}} {
		encoded, err := cms.Sign(t.Context(), []byte("content"), []cms.Signer{{Key: c.LeafKey, CertificateDER: c.Leaf.Raw}}, cms.SignOptions{CertificateChoicesDER: [][]byte{tc.choice}, RevocationChoicesDER: [][]byte{tc.rev}})
		if err != nil {
			t.Fatal(err)
		}
		msg, err := cms.Parse(t.Context(), encoded, cms.Limits{})
		if err != nil {
			t.Fatal(tc.tag, err)
		}
		if msg.ExtraCertificates()[0].Tag != tc.tag || !bytes.Equal(msg.RevocationChoices()[0].DER, tc.rev) {
			t.Fatal("incorrect bag")
		}
		msg.ExtraCertificates()[0].DER[0] ^= 1
		if !bytes.Equal(msg.ExtraCertificates()[0].DER, tc.choice) {
			t.Fatal("mutable choice")
		}
		if _, err := msg.Verify(t.Context(), [][]byte{c.Leaf.Raw}, cms.VerifyOptions{ExpectedContentType: cms.DataOID()}); err != nil {
			t.Fatal(err)
		}
		if _, err := cms.Parse(t.Context(), envelope(tc.version+1, tc.choice, tc.rev), cms.Limits{}); err == nil {
			t.Fatal("wrong version")
		}
	}
	for _, bad := range [][]byte{envelope(3, der.Ctx(1, der.Seq(der.Int(0), tail), alg, sig), nil), envelope(5, other, der.Ctx(1, oid)), envelope(1, extended, der.Seq())} {
		if _, err := cms.Parse(t.Context(), bad, cms.Limits{}); err == nil {
			t.Fatal("malformed choice accepted")
		}
	}
}
