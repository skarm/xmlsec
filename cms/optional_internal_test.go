package cms

import (
	"bytes"
	"encoding/asn1"
	"testing"

	"github.com/skarm/xmlsec/internal/der"
)

func TestCMSUnprotectedMetadata(t *testing.T) {
	one := cmsRecipientTestKey(t, 1)
	recipients := []KeyTransportRecipient{{CertificateDER: one.CertificateDER}}
	key := make([]byte, 32)
	msg := []byte("external metadata")
	attr := Attribute{OID: asn1.ObjectIdentifier{1, 2, 3}, ValuesDER: [][]byte{der.Int(1)}}
	options := EncryptionOptions{UnprotectedAttributes: []Attribute{attr}}
	out, err := Encrypt(t.Context(), msg, key, options)
	if err != nil {
		t.Fatal(err)
	}
	enc, err := ParseEncryptedData(t.Context(), out.DER, Limits{})
	if err != nil || !enc.UnprotectedAttributes()[0].OID.Equal(attr.OID) {
		t.Fatal(err)
	}
	cleartext, err := enc.DecryptUnauthenticated(t.Context(), key, nil)
	if err != nil || !bytes.Equal(cleartext, msg) {
		t.Fatal(err)
	}
	for _, originator := range [][]byte{der.Ctx(0, der.Ctx(0, one.CertificateDER)), der.Ctx(0, der.Ctx(1, der.Ctx(1, der.OID(attr.OID), der.Int(1))))} {
		options.OriginatorInfoDER = originator
		out, err = Envelop(t.Context(), msg, recipients, options)
		if err != nil {
			t.Fatal(err)
		}
		env, err := ParseEnvelopedData(t.Context(), out.DER, Limits{})
		if err != nil || !bytes.Equal(env.OriginatorInfoDER(), originator) || !env.UnprotectedAttributes()[0].OID.Equal(attr.OID) {
			t.Fatal(err)
		}
		plain, err := env.DecryptUnauthenticated(t.Context(), one, nil)
		if err != nil || !bytes.Equal(plain, msg) {
			t.Fatal(err)
		}
		raw, err := Authenticate(t.Context(), msg, recipients, AuthenticateOptions{OriginatorInfoDER: originator})
		if err != nil {
			t.Fatal(err)
		}
		auth, err := ParseAuthenticatedData(t.Context(), raw, Limits{})
		if err != nil || !bytes.Equal(auth.OriginatorInfoDER(), originator) {
			t.Fatal(err)
		}
		verified, err := auth.Verify(t.Context(), one, AuthenticatedVerifyOptions{})
		if err != nil || !bytes.Equal(verified.Content(), msg) {
			t.Fatal(err)
		}
	}
	for _, oid := range []asn1.ObjectIdentifier{oidAlgorithmProtect(), oidSigningCertificateV2(), oidMessageDigest(), oidCountersignature()} {
		options.UnprotectedAttributes[0].OID = oid
		if _, err := Envelop(t.Context(), msg, recipients, options); err == nil {
			t.Fatal("protected OID outside protection", oid)
		}
	}
	if _, err := Authenticate(t.Context(), msg, recipients, AuthenticateOptions{OriginatorInfoDER: der.Ctx(0, der.Int(1))}); err == nil {
		t.Fatal("bad originator")
	}
}
