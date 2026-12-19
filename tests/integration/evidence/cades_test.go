package evidence_test

import (
	"bytes"
	"crypto/x509"
	"testing"
	"time"

	"github.com/skarm/xmlsec/cms"
	"github.com/skarm/xmlsec/internal/testutil"
	"github.com/skarm/xmlsec/pki"
)

func TestOpenSSLCAdESProfile(t *testing.T) {
	leaf := testutil.PKIXProfileFile(t, "../../..", "leaf.der")
	c, err := x509.ParseCertificate(leaf)
	if err != nil {
		t.Fatal(err)
	}
	v, err := pki.NewVerifier(pki.Config{Roots: [][]byte{testutil.PKIXProfileFile(t, "../../..", "root.der")}})
	if err != nil {
		t.Fatal(err)
	}
	trust := cms.TrustOptions{Verifier: v, VerificationTime: c.NotBefore.Add(time.Hour)}
	for _, name := range []string{"sha256", "sha384", "sha512"} {
		t.Run(name, func(t *testing.T) {
			msg, err := cms.Parse(t.Context(), testutil.PKIXProfileFile(t, "../../..", name+".cms"), cms.Limits{})
			if err != nil {
				t.Fatal(err)
			}
			for _, changed := range []bool{false, true} {
				data := testutil.PKIXProfileFile(t, "../../..", "content.bin")
				if changed {
					data[0] ^= 1
				}
				result, err := msg.VerifyReaderWithTrust(t.Context(), bytes.NewReader(data), [][]byte{leaf}, cms.VerifyOptions{ExpectedContentType: cms.DataOID(), RequireCertificateBinding: true}, trust)
				if changed {
					if result != nil || err == nil {
						t.Fatal("modified content accepted")
					}
				} else if err != nil || !result.TrustChecked() || !result.Signers()[0].CertificateBound() {
					t.Fatal(err)
				}
			}
		})
	}
}
