package xades_test

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/pki"
	"github.com/skarm/xmlsec/timestamp"
	"github.com/skarm/xmlsec/xades"
	"github.com/skarm/xmlsec/xmldsig"
)

// Keep the signature and the timestamp token fixed. Each issuer-signed
// SingleResponse concerns one certificate, unlike the shared CRL control.
func expiredOCSPVariants(t testing.TB, chain testcert.Chain, doc *document.Document, at time.Time, visit func(name, want string, raw, tsaStatus []byte)) {
	t.Helper()
	old := "<xades:CRLValues><xades:EncapsulatedCRLValue>" + base64.StdEncoding.EncodeToString(historicalEmbeddedCRL(t, doc)) + "</xades:EncapsulatedCRLValue></xades:CRLValues>"
	raw := string(mustXML(t, doc))
	if strings.Count(raw, old) != 2 || !chain.TSA.NotAfter.Equal(chain.Leaf.NotAfter) {
		t.Fatal("expected two CRLs and simultaneous expiry")
	}
	expiry := chain.TSA.NotAfter
	produced := at.Add(-time.Minute)
	for _, tc := range []struct {
		name         string
		this, cutoff time.Time
		want         string
	}{
		{"before", expiry.Add(-time.Second), time.Time{}, "OUT_OF_BOUNDS_NO_POE"},
		{"at", expiry, time.Time{}, "OUT_OF_BOUNDS_NO_POE"},
		{"after", expiry.Add(time.Second), expiry, "OUT_OF_BOUNDS_NOT_REVOKED"},
		{"after-absent", expiry.Add(time.Second), time.Time{}, "CERTIFICATE_CHAIN_GENERAL_FAILURE"},
		{"earlier", produced, expiry.Add(-time.Second), "OUT_OF_BOUNDS_NOT_REVOKED"},
		{"retained", produced, expiry, "OUT_OF_BOUNDS_NOT_REVOKED"},
		{"excluded", produced, expiry.Add(time.Second), "CERTIFICATE_CHAIN_GENERAL_FAILURE"},
		{"absent", produced, time.Time{}, "CERTIFICATE_CHAIN_GENERAL_FAILURE"},
	} {
		updated := raw
		var tsaStatus []byte
		for _, cert := range []*x509.Certificate{chain.TSA, chain.Leaf} {
			req, err := pki.CreateOCSPRequest(cert.Raw, chain.Root.Raw, crypto.SHA256, nil)
			if err != nil {
				t.Fatal(err)
			}
			value, err := pki.CreateOCSPResponse(t.Context(), req, cert.Raw, chain.Root.Raw, chain.Root.Raw, chain.RootKey, pki.OCSPResponseTemplate{Status: pki.OCSPGood, ProducedAt: produced, ThisUpdate: tc.this, NextUpdate: at.Add(time.Hour), ArchiveCutoff: tc.cutoff})
			if err != nil {
				t.Fatal(err)
			}
			if cert == chain.TSA {
				tsaStatus = value
			}
			updated = strings.Replace(updated, old, "<xades:OCSPValues><xades:EncapsulatedOCSPValue>"+base64.StdEncoding.EncodeToString(value)+"</xades:EncapsulatedOCSPValue></xades:OCSPValues>", 1)
		}
		visit(tc.name, tc.want, []byte(updated), tsaStatus)
	}
}

func TestHistoricalExpiredOCSP(t *testing.T) {
	chain, _, doc, _ := historicalArchivePair(t)
	at := testcert.Now().Add(48 * time.Hour)
	trust := pki.Config{Roots: [][]byte{chain.Root.Raw}, Revocation: pki.RequireOCSP}
	tsa, err := timestamp.NewVerifier(timestamp.Config{PKI: trust, AllowedPolicies: []asn1.ObjectIdentifier{tsaPolicy()}})
	if err != nil {
		t.Fatal(err)
	}
	zero := time.Duration(0)
	cfg := xades.HistoricalConfig{SignerPKI: pki.HistoricalConfig{PKI: trust}, TSA: tsa, MissingTSAAccuracy: &zero, RequireAllTimestamps: true, Baseline: xades.BaselineVerifyOptions{Signature: xmldsig.SignatureOptions{IDAttribute: document.Name{Local: "ID"}}}}
	v := newHistoricalValidator(t, cfg)
	expiredOCSPVariants(t, chain, doc, at, func(name, want string, raw, tsaStatus []byte) {
		t.Run(name, func(t *testing.T) {
			input := baselineDocument(t, string(raw))
			result, report, err := v.Validate(t.Context(), input, xmldsig.Signatures(input)[0], chain.Leaf.Raw, at, xades.ValidationEvidence{})
			checkTSAIssuerAssurance(t, cfg, chain, input, at, report)
			a := report.TimestampCertificateAssessment(0)
			if err == nil || result != nil || report.Indication() != xades.Indeterminate || report.SubIndication() != want || a.SubIndication != want || !a.At.Equal(at) || !report.SignerCertificateAssessment().At.IsZero() {
				t.Fatal("unexpected expired OCSP decision", report.SubIndication(), a.SubIndication, err)
			}
			if want == "CERTIFICATE_CHAIN_GENERAL_FAILURE" {
				if len(a.Evidence) != 0 || a.StaleEvidence != nil {
					t.Fatal("unretained OCSP entered freshness")
				}
			} else if len(a.Evidence) != 1 || !bytes.Equal(a.Evidence[0].DER(), tsaStatus) {
				t.Fatal("wrong TSA status")
			}
		})
	})
}
