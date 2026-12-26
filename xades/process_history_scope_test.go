package xades_test

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"testing"
	"time"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/pki"
	"github.com/skarm/xmlsec/timestamp"
	"github.com/skarm/xmlsec/xades"
	"github.com/skarm/xmlsec/xmldsig"
)

func historicalProcesses(t *testing.T, chain testcert.Chain, tsa *timestamp.Verifier) xades.ValidationProcesses {
	t.Helper()
	processes := validationProcesses(t, chain)
	cfg := historicalCounterOptions(t, chain)
	zero := time.Duration(0)
	cfg.MissingTSAAccuracy = &zero
	cfg.RequireAllTimestamps = true
	cfg.TSA = tsa
	cfg.Baseline.Signature.IDAttribute = document.Name{Local: "ID"}
	processes.Historical = newHistoricalValidator(t, cfg)
	return processes
}

func scopeDigest(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func historyScope(t *testing.T) (testcert.Chain, []byte, []byte) {
	t.Helper()
	chain, archive, unprotected, tsa := historicalArchivePair(t)
	processes := historicalProcesses(t, chain, tsa)
	at := testcert.Now().Add(48 * time.Hour)
	protected := testcert.Now().Add(30 * time.Minute)
	source := scopeDigest(historicalArchiveToken(t, archive).DER())
	crl := historicalEmbeddedCRL(t, archive)
	for _, doc := range []*document.Document{archive, unprotected} {
		for _, mode := range []xades.ValidationProcess{xades.ProcessCurrent, xades.ProcessWithTime, xades.ProcessHistorical} {
			result, report, err := processes.Historical.ValidateProcess(t.Context(), mode, doc, xmldsig.Signatures(doc)[0], chain.Leaf.Raw, at, xades.ValidationEvidence{})
			if !report.VerificationTime().Equal(at) {
				t.Fatal(mode, "verification clock changed")
			}
			if mode != xades.ProcessHistorical {
				if err == nil || result != nil || report.Indication() == xades.Passed {
					t.Fatal(mode, "historical fallback", err)
				}
				for _, proof := range report.Proofs() {
					if proof.SourceSHA256 == source || proof.At.Before(at) && proof.Kind == "crl" {
						t.Fatal(mode, "unexpected proof extraction")
					}
				}
				continue
			}
			if doc == unprotected {
				if err == nil || result != nil || report.SubIndication() != "OUT_OF_BOUNDS_NO_POE" {
					t.Fatal("unprotected", err, report.SubIndication())
				}
				for _, proof := range report.Proofs() {
					if proof.SourceSHA256 == source || proof.At.Before(at) && proof.Kind == "crl" {
						t.Fatal("unprotected status acquired historical proof")
					}
				}
				continue
			}
			if err != nil || result == nil || result.CurrentSignerTrust() != nil {
				t.Fatal(mode, err)
			}
			if result.PastTimestampTrust(-1) != nil || result.PastTimestampTrust(len(report.Timestamps())) != nil {
				t.Fatal("invalid index returned trust")
			}
			for i, stamp := range report.Timestamps() {
				tsaPast := result.PastTimestampTrust(i)
				if stamp.Archive {
					if tsaPast != nil {
						t.Fatal("unexpected recovery of archive TSA")
					}
					continue
				}
				if tsaPast == nil || !tsaPast.ValidationTime().Equal(stamp.ValidationTime) || len(tsaPast.Evidence()) != 1 || !bytes.Equal(tsaPast.Evidence()[0].DER(), crl) || tsaPast.Evidence()[0].TargetCertificateSHA256() != scopeDigest(chain.TSA.Raw) {
					t.Fatal("wrong past TSA status or time")
				}
			}
			past := result.PastSignerTrust()
			if past == nil || !past.ValidationTime().Equal(at) || len(past.Evidence()) != 1 || !bytes.Equal(past.Evidence()[0].DER(), crl) || past.Evidence()[0].TargetCertificateSHA256() != scopeDigest(chain.Leaf.Raw) {
				t.Fatal("wrong past status or time")
			}
			want := map[string]string{scopeDigest(chain.Leaf.Raw): "certificate", scopeDigest(crl): "crl", scopeDigest(chain.TSA.Raw): "certificate", scopeDigest(mustSignatureValue(t, doc)): "signature"}
			for _, proof := range report.Proofs() {
				if proof.SourceSHA256 == source && proof.At.Equal(protected) && want[proof.ObjectSHA256] == proof.Kind {
					delete(want, proof.ObjectSHA256)
				}
			}
			if len(want) != 0 {
				t.Fatal("missing bound proofs", want)
			}
		}
	}
	return chain, mustXML(t, archive), mustXML(t, unprotected)
}

func TestHistoricalProcessBoundary(t *testing.T) { historyScope(t) }

func TestHistoricalProcessSliding(t *testing.T) {
	chain, archive, unprotected, tsa := historicalArchivePairWithArchiveKey(t, testcert.Key(t))
	processes := historicalProcesses(t, chain, tsa)
	at := testcert.Now().Add(90 * time.Minute)
	protected := testcert.Now().Add(30 * time.Minute)
	for _, delta := range []time.Duration{-time.Second, 0, time.Second} {
		revoked := protected.Add(delta)
		crl := datedCRL(t, chain, testcert.Now().Add(time.Hour), 2, x509.RevocationListEntry{SerialNumber: chain.TSA.SerialNumber, RevocationTime: revoked, ReasonCode: 1})
		proof := xades.ValidationEvidence{TSA: pki.Evidence{CRLs: [][]byte{crl}}}
		for _, doc := range []*document.Document{archive, unprotected} {
			for _, mode := range []xades.ValidationProcess{xades.ProcessCurrent, xades.ProcessWithTime, xades.ProcessHistorical} {
				result, report, err := processes.Historical.ValidateProcess(t.Context(), mode, doc, xmldsig.Signatures(doc)[0], chain.Leaf.Raw, at, proof)
				if !report.VerificationTime().Equal(at) {
					t.Fatal("changed selection")
				}
				if mode != xades.ProcessHistorical {
					if result != nil || err == nil {
						t.Fatal("unexpected fallback", mode, err)
					}
					for _, stamp := range report.Timestamps() {
						if stamp.Indication == xades.Passed && stamp.ValidationTime.Equal(revoked) {
							t.Fatal("unexpected slide")
						}
					}
					continue
				}
				if doc != archive || delta < 0 {
					if err == nil || result != nil {
						t.Fatal("missing or late proof", delta)
					}
					continue
				}
				if err != nil || result == nil {
					t.Fatal(err)
				}
				found := false
				for i, stamp := range report.Timestamps() {
					if !stamp.Archive {
						if past := result.PastTimestampTrust(i); past == nil || !past.ValidationTime().Equal(revoked) {
							t.Fatal("wrong TSA control time")
						}
						if stamp.Indication != xades.Passed || !stamp.ValidationTime.Equal(revoked) || !stamp.BestSignatureTime.Equal(protected) {
							t.Fatal("wrong bounds", stamp)
						}
						found = true
					}
				}
				if !found {
					t.Fatal("missing TSA proof")
				}
			}
		}
	}
}
