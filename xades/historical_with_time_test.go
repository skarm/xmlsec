package xades_test

import (
	"crypto/sha256"
	"crypto/x509"
	"fmt"
	"testing"
	"time"

	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/pki"
	"github.com/skarm/xmlsec/xades"
	"github.com/skarm/xmlsec/xmldsig"
)

func checkNamedTime(t *testing.T, c testcert.Chain) map[string][]byte {
	t.Helper()
	now := testcert.Now()
	proof := now.Add(-10 * time.Minute)
	doc := timedPastDocument(t, c, proof, nil)
	cfg := historicalCounterOptions(t, c)
	zero := time.Duration(0)
	cfg.MissingTSAAccuracy = &zero
	cfg.RequireAllTimestamps = true
	cfg.Baseline.Signature.VerifyLocalDigestsFirst = true
	validator, err := xades.NewHistoricalPolicies(newHistoricalValidator(t, cfg), nil, false)
	if err != nil {
		t.Fatal(err)
	}
	crl := datedCRL(t, c, proof, 1)
	tsa := timeOptions(t, c).Evidence
	files := map[string][]byte{"leaf.der": c.Leaf.Raw, "root.der": c.Root.Raw, "tsa.der": c.TSA.Raw, "time.xml": mustXML(t, doc), "old.crl": crl, "tsa.crl": tsa.CRLs[0]}
	for _, tc := range []struct {
		label  string
		reason int
		offset time.Duration
		sub    string
	}{
		{"after", 1, time.Second, "REVOKED_NO_POE"},
		{"equal", 1, 0, "REVOKED_NO_POE"},
		{"before", 1, -time.Second, "REVOKED_NO_POE"},
		{"hold-after", 6, time.Second, "TRY_LATER"},
		{"hold-equal", 6, 0, "TRY_LATER"},
	} {
		later := datedCRL(t, c, now, 2, x509.RevocationListEntry{SerialNumber: c.Leaf.SerialNumber, RevocationTime: proof.Add(tc.offset), ReasonCode: tc.reason})
		files[tc.label+".crl"] = later
		evidence := xades.ValidationEvidence{Signer: pki.Evidence{CRLs: [][]byte{crl, later}}, TSA: tsa}
		for _, mode := range []xades.ValidationProcess{xades.ProcessCurrent, xades.ProcessWithTime} {
			result, report, err := validator.ValidateProcess(t.Context(), "direct-crl", mode, doc, xmldsig.Signatures(doc)[0], c.Leaf.Raw, now, evidence)
			initial := report.Historical.SignerCertificateAssessment()
			if mode == xades.ProcessWithTime {
				initial = report.Historical.InitialCertificateAssessment()
			}
			if initial.SubIndication != tc.sub || !initial.At.Equal(now) || len(initial.Evidence) != 1 || !initial.Evidence[0].RevokedAt().Equal(proof.Add(tc.offset)) {
				t.Fatal(tc.label, mode, err, initial)
			}
			if mode == xades.ProcessWithTime && tc.offset > 0 {
				if err != nil || result == nil || !report.Presentation().SignerTime.Equal(proof) || report.TotalIndication() != "TOTAL-PASSED" {
					t.Fatal(tc.label, mode, err, report.SubIndication)
				}
			} else if err == nil || result != nil || report.TotalIndication() != "INDETERMINATE" || report.SubIndication != tc.sub {
				t.Fatal(tc.label, mode, err, report.SubIndication)
			}
		}
	}
	return files
}

func TestHistoricalNamedWithTime(t *testing.T) {
	t.Parallel()
	checkNamedTime(t, testcert.New(t))
}

func TestHistoricalNamedRetention(t *testing.T) {
	t.Parallel()
	c := expiredChain(t)
	now := testcert.Now()
	proof := now.Add(-2 * time.Hour)
	doc := timedPastDocument(t, c, proof, nil)
	cfg := historicalCounterOptions(t, c)
	zero := time.Duration(0)
	cfg.MissingTSAAccuracy = &zero
	cfg.RequireAllTimestamps = true
	cfg.Baseline.Signature.VerifyLocalDigestsFirst = true
	validator, err := xades.NewHistoricalPolicies(newHistoricalValidator(t, cfg), nil, false)
	if err != nil {
		t.Fatal(err)
	}
	crl := datedCRL(t, c, proof, 1)
	for _, cutoff := range []time.Time{{}, c.Leaf.NotAfter, c.Leaf.NotAfter.Add(time.Second)} {
		evidence := xades.ValidationEvidence{Signer: pki.Evidence{CRLs: [][]byte{crl, retainedCRL(t, c, cutoff)}}, TSA: timeOptions(t, c).Evidence}
		result, report, err := validator.ValidateProcess(t.Context(), "retained-crl", xades.ProcessWithTime, doc, xmldsig.Signatures(doc)[0], c.Leaf.Raw, now, evidence)
		initial := report.Historical.InitialCertificateAssessment()
		if cutoff.Equal(c.Leaf.NotAfter) {
			if result == nil || err != nil || initial.SubIndication != "OUT_OF_BOUNDS_NOT_REVOKED" || !report.Presentation().SignerTime.Equal(proof) {
				t.Fatal(cutoff, err, initial.SubIndication, report.SubIndication)
			}
		} else if result != nil || err == nil || report.SubIndication != "OUT_OF_BOUNDS_NO_POE" {
			t.Fatal(cutoff, err, report.SubIndication)
		}
	}
}

func TestHistoricalNamedStatusBoundaries(t *testing.T) {
	t.Parallel()
	c := testcert.New(t)
	now := testcert.Now()
	proof := now.Add(-10 * time.Second)
	doc := timedPastDocument(t, c, proof, nil)
	cfg := historicalCounterOptions(t, c)
	zero := time.Duration(0)
	cfg.MissingTSAAccuracy = &zero
	cfg.RequireAllTimestamps = true
	cfg.Baseline.Signature.VerifyLocalDigestsFirst = true
	material := timeOptions(t, c).Evidence
	for _, tc := range []struct {
		limit  time.Duration
		sunset bool
		crypto bool
		sub    string
	}{
		{time.Minute, false, false, ""},
		{50 * time.Second, false, false, "TRY_LATER"},
		{time.Hour, true, false, "NO_CERTIFICATE_CHAIN_FOUND_NO_POE"},
		{time.Hour, false, true, "CRYPTO_CONSTRAINTS_FAILURE_NO_POE"},
	} {
		local := cfg
		local.SignerPKI.RevocationFreshness = &tc.limit
		if tc.sunset {
			local.SignerPKI.TrustAnchorSunsets = map[string]time.Time{fmt.Sprintf("%x", sha256.Sum256(c.Root.Raw)): now}
		}
		if tc.crypto {
			local.SignerPKI.CryptoConstraints = []pki.CryptoConstraint{{SignatureAlgorithm: c.Leaf.SignatureAlgorithm, ReliableUntil: now}}
		}
		policy, err := xades.NewHistoricalPolicies(newHistoricalValidator(t, local), nil, false)
		if err != nil {
			t.Fatal(err)
		}
		result, report, err := policy.ValidateProcess(t.Context(), "cutoffs", xades.ProcessWithTime, doc, xmldsig.Signatures(doc)[0], c.Leaf.Raw, now, xades.ValidationEvidence{Signer: material, TSA: material})
		if (result == nil) != (tc.sub != "") || (err != nil) != (tc.sub != "") || report.SubIndication != tc.sub {
			t.Fatal(tc, err, report.SubIndication)
		}
		if result != nil && (report.Historical.InitialCertificateAssessment().SubIndication != "TRY_LATER" || !report.Presentation().SignerTime.Equal(proof)) {
			t.Fatal(tc, "missing freshness recovery")
		}
	}
}
