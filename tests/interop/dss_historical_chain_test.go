//go:build interop

package interop_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/pki"
	"github.com/skarm/xmlsec/timestamp"
	"github.com/skarm/xmlsec/xades"
	"github.com/skarm/xmlsec/xmldsig"
)

// TestDSSHistoricalChainFreshness compares the exact same embedded evidence
// in both engines. In particular neither receives the additional later status
// used in the native-only exclusion test.
func TestDSSHistoricalChainFreshness(t *testing.T) {
	selected(t, "portable")
	dir := os.Getenv("XMLSEC_DSS_CHAIN_EXPORT")
	if dir == "" {
		t.Skip("export TestHistoricalChainFreshness fixtures and provision the chain root in DSS first")
	}
	jar := os.Getenv("XMLSEC_DSS_RUNTIME_JAR")
	base, err := dssLoopbackURL(os.Getenv("XMLSEC_DSS_URL"))
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Timeout: time.Minute, Transport: &http.Transport{Proxy: nil}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	t.Cleanup(client.CloseIdleConnections)
	dssCheckRuntime(t, client, base, jar, "6.5.1")
	root, _ := pem.Decode(dssReadFile(t, dir, "chain-root.pem", 1<<20))
	if root == nil || root.Type != "CERTIFICATE" {
		t.Fatal("missing chain root")
	}
	at := testcert.Now()
	for _, mode := range []pki.RevocationMode{pki.RequireCRL, pki.RequireOCSP} {
		kind := strings.TrimPrefix(string(mode), "require-")
		for _, scenario := range []string{"on-time", "late-archive", "late-signature"} {
			name := "chain-" + kind + "-" + scenario + ".xml"
			raw := dssReadFile(t, dir, name, 16<<20)
			for _, seconds := range []time.Duration{599, 600, 601, 1199, 1200, 1201} {
				limit := seconds * time.Second
				t.Run(name+"/"+limit.String(), func(t *testing.T) {
					policy := dssFreshnessPolicy(t, jar, limit)
					// The first signing-certificate limit has already been replaced.
					policy = bytes.Replace(policy, []byte(`<RevocationFreshness Level="IGNORE" Unit="DAYS" Value="0"`), fmt.Appendf(nil, `<RevocationFreshness Level="FAIL" Unit="SECONDS" Value="%d"`, seconds), 1)
					peer := dssPostValidation(t, client, base, dssValidationRequest{SignedDocument: dssRemoteDocument{Name: name, Bytes: raw}, ValidationTime: at, Policy: &dssRemoteDocument{Name: "chain.xml", Bytes: policy}})
					dssSaveReport(t, append([]byte(limit.String()), raw...), peer)
					var r dssReports
					if err := json.Unmarshal(peer, &r); err != nil {
						t.Fatal(err)
					}
					native := dssChainNative(t, raw, root.Bytes, mode, limit, false)
					retry := dssChainNative(t, raw, root.Bytes, mode, limit, true)
					if retry.Indication() != xades.Passed || !retry.ValidationTime().Equal(at) || !retry.BestSignatureTime().Equal(native.BestSignatureTime()) || retry.SignerCertificateAssessment().Path.FingerprintSHA256() != native.SignerCertificateAssessment().Path.FingerprintSHA256() {
						t.Fatal("freshness retry disagrees with DSS", retry.SubIndication())
					}
					dssCheckChain(t, native, retry, &r, limit, scenario, kind)
				})
			}
		}
	}
}

func dssChainNative(t *testing.T, raw, root []byte, mode pki.RevocationMode, limit time.Duration, retry bool) *xades.HistoricalReport {
	t.Helper()
	doc := xmlDoc(t, raw)
	sig := one(t, tree.Root(doc), ds, "Signature")
	keyInfo := one(t, sig, ds, "KeyInfo")
	leaf := decode64(t, text(one(t, one(t, keyInfo, ds, "X509Data"), ds, "X509Certificate")))
	trust := pki.Config{Roots: [][]byte{root}, Revocation: pki.RequireCRL}
	tsa, err := timestamp.NewVerifier(timestamp.Config{PKI: trust, AllowedPolicies: []asn1.ObjectIdentifier{{1, 2, 3, 4, 1}}})
	if err != nil {
		t.Fatal(err)
	}
	trust.Revocation = mode
	zero := time.Duration(0)
	v, err := xades.NewHistoricalValidator(xades.HistoricalConfig{RecheckSignerFreshness: retry, SignerPKI: pki.HistoricalConfig{PKI: trust, HistoricalOptions: pki.HistoricalOptions{RevocationFreshness: &limit}}, TSA: tsa, MissingTSAAccuracy: &zero, RequireAllTimestamps: true})
	if err != nil {
		t.Fatal(err)
	}
	result, report, err := v.Validate(t.Context(), doc, xmldsig.Signatures(doc)[0], leaf, testcert.Now(), xades.ValidationEvidence{})
	if report == nil || report.SignerCertificateAssessment().Path == nil || (result == nil) != (err != nil) {
		t.Fatal("invalid native result", err)
	}
	return report
}

func dssCheckChain(t *testing.T, native, retry *xades.HistoricalReport, r *dssReports, limit time.Duration, scenario, kind string) {
	t.Helper()
	at := testcert.Now()
	best := at.Add(-20 * time.Minute)
	if scenario == "late-signature" {
		best = best.Add(time.Second)
	}
	assessment := native.SignerCertificateAssessment()
	chain := assessment.Path.ChainDER()
	if len(chain) != 3 || !native.BestSignatureTime().Equal(best) {
		t.Fatal("native wrong chain or proof", native.BestSignatureTime(), native.SubIndication())
	}
	ids := make([]string, len(chain))
	for i, der := range chain {
		ids[i] = dssTokenID("C-", fmt.Sprintf("%x", sha256.Sum256(der)))
	}
	if err := r.check(at, dssExpectation{Indication: "TOTAL_PASSED", BestSignatureTime: best}, ids[2]); err != nil {
		t.Fatal(err)
	}
	summary := r.SimpleReport.Tokens[0].Signature
	if len(summary.CertificateChain.Certificates) != len(ids) || r.SimpleReport.ValidationPolicy.PolicyName != "xmlsec freshness "+limit.String() {
		t.Fatal("unexpected DSS policy or path")
	}
	for i, c := range summary.CertificateChain.Certificates {
		if c.ID != ids[i] {
			t.Fatal("wrong DSS certificate", i)
		}
	}
	dssCheckChainTimestamps(t, native, r, best, scenario)
	detail := r.DetailedReport.Tokens[0].Signature
	if detail.LongTerm.Conclusion.Indication != "PASSED" || detail.Archival.Conclusion.Indication != "PASSED" {
		t.Fatal("unexpected DSS LT or archive stage")
	}
	ind, sub := "PASSED", ""
	if limit <= 20*time.Minute {
		ind, sub = "INDETERMINATE", "TRY_LATER"
	}
	if assessment.SubIndication != sub || detail.Basic.Conclusion.Indication != ind || detail.Basic.Conclusion.SubIndication != sub {
		t.Fatal("initial freshness mismatch", assessment.SubIndication, detail.Basic.Conclusion)
	}
	sources := dssCheckChainSources(t, r, ids, strings.ToUpper(kind), limit)
	accepted := retry.SignerCertificateAssessment()
	if len(accepted.Evidence) != 2 || accepted.SubIndication != "" || (sub != "") != accepted.FreshnessAt.Equal(best) {
		t.Fatal("missing current status or wrong retry instant", accepted)
	}
	for _, fact := range accepted.Evidence {
		if sources[dssTokenID("C-", fact.TargetCertificateSHA256())] != dssTokenID("R-", fact.FingerprintSHA256()) {
			t.Fatal("different status after freshness retry")
		}
	}
	for _, fact := range assessment.Evidence {
		if sources[dssTokenID("C-", fact.TargetCertificateSHA256())] != dssTokenID("R-", fact.FingerprintSHA256()) {
			t.Fatal("different initial status")
		}
	}
	dssCheckChainSlides(t, native, limit, scenario, ids, sources)
}

func dssCheckChainTimestamps(t *testing.T, native *xades.HistoricalReport, r *dssReports, best time.Time, scenario string) {
	t.Helper()
	archive := testcert.Now().Add(-10 * time.Minute)
	if scenario == "late-archive" {
		archive = archive.Add(time.Second)
	}
	stamps := native.Timestamps()
	if len(stamps) != 2 || len(r.DiagnosticData.Timestamps) != 2 {
		t.Fatal("unexpected timestamp inventory")
	}
	for i, kind := range []string{"SIGNATURE_TIMESTAMP", "ARCHIVE_TIMESTAMP"} {
		stamp := stamps[i]
		if stamp.Archive != (i == 1) {
			stamp = stamps[1-i]
		}
		want := best
		if i == 1 {
			want = archive
		}
		found := 0
		for _, token := range r.DiagnosticData.Timestamps {
			if token.Type != kind {
				continue
			}
			found++
			if !token.ProductionTime.Equal(want) || !stamp.Generation.Equal(want) || stamp.Indication != xades.Passed || stamp.Archive != (i == 1) || !dssTrue(token.BasicSignature.Valid) || !dssTrue(token.BasicSignature.Intact) || token.DigestAlgoAndValue.DigestMethod != "SHA256" || hex.EncodeToString(token.DigestAlgoAndValue.DigestValue) != stamp.TokenSHA256 {
				t.Fatal("different timestamp", kind)
			}
		}
		if found != 1 {
			t.Fatal("missing or duplicate timestamp", kind)
		}
	}
}

func dssCheckChainSources(t *testing.T, r *dssReports, ids []string, kind string, limit time.Duration) map[string]string {
	t.Helper()
	sources := map[string]string{}
	for _, block := range r.DetailedReport.BasicBuildingBlocks {
		if block.ID != r.SimpleReport.Tokens[0].Signature.ID {
			continue
		}
		if !block.PCV.ControlTime.IsZero() || !block.VTS.ControlTime.IsZero() {
			t.Fatal("unexpected DSS past control time")
		}
		for i, age := range []time.Duration{20 * time.Minute, 10 * time.Minute} {
			want := "PASSED"
			sub, status := "", "OK"
			if limit <= age {
				want, sub, status = "INDETERMINATE", "TRY_LATER", "NOT OK"
			}
			for _, check := range block.XCV.SubXCV {
				if check.ID != ids[i] {
					continue
				}
				f := check.RFC
				if f.ID == "" || sources[check.ID] != "" || f.Conclusion.Indication != want || f.Conclusion.SubIndication != sub || len(f.Constraint) != 1 || f.Constraint[0].Name.Key != "BBB_RFC_IRIF" || f.Constraint[0].Status != status {
					t.Fatal("unexpected DSS freshness result", i, f)
				}
				for _, rev := range r.DiagnosticData.Revocation {
					if rev.ID != f.ID {
						continue
					}
					if sources[check.ID] != "" || rev.Type != kind || rev.Origin != "INPUT_DOCUMENT" || !rev.ThisUpdate.Equal(testcert.Now().Add(-age)) || rev.SigningCertificate.Certificate != ids[i+1] || !dssTrue(rev.BasicSignature.Valid) || !dssTrue(rev.BasicSignature.Intact) {
						t.Fatal("wrong DSS status source", i, rev)
					}
					sources[check.ID] = rev.ID
				}
			}
		}
	}
	if len(sources) != 2 {
		t.Fatal("missing DSS chain sources", sources)
	}
	return sources
}

func dssCheckChainSlides(t *testing.T, native *xades.HistoricalReport, limit time.Duration, scenario string, ids []string, sources map[string]string) {
	t.Helper()
	at := testcert.Now()
	var slides []xades.HistoricalStep
	for _, s := range native.Steps() {
		if s.Action == "freshness" {
			slides = append(slides, s)
		}
	}
	late := limit <= 10*time.Minute && scenario != "on-time"
	want := at
	var targets []int
	if limit <= 10*time.Minute {
		targets = append(targets, 1)
	}
	if limit <= 20*time.Minute && !(late && scenario == "late-archive") {
		targets = append(targets, 0)
	}
	if len(slides) != len(targets) {
		t.Fatal("unexpected slide count", slides)
	}
	for i, target := range targets {
		step := slides[i]
		end := at.Add(-20 * time.Minute)
		sub := ""
		if target == 1 {
			end = at.Add(-10 * time.Minute)
			if scenario == "late-archive" {
				sub = "NO_POE"
			}
		}
		if !step.Before.Equal(want) || !step.After.Equal(end) || step.SubIndication != sub || dssTokenID("C-", step.ObjectSHA256) != ids[target] || dssTokenID("R-", step.SourceSHA256) != sources[ids[target]] {
			t.Fatal("unexpected transition", step)
		}
		want = end
	}
	if late {
		if native.Indication() != xades.Indeterminate || native.SubIndication() != "TRY_LATER" || !native.ValidationTime().IsZero() {
			t.Fatal("missing late-proof difference")
		}
	} else if native.Indication() != xades.Passed || !native.ValidationTime().Equal(want) {
		t.Fatal("expected matching acceptance", native.SubIndication())
	}
	t.Logf("DSS TOTAL_PASSED, Go %s (%s), native slides %d", native.Indication(), native.SubIndication(), len(slides))
}
