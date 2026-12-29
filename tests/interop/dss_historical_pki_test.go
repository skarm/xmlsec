//go:build interop

package interop_test

import (
	"archive/zip"
	"bytes"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/historicalproof"
	"github.com/skarm/xmlsec/internal/pkipast"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/pki"
	"github.com/skarm/xmlsec/timestamp"
	"github.com/skarm/xmlsec/xades"
	"github.com/skarm/xmlsec/xmldsig"
)

func dssNativeValidation(t *testing.T, dir string, raw []byte, at time.Time, anchor string) (*xades.HistoricalResult, *xades.HistoricalReport, error) {
	t.Helper()
	return dssNativeWithFreshness(t, dir, raw, at, anchor, nil)
}

func dssNativeWithFreshness(t *testing.T, dir string, raw []byte, at time.Time, anchor string, freshness *time.Duration) (*xades.HistoricalResult, *xades.HistoricalReport, error) {
	t.Helper()
	return dssNativeWithStatus(t, dir, raw, at, anchor, freshness, pki.RequireCRL, nil)
}

func dssNativeWithStatus(t *testing.T, dir string, raw []byte, at time.Time, anchor string, freshness *time.Duration, mode pki.RevocationMode, assurances map[[sha256.Size]byte][sha256.Size]byte) (*xades.HistoricalResult, *xades.HistoricalReport, error) {
	t.Helper()
	ca := os.Getenv("XMLSEC_DSS_CA_PEM")
	if ca == "" {
		ca = "root.pem"
	}
	root, _ := pem.Decode(dssReadFile(t, dir, ca, 1<<20))
	if root == nil || fmt.Sprintf("%x", sha256.Sum256(root.Bytes)) != anchor {
		t.Fatal("trust root differs")
	}
	doc := xmlDoc(t, raw)
	sig := one(t, tree.Root(doc), ds, "Signature")
	keyInfo := one(t, sig, ds, "KeyInfo")
	leaf := decode64(t, text(one(t, one(t, keyInfo, ds, "X509Data"), ds, "X509Certificate")))
	trust := pki.Config{Roots: [][]byte{root.Bytes}, Revocation: mode}
	tsa, err := timestamp.NewVerifier(timestamp.Config{PKI: trust, AllowedPolicies: []asn1.ObjectIdentifier{{1, 2, 3, 4, 1}}})
	if err != nil {
		t.Fatal(err)
	}
	zero := time.Duration(0)
	validator, err := xades.NewHistoricalValidator(xades.HistoricalConfig{TSAIssuerAssurances: assurances, SignerPKI: pki.HistoricalConfig{PKI: trust, HistoricalOptions: pki.HistoricalOptions{RevocationFreshness: freshness}}, TSA: tsa, MissingTSAAccuracy: &zero, RequireAllTimestamps: true, Baseline: xades.BaselineVerifyOptions{Signature: xmldsig.SignatureOptions{VerifyLocalDigestsFirst: true, IDAttribute: document.Name{Local: "ID"}}}})
	if err != nil {
		t.Fatal(err)
	}
	current, err := xades.NewValidator(xades.ValidatorConfig{SignerPKI: trust, TSA: tsa, MinimumLevel: xades.LevelBB})
	if err != nil {
		t.Fatal(err)
	}
	timed, err := xades.NewWithTimeValidator(xades.WithTimeConfig{SignerPKI: trust, TSA: tsa, AllowEmbeddedValidationData: true})
	if err != nil {
		t.Fatal(err)
	}
	configured := xades.ValidationProcesses{PolicyID: "offline-archive", Current: current, WithTime: timed, Historical: validator}
	selected, report, err := configured.ValidateIdentified(t.Context(), "", doc, xmldsig.Signatures(doc)[0], leaf, at, xades.ValidationEvidence{})
	view := report.Presentation()
	if view.PolicyID != "offline-archive" || !view.VerificationTime.Equal(at) || view.Report.Historical != report.Historical {
		t.Fatal("wrong presented validation context")
	}
	switch report.Indication {
	case xades.Passed:
		if len(view.SignerChainDER) != 2 || !bytes.Equal(view.SignerChainDER[1], root.Bytes) || len(view.SignerStatus) != 1 || view.Total != "TOTAL-PASSED" || !bytes.Equal(view.SignerDER, leaf) || len(view.References) == 0 || len(view.SignedAttributes) == 0 || len(view.UnsignedAttributes) == 0 || !view.SignerTime.Equal(report.Historical.ValidationTime()) {
			t.Fatal("missing archive presentation data")
		}
	case xades.Failed:
		if view.Total != "TOTAL-FAILED" || view.Failure == nil || len(view.SignerDER)+len(view.SignerChainDER)+len(view.SignerStatus) != 0 {
			t.Fatal("missing failure in presentation")
		}
	default:
		if view.Total != "INDETERMINATE" || view.Recovery == "" || len(view.SignerDER)+len(view.SignerChainDER)+len(view.SignerStatus) != 0 {
			t.Fatal("missing recovery in presentation")
		}
	}
	if report.Selected != xades.ProcessHistorical || report.Historical == nil || report.Historical.Indication() != report.Indication || report.SubIndication != report.Historical.SubIndication() {
		t.Fatal("unexpected process selection")
	}
	if err != nil {
		return nil, report.Historical, err
	}
	return selected.Historical, report.Historical, nil
}

func dssNativeHistory(t *testing.T, dir string, raw []byte, at time.Time, anchor string, success bool) (*xades.HistoricalResult, *xades.HistoricalReport) {
	t.Helper()
	result, report, err := dssNativeValidation(t, dir, raw, at, anchor)
	if success {
		if err != nil || result == nil || result.PastSignerTrust() == nil {
			t.Fatalf("native past trust: %v %v", err, report.SubIndication())
		}
	} else if err == nil || result != nil || report.SubIndication() != "OUT_OF_BOUNDS_NO_POE" {
		t.Fatal("native history without archive", err)
	}
	return result, report
}

// dssComparePKI compares only the pinned archive pair under DSS default
// policy. Other manifests can select different trust and time constraints.
func dssComparePKI(t *testing.T, dir string, input []byte, peer *dssReports, manifest dssHistoricalManifest, want dssExpectation) {
	t.Helper()
	success := want.Indication == "TOTAL_PASSED"
	result, native := dssNativeHistory(t, dir, input, manifest.ValidationTime, manifest.TrustAnchorSHA256, success)
	if !native.BestSignatureTime().Equal(want.BestSignatureTime) {
		t.Fatal("different best signature time")
	}
	if peer.SimpleReport.ValidationPolicy.PolicyName != "QES AES/QC AES TL based" {
		t.Fatal("wrong DSS policy")
	}
	stamps := native.Timestamps()
	if len(stamps) != len(peer.DiagnosticData.Timestamps) {
		t.Fatal("different token counts")
	}
	var oldID, oldCert, oldDigest string
	var oldTrust *pki.PastCertificateResult
	for i, stamp := range stamps {
		matches := 0
		for _, token := range peer.DiagnosticData.Timestamps {
			if token.DigestAlgoAndValue.DigestMethod != "SHA256" || hex.EncodeToString(token.DigestAlgoAndValue.DigestValue) != stamp.TokenSHA256 {
				continue
			}
			if !stamp.Generation.Equal(token.ProductionTime) || dssTokenID("C-", stamp.CertificateSHA256) != token.SigningCertificate.Certificate || stamp.Archive != (token.Type == "ARCHIVE_TIMESTAMP") {
				t.Fatal("timestamp binding differs")
			}
			if success {
				if len(token.DigestMatchers) != 1 {
					t.Fatal("missing timestamp imprint")
				}
				match := token.DigestMatchers[0]
				if match.Type != "MESSAGE_IMPRINT" || match.DigestMethod != "SHA256" || stamp.Indication != xades.Passed || stamp.ImprintHash != crypto.SHA256 || stamp.ImprintHex != hex.EncodeToString(match.DigestValue) {
					t.Fatal("DSS timestamp message imprint differs")
				}
			}
			if !stamp.Archive {
				oldID, oldCert, oldDigest = token.ID, token.SigningCertificate.Certificate, stamp.TokenSHA256
				if success {
					oldTrust = result.PastTimestampTrust(i)
					if oldTrust == nil || !oldTrust.ValidationTime().Equal(stamp.ValidationTime) {
						t.Fatal("missing or inconsistent past TSA decision")
					}
				}
			}
			matches++
		}
		if matches != 1 {
			t.Fatal("missing or duplicate timestamp digest")
		}
	}
	if oldID == "" {
		t.Fatal("missing old TSA identity")
	}
	if !success {
		if want.SubIndication != "OUT_OF_BOUNDS_NOT_REVOKED" {
			t.Fatal("unexpected DSS negative cause")
		}
		dssCompareExpiredTSA(t, native, peer, oldID, oldCert, manifest.ValidationTime, "", input)
		return
	}
	recovered := make(map[string]bool)
	steps := native.Steps()
	for _, step := range steps {
		if step.Action == "past-signature-validation" {
			recovered[step.ObjectSHA256] = true
		}
	}
	if len(steps) == 0 || !recovered[oldDigest] || !recovered[steps[len(steps)-1].ObjectSHA256] || len(recovered) != 2 {
		t.Fatal("missing separate recovery decisions for the peer token and signature")
	}
	past := result.PastSignerTrust()
	nativeChain := past.Path().ChainDER()
	initial := native.SignerCertificateAssessment()
	if initial.SubIndication != "OUT_OF_BOUNDS_NO_POE" || !initial.At.Equal(manifest.ValidationTime) || initial.Path == nil || initial.Path.FingerprintSHA256() != past.Path().FingerprintSHA256() {
		t.Fatal("wrong pre-recovery signer path or time", initial.SubIndication, initial.At)
	}
	peerChain := peer.SimpleReport.Tokens[0].Signature.CertificateChain.Certificates
	if len(nativeChain) != 2 || len(peerChain) != len(nativeChain) {
		t.Fatal("historical chain length mismatch")
	}
	for i, der := range nativeChain {
		if peerChain[i].ID != dssTokenID("C-", fmt.Sprintf("%x", sha256.Sum256(der))) {
			t.Fatalf("different path certificate %d", i)
		}
	}
	sources := past.Evidence()
	if len(sources) != 1 || dssTokenID("C-", sources[0].TargetCertificateSHA256()) != peerChain[0].ID {
		t.Fatal("historical evidence target mismatch")
	}
	crl := sources[0]
	if len(initial.Evidence) != 1 || initial.Evidence[0].FingerprintSHA256() != crl.FingerprintSHA256() {
		t.Fatal("pre-recovery source differs")
	}
	if !crl.ThisUpdate().Before(past.ValidationTime()) || !crl.NextUpdate().After(past.ValidationTime()) || !past.ValidationTime().Equal(manifest.ValidationTime) {
		t.Fatal("wrong control time or CRL validity")
	}
	sourceID := dssTokenID("R-", crl.FingerprintSHA256())
	if len(peer.DiagnosticData.Revocation) != 1 {
		t.Fatal("ambiguous DSS CRL")
	}
	rev := peer.DiagnosticData.Revocation[0]
	if rev.ID != sourceID || rev.Type != "CRL" || rev.Origin != "INPUT_DOCUMENT" || !rev.ThisUpdate.Equal(crl.ThisUpdate()) || !rev.NextUpdate.Equal(crl.NextUpdate()) || !dssTrue(rev.BasicSignature.Valid) || !dssTrue(rev.BasicSignature.Intact) || rev.SigningCertificate.Certificate != peerChain[1].ID {
		t.Fatal("DSS CRL provenance or validity differs")
	}
	for id, trust := range map[string]*pki.PastCertificateResult{oldID: oldTrust, peer.SimpleReport.Tokens[0].Signature.ID: past} {
		cert := peerChain[0].ID
		if id == oldID {
			cert = oldCert
		}
		path := trust.Path().ChainDER()
		evidence := trust.Evidence()
		if len(path) != 2 || dssTokenID("C-", fmt.Sprintf("%x", sha256.Sum256(path[0]))) != cert || dssTokenID("C-", fmt.Sprintf("%x", sha256.Sum256(path[1]))) != peerChain[1].ID ||
			len(evidence) != 1 || dssTokenID("C-", evidence[0].TargetCertificateSHA256()) != cert || dssTokenID("R-", evidence[0].FingerprintSHA256()) != rev.ID {
			t.Fatalf("historical path or CRL binding differs for %s", id)
		}
		matches := 0
		for _, block := range peer.DetailedReport.BasicBuildingBlocks {
			if block.ID == id {
				if !block.matches(cert, peerChain[1].ID, rev.ID, trust.ValidationTime()) {
					t.Fatalf("DSS past validation differs for %s", id)
				}
				matches++
			}
		}
		if matches != 1 {
			t.Fatal("missing or duplicated DSS past validation block")
		}
	}
	t.Logf("historical path %s, CRL %s, control time %v", peerChain[0].ID, crl.FingerprintSHA256(), past.ValidationTime())
}

type dssRevocation struct {
	ID                            string `json:"Id"`
	Type, Origin                  string
	ThisUpdate, NextUpdate        time.Time
	ProductionDate, ArchiveCutOff time.Time
	BasicSignature                dssBasicSignature
	SigningCertificate            struct{ Certificate string }
}

type dssPKIBlock struct {
	CV  dssProcess
	XCV struct {
		dssProcess
		SubXCV []struct {
			dssProcess
			ID  string `json:"Id"`
			RFC struct {
				dssProcess
				ID         string `json:"Id"`
				Constraint []struct {
					Name   struct{ Key string }
					Status string
				}
			}
		}
	}
	ID  string `json:"Id"`
	PCV struct {
		dssProcess
		ControlTime time.Time
	}
	VTS struct {
		dssProcess
		ControlTime time.Time
		TrustAnchor string
		CRS         []struct {
			dssProcess
			ID                           string `json:"Id"`
			LatestAcceptableRevocationID string `json:"LatestAcceptableRevocationId"`
		}
	}
}

func (b dssPKIBlock) matches(cert, anchor, source string, at time.Time) bool {
	if b.PCV.Conclusion.Indication != "PASSED" || b.VTS.Conclusion.Indication != "PASSED" || !b.PCV.ControlTime.Equal(at) || !b.VTS.ControlTime.Equal(at) || b.VTS.TrustAnchor != anchor || len(b.VTS.CRS) != 1 {
		return false
	}
	selector := b.VTS.CRS[0]
	return selector.Conclusion.Indication == "PASSED" && selector.ID == cert && selector.LatestAcceptableRevocationID == source
}

// This fixture has a fixed validation instant and signed CRL. Vary only the
// policy, including one second on either side of the observed CRL age.
const dssCRLAge = 48*time.Hour + 2*time.Minute

func dssFreshnessPolicy(t *testing.T, runtimeJar string, limit time.Duration) []byte {
	t.Helper()
	jar, err := zip.OpenReader(filepath.Join(filepath.Dir(runtimeJar), "dss-policy-jaxb-6.5.1.jar"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := jar.Close(); err != nil {
			t.Error(err)
		}
	}()
	file, err := jar.Open("policy/constraint.xml")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := file.Close(); err != nil {
			t.Error(err)
		}
	}()
	raw, err := io.ReadAll(io.LimitReader(file, 1<<20))
	if err != nil || fmt.Sprintf("%x", sha256.Sum256(raw)) != "34b09d3837426997f07dc6c9c7c637d0dea482839c0f652f2c016abd6e685a75" {
		t.Fatal("unexpected DSS policy bytes", err)
	}
	unit, scale := "SECONDS", time.Second
	if limit%(24*time.Hour) == 0 {
		unit, scale = "DAYS", 24*time.Hour
	}
	raw = bytes.Replace(raw, []byte("QES AES/QC AES TL based"), []byte("xmlsec freshness "+limit.String()), 1)
	const original = `<RevocationFreshness Level="IGNORE" Unit="DAYS" Value="0"`
	const replacement = `<RevocationFreshness Level="FAIL" Unit="%s" Value="%d"`
	return bytes.Replace(raw, []byte(original), fmt.Appendf(nil, replacement, unit, limit/scale), 1)
}

// Compare the freshness decision separately. The final DSS verdict can
// still be TOTAL_PASSED when the initial freshness check says TRY_LATER.
func dssCompareFreshness(t *testing.T, dir string, input, raw []byte, manifest dssHistoricalManifest, limit time.Duration, want dssExpectation) {
	t.Helper()
	var report dssReports
	if err := json.Unmarshal(raw, &report); err != nil {
		t.Fatal(err)
	}
	at := manifest.ValidationTime
	proofStale := limit <= 119*time.Second
	if proofStale {
		want.Indication, want.SubIndication = "INDETERMINATE", "TRY_LATER"
	}
	if err := report.check(at, want, dssTokenID("C-", manifest.TrustAnchorSHA256)); err != nil {
		t.Fatal(err)
	}
	if report.SimpleReport.ValidationPolicy.PolicyName != "xmlsec freshness "+limit.String() {
		t.Fatal("DSS ignored custom policy")
	}
	native, _ := dssNativeHistory(t, dir, input, at, manifest.TrustAnchorSHA256, true)
	past := native.PastSignerTrust()
	chain := past.Path().ChainDER()
	source := past.Evidence()[0]
	certID := dssTokenID("C-", source.TargetCertificateSHA256())
	sourceID := dssTokenID("R-", source.FingerprintSHA256())
	if age := at.Sub(source.ThisUpdate()); age != dssCRLAge {
		t.Fatalf("unexpected signer CRL age %v", age)
	}
	stale := limit <= dssCRLAge
	status, ind, sub := "OK", "PASSED", ""
	if stale {
		status, ind, sub = "NOT OK", "INDETERMINATE", "TRY_LATER"
	}
	found := 0
	for _, block := range report.DetailedReport.BasicBuildingBlocks {
		if block.ID != report.SimpleReport.Tokens[0].Signature.ID {
			continue
		}
		if !block.PCV.ControlTime.Equal(at) || !block.VTS.ControlTime.Equal(at) {
			t.Fatalf("DSS freshness %s: PCV %v, VTS %v, expected %v", limit, block.PCV.ControlTime, block.VTS.ControlTime, at)
		}
		for _, check := range block.XCV.SubXCV {
			if check.ID != certID || check.RFC.ID != sourceID {
				continue
			}
			r := check.RFC
			if r.Conclusion.Indication != ind || r.Conclusion.SubIndication != sub || len(r.Constraint) != 1 || r.Constraint[0].Name.Key != "BBB_RFC_IRIF" || r.Constraint[0].Status != status {
				t.Fatal("unexpected DSS freshness outcome", limit, r.Conclusion, r.Constraint)
			}
			found++
		}
	}
	if found != 1 {
		t.Fatal("missing or duplicate freshness check")
	}
	// Run the entire native process with the same signer limit before
	// isolating the certificate sub-process. TSA freshness remains unchanged.
	full, detailFull, fullErr := dssNativeWithFreshness(t, dir, input, at, manifest.TrustAnchorSHA256, &limit)
	if !detailFull.BestSignatureTime().Equal(want.BestSignatureTime) {
		t.Fatal("changed signature proof")
	}
	transitions := 0
	for _, step := range detailFull.Steps() {
		if step.Action != "freshness" {
			continue
		}
		transitions++
		if !step.Before.Equal(at) || !step.After.Equal(source.ThisUpdate()) || step.SourceSHA256 != source.FingerprintSHA256() || step.ObjectSHA256 != source.TargetCertificateSHA256() {
			t.Fatalf("unexpected full-process transition: %+v", step)
		}
	}
	if stale {
		initial := detailFull.SignerCertificateAssessment()
		if initial.SubIndication != sub || initial.StaleEvidence == nil || initial.StaleEvidence.FingerprintSHA256() != source.FingerprintSHA256() || transitions != 1 || detailFull.BestSignatureTime().Sub(source.ThisUpdate()) != 119*time.Second {
			t.Fatal("different initial freshness decision", fullErr)
		}
		if proofStale {
			if fullErr == nil || full != nil || detailFull.Indication() != xades.Indeterminate || detailFull.SubIndication() != want.SubIndication {
				t.Fatal("expected stale status at the signature proof", fullErr)
			}
		} else if fullErr != nil || full == nil || detailFull.Indication() != xades.Passed || !full.PastSignerTrust().ValidationTime().Equal(source.ThisUpdate()) {
			t.Fatal("expected successful freshness retry at the signature proof", fullErr)
		}
	} else if fullErr != nil || full == nil || transitions != 0 || !full.PastSignerTrust().ValidationTime().Equal(at) {
		t.Fatal("unexpected native fresh outcome", fullErr)
	}
	// The certificate and signed CRL were observed at the validation time.
	// No earlier existence is asserted in this isolated time-sliding check.
	cfg := pki.HistoricalConfig{PKI: pki.Config{Roots: [][]byte{chain[1]}, Revocation: pki.RequireCRL}, HistoricalOptions: pki.HistoricalOptions{RevocationFreshness: &limit}}
	session, err := pki.NewHistoricalSession(t.Context(), cfg, at, pki.Evidence{CRLs: [][]byte{source.DER()}})
	if err != nil {
		t.Fatal(err)
	}
	proofs, err := historicalproof.New(t.Context(), at, []historicalproof.Fact{{Digest: sha256.Sum256(chain[0]), Kind: historicalproof.Certificate, At: at}, {Digest: sha256.Sum256(source.DER()), Kind: historicalproof.CRL, At: at}})
	if err != nil {
		t.Fatal(err)
	}
	result, detail, err := pkipast.Validate(t.Context(), session, chain[0], proofs)
	if err != nil {
		t.Fatal(err)
	}
	changes := detail.Transitions()
	if stale {
		if len(changes) != 1 || changes[0].Reason != "freshness" || !changes[0].Before.Equal(at) || !changes[0].After.Equal(source.ThisUpdate()) || changes[0].EvidenceSHA256 != source.FingerprintSHA256() || changes[0].CertificateSHA256 != source.TargetCertificateSHA256() || !result.ValidationTime().Equal(source.ThisUpdate()) {
			t.Fatalf("missing native freshness transition: %+v", changes)
		}
	} else if len(changes) != 0 || !result.ValidationTime().Equal(at) {
		t.Fatal("unexpected native transition")
	}
	t.Logf("DSS signer freshness %s/%s, limit %v, CRL %s, native control time %v", ind, sub, limit, sourceID, result.ValidationTime())
}

func dssStatusComparison(t *testing.T, dir string, input []byte, manifest dssHistoricalManifest, status string, original, peer *dssReports, ocsp bool) {
	t.Helper()
	at := manifest.ValidationTime
	mode := pki.RequireCRL
	if ocsp {
		mode = pki.RequireOCSP
	}
	result, native, err := dssNativeWithStatus(t, dir, input, at, manifest.TrustAnchorSHA256, nil, mode, nil)
	if err == nil || result != nil || native.Indication() != xades.Indeterminate || !native.BestSignatureTime().Equal(at) {
		t.Fatal("expected indeterminate history without a recovered signature proof")
	}
	if len(peer.DiagnosticData.Timestamps) != 1 || len(original.DiagnosticData.Timestamps) != 1 || len(native.Timestamps()) != 1 {
		t.Fatal("expected one unrecovered timestamp")
	}
	token := peer.DiagnosticData.Timestamps[0]
	stamp := native.Timestamps()[0]
	if token.ID == "" || original.DiagnosticData.Timestamps[0].ID != token.ID || token.DigestAlgoAndValue.DigestMethod != "SHA256" || hex.EncodeToString(token.DigestAlgoAndValue.DigestValue) != stamp.TokenSHA256 || !token.ProductionTime.Equal(stamp.Generation) {
		t.Fatal("changed timestamp")
	}
	// A separate control simulates an independently verified CA assurance.
	// Keep the unassured comparison below on the original evidence alone.
	if native.SubIndication() == "OUT_OF_BOUNDS_NO_POE" {
		chain := native.TimestampCertificateAssessment(0).Path.ChainDER()
		assurances := map[[sha256.Size]byte][sha256.Size]byte{[sha256.Size]byte(token.DigestAlgoAndValue.DigestValue): sha256.Sum256(chain[0])}
		result, assured, cause := dssNativeWithStatus(t, dir, input, at, manifest.TrustAnchorSHA256, nil, mode, assurances)
		if cause == nil || result != nil || assured.Indication() != xades.Indeterminate || assured.SubIndication() != "OUT_OF_BOUNDS_NOT_REVOKED" || !assured.Timestamps()[0].IssuerAssured || !assured.BestSignatureTime().Equal(at) {
			t.Fatal("wrong issuer-assured diagnostic", assured.SubIndication(), cause)
		}
	}
	if ocsp {
		dssCompareExpiredOCSP(t, native, peer, token.ID, token.SigningCertificate.Certificate, at, status, input)
		return
	}
	dssCompareExpiredTSA(t, native, peer, token.ID, token.SigningCertificate.Certificate, at, status, input)
}

// Without an archive, the required TSA fails before signer recovery.
// Compare the same certificate and authenticated CRL at XCV.
func dssCompareExpiredTSA(t *testing.T, native *xades.HistoricalReport, peer *dssReports, id, certID string, at time.Time, status string, input []byte) {
	t.Helper()
	nativeCode, peerCode := "OUT_OF_BOUNDS_NO_POE", "OUT_OF_BOUNDS_NOT_REVOKED"
	unusable := dssMissingRetention(status)
	if unusable {
		peerCode = "CERTIFICATE_CHAIN_GENERAL_FAILURE"
		nativeCode = peerCode
	}
	if status == "retained" || status == "earlier" || status == "after" {
		nativeCode = "OUT_OF_BOUNDS_NOT_REVOKED"
	}
	sources := 1
	if unusable {
		sources = 0
	}
	a := native.TimestampCertificateAssessment(0)
	if len(native.Timestamps()) != 1 || !native.SignerCertificateAssessment().At.IsZero() || a.Path == nil || len(a.Path.ChainDER()) != 2 || !a.At.Equal(at) || a.SubIndication != nativeCode || native.SubIndication() != nativeCode || len(a.Evidence) != sources {
		t.Fatal("unexpected native failure phase", native.SubIndication(), a.SubIndication, len(a.Evidence))
	}
	leaf, err := x509.ParseCertificate(a.Path.ChainDER()[0])
	if err != nil {
		t.Fatal(err)
	}
	// An unusable list is absent from the accepted evidence. Authenticate
	// the input independently and match its digest in DSS diagnostics.
	issuer, err := x509.ParseCertificate(a.Path.ChainDER()[1])
	if err != nil {
		t.Fatal(err)
	}
	crl := dssStatusCRL(t, input, issuer, leaf.NotAfter, at, status)
	if dssTokenID("C-", fmt.Sprintf("%x", sha256.Sum256(leaf.Raw))) != certID || !leaf.NotAfter.Before(at) || !at.Before(crl.NextUpdate) {
		t.Fatal("wrong expiry or status interval")
	}
	if !unusable && (!bytes.Equal(a.Evidence[0].DER(), crl.Raw) || dssTokenID("C-", a.Evidence[0].TargetCertificateSHA256()) != certID) {
		t.Fatal("native source mismatch")
	}
	sourceID := dssTokenID("R-", fmt.Sprintf("%x", sha256.Sum256(crl.Raw)))
	if len(peer.DiagnosticData.Revocation) != 1 {
		t.Fatal("ambiguous DSS status")
	}
	rev := peer.DiagnosticData.Revocation[0]
	if rev.ID != sourceID || !rev.ThisUpdate.Equal(crl.ThisUpdate) || !rev.NextUpdate.Equal(crl.NextUpdate) || !dssTrue(rev.BasicSignature.Valid) || !dssTrue(rev.BasicSignature.Intact) {
		t.Fatal("different CRL")
	}
	dssCheckExpiredXCV(t, peer, id, certID, peerCode, sourceID, unusable)
}

func dssCompareExpiredOCSP(t *testing.T, native *xades.HistoricalReport, peer *dssReports, id, certID string, at time.Time, status string, input []byte) {
	t.Helper()
	a := native.TimestampCertificateAssessment(0)
	if a.Path == nil || len(a.Path.ChainDER()) != 2 || !a.At.Equal(at) || !native.SignerCertificateAssessment().At.IsZero() {
		t.Fatal("missing initial TSA path")
	}
	chain := a.Path.ChainDER()
	leaf, err := x509.ParseCertificate(chain[0])
	if err != nil || dssTokenID("C-", fmt.Sprintf("%x", sha256.Sum256(chain[0]))) != certID || !leaf.NotAfter.Before(at) {
		t.Fatal("wrong expired TSA")
	}
	expiry := leaf.NotAfter
	produced := at.Add(-time.Minute)
	this := produced
	var cutoff time.Time
	nativeCode, peerCode := "OUT_OF_BOUNDS_NOT_REVOKED", "OUT_OF_BOUNDS_NOT_REVOKED"
	switch status {
	case "before", "at":
		this = expiry
		if status == "before" {
			this = this.Add(-time.Second)
		}
		nativeCode = "OUT_OF_BOUNDS_NO_POE"
	case "after", "after-absent":
		this = expiry.Add(time.Second)
		if status == "after" {
			cutoff = expiry
		} else {
			nativeCode, peerCode = "CERTIFICATE_CHAIN_GENERAL_FAILURE", "CERTIFICATE_CHAIN_GENERAL_FAILURE"
		}
	case "earlier":
		cutoff = expiry.Add(-time.Second)
	case "retained":
		cutoff = expiry
	case "excluded", "absent":
		nativeCode, peerCode = "CERTIFICATE_CHAIN_GENERAL_FAILURE", "CERTIFICATE_CHAIN_GENERAL_FAILURE"
		if status == "excluded" {
			cutoff = expiry.Add(time.Second)
		}
	default:
		t.Fatal("unknown OCSP control")
	}
	if native.SubIndication() != nativeCode || a.SubIndication != nativeCode {
		t.Fatal("native OCSP diagnosis", native.SubIndication(), a.SubIndication)
	}
	values := nodes(tree.Root(xmlDoc(t, input)), xades.Namespace, "EncapsulatedOCSPValue")
	if len(values) != 2 || len(peer.DiagnosticData.Revocation) != 2 {
		t.Fatal("expected separate TSA and signer responses")
	}
	raw := decode64(t, text(values[0]))
	sourceID := dssTokenID("R-", fmt.Sprintf("%x", sha256.Sum256(raw)))
	issuerID := dssTokenID("C-", fmt.Sprintf("%x", sha256.Sum256(chain[1])))
	found := 0
	for _, rev := range peer.DiagnosticData.Revocation {
		if rev.ID != sourceID {
			continue
		}
		found++
		if rev.Type != "OCSP" || rev.Origin != "INPUT_DOCUMENT" || !dssTrue(rev.BasicSignature.Valid) || !dssTrue(rev.BasicSignature.Intact) || rev.SigningCertificate.Certificate != issuerID || !rev.ProductionDate.Equal(produced) || !rev.ThisUpdate.Equal(this) || !rev.NextUpdate.Equal(at.Add(time.Hour)) || !rev.ArchiveCutOff.Equal(cutoff) {
			t.Fatal("wrong OCSP provenance, dates or retention", rev)
		}
	}
	if found != 1 {
		t.Fatal("missing or duplicate TSA response")
	}
	unusable := dssMissingRetention(status)
	if unusable {
		if len(a.Evidence) != 0 || a.StaleEvidence != nil {
			t.Fatal("selected unretained response")
		}
	} else if len(a.Evidence) != 1 || !bytes.Equal(a.Evidence[0].DER(), raw) || dssTokenID("C-", a.Evidence[0].TargetCertificateSHA256()) != certID {
		t.Fatal("wrong native OCSP response")
	}
	dssCheckExpiredXCV(t, peer, id, certID, peerCode, sourceID, unusable)
}

func dssCheckExpiredXCV(t *testing.T, peer *dssReports, id, certID, peerCode, sourceID string, unusable bool) {
	t.Helper()
	matches := 0
	for _, block := range peer.DetailedReport.BasicBuildingBlocks {
		if block.ID != id {
			continue
		}
		for _, check := range block.XCV.SubXCV {
			if check.ID != certID {
				continue
			}
			matches++
			if block.XCV.Conclusion.Indication != "INDETERMINATE" || block.XCV.Conclusion.SubIndication != peerCode || check.Conclusion.SubIndication != peerCode {
				t.Fatal("different DSS certificate decision", block.XCV.Conclusion, check.Conclusion)
			}
			if unusable {
				if check.RFC.ID != "" || check.RFC.Conclusion.Indication != "" {
					t.Fatal("DSS applied freshness despite missing retention")
				}
			} else if check.RFC.ID != sourceID || check.RFC.Conclusion.Indication != "PASSED" {
				t.Fatal("different DSS certificate decision")
			}
		}
	}
	if matches != 1 {
		t.Fatal("missing or duplicated DSS TSA assessment")
	}
}

func dssMissingRetention(status string) bool {
	return status == "absent" || status == "excluded" || status == "after-absent"
}

func dssStatusCRL(t *testing.T, input []byte, issuer *x509.Certificate, expiry, at time.Time, status string) *x509.RevocationList {
	t.Helper()
	lists := nodes(tree.Root(xmlDoc(t, input)), xades.Namespace, "EncapsulatedCRLValue")
	if len(lists) != 2 || text(lists[0]) != text(lists[1]) {
		t.Fatal("expected identical signer and timestamp lists")
	}
	list, err := x509.ParseRevocationList(decode64(t, text(lists[0])))
	if err != nil || list.CheckSignatureFrom(issuer) != nil {
		t.Fatal("bad CRL signature", err)
	}
	issued := at.Add(-time.Minute)
	switch status {
	case "":
		issued = at.Add(-dssCRLAge)
	case "pre-expiry":
		issued = expiry.Add(-time.Second)
	case "at":
		issued = expiry
	case "after", "after-absent":
		issued = expiry.Add(time.Second)
	case "earlier", "retained", "excluded", "absent":
	default:
		t.Fatal("unknown CRL control")
	}
	if !list.ThisUpdate.Equal(issued) {
		t.Fatal("wrong CRL issue time", list.ThisUpdate, issued)
	}
	var cutoff, expected time.Time
	switch status {
	case "earlier":
		expected = expiry.Add(-time.Second)
	case "retained", "after":
		expected = expiry
	case "excluded":
		expected = expiry.Add(time.Second)
	}
	for _, ext := range list.Extensions {
		if ext.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 60}) {
			rest, err := asn1.UnmarshalWithParams(ext.Value, &cutoff, "generalized")
			if err != nil || len(rest) != 0 {
				t.Fatal("invalid retention date", err)
			}
		}
	}
	if !cutoff.Equal(expected) {
		t.Fatal("wrong signed retention date", cutoff)
	}
	return list
}

// DSS 6.5.1 Digest.getHexValue renders an unsigned integer in whole
// octets. Remove leading zero bytes only when constructing a report ID.
func dssTokenID(prefix, digest string) string {
	for len(digest) > 2 && strings.HasPrefix(digest, "00") {
		digest = digest[2:]
	}

	return prefix + strings.ToUpper(digest)
}

func TestDSSHistoricalTokenID(t *testing.T) {
	for input, want := range map[string]string{"00": "00", "0000": "00", "00000bcd": "0BCD", "abc000": "ABC000"} {
		if got := dssTokenID("R-", input); got != "R-"+want {
			t.Fatal(input, got)
		}
	}
}
