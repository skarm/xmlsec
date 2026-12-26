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
	trust := pki.Config{Roots: [][]byte{root.Bytes}, Revocation: pki.RequireCRL}
	tsa, err := timestamp.NewVerifier(timestamp.Config{PKI: trust, AllowedPolicies: []asn1.ObjectIdentifier{{1, 2, 3, 4, 1}}})
	if err != nil {
		t.Fatal(err)
	}
	zero := time.Duration(0)
	validator, err := xades.NewHistoricalValidator(xades.HistoricalConfig{SignerPKI: pki.HistoricalConfig{PKI: trust, HistoricalOptions: pki.HistoricalOptions{RevocationFreshness: freshness}}, TSA: tsa, MissingTSAAccuracy: &zero, RequireAllTimestamps: true, Baseline: xades.BaselineVerifyOptions{Signature: xmldsig.SignatureOptions{VerifyLocalDigestsFirst: true, IDAttribute: document.Name{Local: "ID"}}}})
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
			if !stamp.Generation.Equal(token.ProductionTime) || "C-"+strings.ToUpper(stamp.CertificateSHA256) != token.SigningCertificate.Certificate || stamp.Archive != (token.Type == "ARCHIVE_TIMESTAMP") {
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
		dssCompareExpiredTSA(t, native, peer, oldID, oldCert, manifest.ValidationTime)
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
		if peerChain[i].ID != fmt.Sprintf("C-%X", sha256.Sum256(der)) {
			t.Fatalf("different path certificate %d", i)
		}
	}
	sources := past.Evidence()
	if len(sources) != 1 || "C-"+strings.ToUpper(sources[0].TargetCertificateSHA256()) != peerChain[0].ID {
		t.Fatal("historical evidence target mismatch")
	}
	crl := sources[0]
	if len(initial.Evidence) != 1 || initial.Evidence[0].FingerprintSHA256() != crl.FingerprintSHA256() {
		t.Fatal("pre-recovery source differs")
	}
	if !crl.ThisUpdate().Before(past.ValidationTime()) || !crl.NextUpdate().After(past.ValidationTime()) || !past.ValidationTime().Equal(manifest.ValidationTime) {
		t.Fatal("wrong control time or CRL validity")
	}
	sourceID := "R-" + strings.ToUpper(crl.FingerprintSHA256())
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
		if len(path) != 2 || fmt.Sprintf("C-%X", sha256.Sum256(path[0])) != cert || fmt.Sprintf("C-%X", sha256.Sum256(path[1])) != peerChain[1].ID ||
			len(evidence) != 1 || "C-"+strings.ToUpper(evidence[0].TargetCertificateSHA256()) != cert || "R-"+strings.ToUpper(evidence[0].FingerprintSHA256()) != rev.ID {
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
	ID                     string `json:"Id"`
	Type, Origin           string
	ThisUpdate, NextUpdate time.Time
	BasicSignature         dssBasicSignature
	SigningCertificate     struct{ Certificate string }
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

func dssFreshnessPolicy(t *testing.T, runtimeJar, days string) []byte {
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
	raw = bytes.Replace(raw, []byte("QES AES/QC AES TL based"), []byte("xmlsec freshness "+days+" days"), 1)
	return bytes.Replace(raw, []byte(`<RevocationFreshness Level="IGNORE" Unit="DAYS" Value="0"`), []byte(`<RevocationFreshness Level="FAIL" Unit="DAYS" Value="`+days+`"`), 1)
}

// Compare the freshness decision separately. The final DSS verdict can
// still be TOTAL_PASSED when the initial freshness check says TRY_LATER.
func dssCompareFreshness(t *testing.T, dir string, input, raw []byte, manifest dssHistoricalManifest, days string, want dssExpectation) {
	t.Helper()
	var report dssReports
	if err := json.Unmarshal(raw, &report); err != nil {
		t.Fatal(err)
	}
	at := manifest.ValidationTime
	if err := report.check(at, want, "C-"+strings.ToUpper(manifest.TrustAnchorSHA256)); err != nil {
		t.Fatal(err)
	}
	if report.SimpleReport.ValidationPolicy.PolicyName != "xmlsec freshness "+days+" days" {
		t.Fatal("DSS ignored custom policy")
	}
	native, _ := dssNativeHistory(t, dir, input, at, manifest.TrustAnchorSHA256, true)
	past := native.PastSignerTrust()
	chain := past.Path().ChainDER()
	source := past.Evidence()[0]
	certID := "C-" + strings.ToUpper(source.TargetCertificateSHA256())
	sourceID := "R-" + strings.ToUpper(source.FingerprintSHA256())
	limit := 72 * time.Hour
	status, ind, sub := "OK", "PASSED", ""
	if days == "1" {
		limit = 24 * time.Hour
		status, ind, sub = "NOT OK", "INDETERMINATE", "TRY_LATER"
	}
	found := 0
	for _, block := range report.DetailedReport.BasicBuildingBlocks {
		if block.ID != report.SimpleReport.Tokens[0].Signature.ID {
			continue
		}
		if !block.PCV.ControlTime.Equal(at) || !block.VTS.ControlTime.Equal(at) {
			t.Fatalf("DSS freshness %s days: PCV %v, VTS %v, expected %v", days, block.PCV.ControlTime, block.VTS.ControlTime, at)
		}
		for _, check := range block.XCV.SubXCV {
			if check.ID != certID || check.RFC.ID != sourceID {
				continue
			}
			r := check.RFC
			if r.Conclusion.Indication != ind || r.Conclusion.SubIndication != sub || len(r.Constraint) != 1 || r.Constraint[0].Name.Key != "BBB_RFC_IRIF" || r.Constraint[0].Status != status {
				t.Fatal("unexpected DSS freshness outcome")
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
	if days == "1" {
		if fullErr == nil || full != nil || detailFull.Indication() != xades.Indeterminate || detailFull.SubIndication() != "OUT_OF_BOUNDS_NO_POE" || transitions != 1 || !detailFull.BestSignatureTime().After(source.ThisUpdate()) {
			t.Fatal("expected insufficient proof at shifted time", fullErr)
		}
	} else if fullErr != nil || full == nil || transitions != 0 || !full.PastSignerTrust().ValidationTime().Equal(at) {
		t.Fatal("unexpected native three-day outcome", fullErr)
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
	if days == "1" {
		if len(changes) != 1 || changes[0].Reason != "freshness" || !changes[0].Before.Equal(at) || !changes[0].After.Equal(source.ThisUpdate()) || changes[0].EvidenceSHA256 != source.FingerprintSHA256() || changes[0].CertificateSHA256 != source.TargetCertificateSHA256() || !result.ValidationTime().Equal(source.ThisUpdate()) {
			t.Fatalf("missing native freshness transition: %+v", changes)
		}
	} else if len(changes) != 0 || !result.ValidationTime().Equal(at) {
		t.Fatal("unexpected native transition")
	}
	t.Logf("DSS signer freshness %s/%s, limit %v, CRL %s, native control time %v", ind, sub, limit, sourceID, result.ValidationTime())
}

// Without an archive, the required TSA fails before signer recovery.
// Compare the same certificate and authenticated pre-expiry CRL at XCV.
func dssCompareExpiredTSA(t *testing.T, native *xades.HistoricalReport, peer *dssReports, id, certID string, at time.Time) {
	t.Helper()
	a := native.TimestampCertificateAssessment(0)
	if len(native.Timestamps()) != 1 || !native.SignerCertificateAssessment().At.IsZero() || a.Path == nil || len(a.Path.ChainDER()) != 2 || !a.At.Equal(at) || a.SubIndication != "OUT_OF_BOUNDS_NO_POE" || len(a.Evidence) != 1 {
		t.Fatal("unexpected native failure phase")
	}
	leaf, err := x509.ParseCertificate(a.Path.ChainDER()[0])
	if err != nil {
		t.Fatal(err)
	}
	crl := a.Evidence[0]
	if fmt.Sprintf("C-%X", sha256.Sum256(leaf.Raw)) != certID || "C-"+strings.ToUpper(crl.TargetCertificateSHA256()) != certID || !crl.ThisUpdate().Before(leaf.NotAfter) || !leaf.NotAfter.Before(at) || !at.Before(crl.NextUpdate()) {
		t.Fatal("wrong expiry or status interval")
	}
	sourceID := "R-" + strings.ToUpper(crl.FingerprintSHA256())
	if len(peer.DiagnosticData.Revocation) != 1 {
		t.Fatal("ambiguous DSS status")
	}
	rev := peer.DiagnosticData.Revocation[0]
	if rev.ID != sourceID || !rev.ThisUpdate.Equal(crl.ThisUpdate()) || !rev.NextUpdate.Equal(crl.NextUpdate()) || !dssTrue(rev.BasicSignature.Valid) || !dssTrue(rev.BasicSignature.Intact) {
		t.Fatal("different CRL")
	}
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
			if block.XCV.Conclusion.Indication != "INDETERMINATE" || block.XCV.Conclusion.SubIndication != "OUT_OF_BOUNDS_NOT_REVOKED" || check.Conclusion.SubIndication != block.XCV.Conclusion.SubIndication || check.RFC.ID != sourceID || check.RFC.Conclusion.Indication != "PASSED" {
				t.Fatal("different DSS certificate decision")
			}
		}
	}
	if matches != 1 {
		t.Fatal("missing or duplicated DSS TSA assessment")
	}
}
