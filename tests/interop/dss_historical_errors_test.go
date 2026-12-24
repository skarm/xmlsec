//go:build interop

package interop_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"

	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/xades"
	"github.com/skarm/xmlsec/xmldsig"
)

func dssFailureInputs(t *testing.T, raw []byte) map[string][]byte {
	t.Helper()
	sig := one(t, tree.Root(xmlDoc(t, raw)), ds, "Signature")
	value := text(one(t, sig, ds, "SignatureValue"))
	changed := decode64(t, value)
	changed[0] ^= 1
	cases := map[string][]byte{
		"HASH_FAILURE":          bytes.Replace(raw, []byte(">123<"), []byte(">124<"), 1),
		"SIG_CRYPTO_FAILURE":    bytes.Replace(raw, []byte(value), []byte(base64.StdEncoding.EncodeToString(changed)), 1),
		"SIGNED_DATA_NOT_FOUND": bytes.Replace(raw, []byte(`ID="data"`), []byte(`ID="other"`), 1),
	}
	for name, input := range cases {
		if bytes.Equal(input, raw) {
			t.Fatalf("unchanged %s fixture", name)
		}
	}
	return cases
}

func dssCompareFailure(t *testing.T, dir string, input, raw []byte, manifest dssHistoricalManifest, reason string) {
	t.Helper()
	at := manifest.ValidationTime
	got, native, err := dssNativeValidation(t, dir, input, at, manifest.TrustAnchorSHA256)
	want, summary, block := xades.Failed, "TOTAL_FAILED", "FAILED"
	if reason == "SIGNED_DATA_NOT_FOUND" {
		want, summary, block = xades.Indeterminate, "INDETERMINATE", "INDETERMINATE"
	}
	if err == nil || got != nil || native.Indication() != want || native.SubIndication() != reason {
		t.Fatalf("native %s: %v %v %v", reason, native.Indication(), native.SubIndication(), err)
	}
	var report dssReports
	if err := json.Unmarshal(raw, &report); err != nil {
		t.Fatal(err)
	}
	if report.DetailedReport == nil || !report.DetailedReport.ValidationTime.Equal(at) || !report.DiagnosticData.ValidationDate.Equal(at) || !report.SimpleReport.ValidationTime.Equal(at) || len(report.SimpleReport.Tokens) != 1 || len(report.DiagnosticData.Signatures) != 1 || report.SimpleReport.ValidCount != 0 {
		t.Fatal("wrong DSS report scope")
	}
	s := report.SimpleReport.Tokens[0].Signature
	diagnostic := report.DiagnosticData.Signatures[0]
	if s == nil || s.ID == "" || s.ID != diagnostic.ID || s.Indication != summary || s.SubIndication != reason {
		t.Fatalf("DSS expected %s, got %+v", reason, s)
	}
	found := 0
	for _, b := range report.DetailedReport.BasicBuildingBlocks {
		if b.ID == s.ID && b.CV.Conclusion.Indication == block && b.CV.Conclusion.SubIndication == reason {
			found++
		}
	}
	if found != 1 || len(diagnostic.DigestMatchers) != 2 {
		t.Fatal("missing or ambiguous cryptographic result")
	}
	data, claims := diagnostic.DigestMatchers[0], diagnostic.DigestMatchers[1]
	if data.URI != "#data" || data.Found == nil || *data.Found != (reason != "SIGNED_DATA_NOT_FOUND") || data.Intact == nil || *data.Intact != (reason == "SIG_CRYPTO_FAILURE") || !dssTrue(claims.Intact) {
		t.Fatalf("unexpected DSS digest state for %s: %+v", reason, data)
	}
	if reason != "SIG_CRYPTO_FAILURE" {
		ref, ok := errors.AsType[*xmldsig.ReferenceError](err)
		if !ok || ref.URI != data.URI {
			t.Fatal("different failed Reference", err)
		}
	}
}
