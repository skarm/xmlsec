package xades_test

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/pki"
	"github.com/skarm/xmlsec/xades"
	"github.com/skarm/xmlsec/xmldsig"
)

func validationProcesses(t *testing.T, chain testcert.Chain) xades.ValidationProcesses {
	t.Helper()
	cfg := historicalCounterOptions(t, chain)
	zero := time.Duration(0)
	cfg.MissingTSAAccuracy = &zero
	current, err := xades.NewValidator(xades.ValidatorConfig{SignerPKI: cfg.SignerPKI.PKI, TSA: cfg.TSA, MinimumLevel: xades.LevelBB})
	if err != nil {
		t.Fatal(err)
	}
	timed, err := xades.NewWithTimeValidator(xades.WithTimeConfig{SignerPKI: cfg.SignerPKI.PKI, TSA: cfg.TSA, AllowEmbeddedValidationData: true})
	if err != nil {
		t.Fatal(err)
	}
	return xades.ValidationProcesses{Current: current, WithTime: timed, Historical: newHistoricalValidator(t, cfg)}
}

func checkProcessSelection(t *testing.T) (testcert.Chain, []byte) {
	t.Helper()
	chain, doc, _, _ := preparedLT(t)
	raw := mustXML(t, doc)
	sig := xmldsig.Signatures(doc)[0]
	processes := validationProcesses(t, chain)
	now := testcert.Now()
	for _, tc := range []struct {
		requested, selected xades.ValidationProcess
		timed, past         bool
	}{
		{"", xades.ProcessHistorical, true, true},
		{xades.ProcessHistorical, xades.ProcessHistorical, true, true},
		{xades.ProcessWithTime, xades.ProcessWithTime, true, true},
		{xades.ProcessCurrent, xades.ProcessCurrent, true, true},
		{"", xades.ProcessWithTime, true, false},
		{xades.ProcessHistorical, xades.ProcessWithTime, true, false},
		{"", xades.ProcessCurrent, false, false},
		{xades.ProcessHistorical, xades.ProcessCurrent, false, false},
		{xades.ProcessWithTime, xades.ProcessCurrent, false, false},
	} {
		cfg := processes
		if !tc.past {
			cfg.Historical = nil
		}
		if !tc.timed {
			cfg.WithTime = nil
		}
		result, report, err := cfg.Validate(t.Context(), tc.requested, doc, sig, chain.Leaf.Raw, now, xades.ValidationEvidence{})
		if err != nil || result == nil || report.Selected != tc.selected || report.TotalIndication() != "TOTAL-PASSED" || report.SignerRevocationUnchecked {
			t.Fatalf("%+v: %v %+v", tc, err, report)
		}
		if (result.Current != nil) != (tc.selected == xades.ProcessCurrent) || (result.WithTime != nil) != (tc.selected == xades.ProcessWithTime) || (result.Historical != nil) != (tc.selected == xades.ProcessHistorical) {
			t.Fatal("wrong process result")
		}
		if result.WithTime != nil && !result.WithTime.ProofTime().Equal(now.Add(-time.Second)) {
			t.Fatal("incorrect embedded evidence time")
		}
	}
	changed, err := document.Parse(t.Context(), bytes.Replace(raw, []byte(">123<"), []byte(">124<"), 1), document.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []xades.ValidationProcess{xades.ProcessCurrent, xades.ProcessWithTime, xades.ProcessHistorical} {
		result, report, err := processes.Validate(t.Context(), mode, changed, xmldsig.Signatures(changed)[0], chain.Leaf.Raw, now, xades.ValidationEvidence{})
		if result != nil || !errors.Is(err, xmldsig.ErrDigest) || report.Selected != mode || report.TotalIndication() != "TOTAL-FAILED" || report.SubIndication != "HASH_FAILURE" {
			t.Fatal("changed", mode, err, report)
		}
	}
	return chain, raw
}

func TestAdESProcessSelection(t *testing.T) {
	t.Parallel()
	chain, _ := checkProcessSelection(t)
	cfg := validationProcesses(t, chain)
	basic := basicDocument(t, chain)
	sig := xmldsig.Signatures(basic)[0]
	now := testcert.Now()
	evidence := xades.ValidationEvidence{Signer: timeOptions(t, chain).Evidence}
	result, _, err := cfg.Validate(t.Context(), xades.ProcessCurrent, basic, sig, chain.Leaf.Raw, now, evidence)
	if result == nil || err != nil {
		t.Fatal(err)
	}
	cfg.Historical = nil
	withheld, report, err := cfg.Validate(t.Context(), "", basic, sig, chain.Leaf.Raw, now, evidence)
	if err == nil || withheld != nil || report.Selected != xades.ProcessWithTime || report.TotalIndication() != "INDETERMINATE" || report.WithTime == nil {
		t.Fatal("retried without evidence", err)
	}
	if _, _, err := cfg.Validate(t.Context(), "unsupported", basic, sig, chain.Leaf.Raw, now, evidence); !errors.Is(err, xades.ErrProfile) {
		t.Fatal("invalid selector", err)
	}
	cfg.Current = nil
	if _, _, err := cfg.Validate(t.Context(), "", basic, sig, chain.Leaf.Raw, now, evidence); !errors.Is(err, xades.ErrProfile) {
		t.Fatal("missing basic validator", err)
	}
}

func TestAdESSelectionExpiredAndUnprotected(t *testing.T) {
	t.Parallel()
	chain, archive, unprotected, tsa := historicalArchivePair(t)
	processes := validationProcesses(t, chain)
	cfg := historicalCounterOptions(t, chain)
	zero := time.Duration(0)
	cfg.MissingTSAAccuracy = &zero
	cfg.RequireAllTimestamps = true
	cfg.TSA = tsa
	cfg.Baseline.Signature.IDAttribute = document.Name{Local: "ID"}
	processes.Historical = newHistoricalValidator(t, cfg)
	at := testcert.Now().Add(48 * time.Hour)
	for _, doc := range []*document.Document{archive, unprotected} {
		result, report, err := processes.Validate(t.Context(), "", doc, xmldsig.Signatures(doc)[0], chain.Leaf.Raw, at, xades.ValidationEvidence{})
		if report.Selected != xades.ProcessHistorical {
			t.Fatal("different process", report.Selected)
		}
		if doc == archive {
			if result == nil || err != nil || result.Historical.PastSignerTrust() == nil || report.TotalIndication() != "TOTAL-PASSED" {
				t.Fatal("archive", err)
			}
		} else if result != nil || err == nil || report.TotalIndication() != "INDETERMINATE" || report.SubIndication != "OUT_OF_BOUNDS_NO_POE" {
			t.Fatal("missing archive", err)
		}
	}
}

func TestAdESWithTimeEmbeddedBoundaries(t *testing.T) {
	t.Parallel()
	chain, lt, _, _ := preparedLT(t)
	selected := xmldsig.Signatures(lt)[0]
	now := testcert.Now()
	for _, validator := range []*xades.WithTimeValidator{timeValidator(t, chain), validationProcesses(t, testcert.New(t)).WithTime} {
		if result, _, err := validator.ValidateEnveloped(t.Context(), lt, selected, chain.Leaf.Raw, now, xades.ValidationEvidence{}); result != nil || err == nil {
			t.Fatal("foreign trust or default accepted LT")
		}
	}
	cfg := validationProcesses(t, chain)
	over := xades.ValidationEvidence{}
	over.Signer.CRLs = make([][]byte, 300)
	if result, _, err := cfg.WithTime.ValidateEnveloped(t.Context(), lt, selected, chain.Leaf.Raw, now, over); result != nil || !errors.Is(err, pki.ErrLimit) {
		t.Fatal("excess status data", err)
	}
}

func TestAdESSelectionReportsUncheckedSigner(t *testing.T) {
	t.Parallel()
	chain := testcert.New(t)
	current, err := xades.NewValidator(xades.ValidatorConfig{SignerPKI: pki.Config{Roots: [][]byte{chain.Root.Raw}}, AllowUncheckedSignerRevocation: true, MinimumLevel: xades.LevelBB})
	if err != nil {
		t.Fatal(err)
	}
	doc := basicDocument(t, chain)
	processes := xades.ValidationProcesses{Current: current}
	result, report, err := processes.Validate(t.Context(), "", doc, xmldsig.Signatures(doc)[0], chain.Leaf.Raw, testcert.Now(), xades.ValidationEvidence{})
	if err != nil || result == nil || !report.SignerRevocationUnchecked || report.Selected != xades.ProcessCurrent || result.Current.SignerTrust().RevocationStatus() != pki.NotChecked {
		t.Fatal("hidden disabled check", err)
	}
}
