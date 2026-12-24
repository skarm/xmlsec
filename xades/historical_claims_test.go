package xades_test

import (
	"bytes"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/pki"
	"github.com/skarm/xmlsec/reference"
	"github.com/skarm/xmlsec/xades"
	"github.com/skarm/xmlsec/xmldsig"
)

func TestHistoricalClaimConstraints(t *testing.T) {
	t.Parallel()
	chain := testcert.New(t)
	source := input(t)
	now := testcert.Now()
	claimed := now.Add(-time.Hour)
	properties := xades.BaselineProperties{SigningTime: claimed, ProductionPlace: &xades.ProductionPlace{CountryName: "KZ"}, DataObjects: []xades.DataObjectFormat{{ObjectReference: "#data", MIMEType: "application/xml"}}}
	doc, _, err := xades.SignBaseline(t.Context(), source, source.Root(), chain.LeafKey, chain.Leaf.Raw, xades.BaselineSignOptions{
		Template:   xmldsig.SignatureTemplate{SignatureMethod: xmldsig.ECDSASHA256, References: []xmldsig.ReferenceTemplate{{ID: "data", URI: "#invoice-1", Transforms: []reference.Transform{{Algorithm: reference.EnvelopedSignature}}}}},
		Properties: properties,
	})
	if err != nil {
		t.Fatal(err)
	}
	opts := historicalCounterOptions(t, chain)
	material := xades.ValidationEvidence{Signer: pki.Evidence{CRLs: [][]byte{testcert.CRL(t, chain)}}}
	for _, tc := range []struct {
		name   string
		policy xades.HistoricalClaimConstraints
		failed []string
	}{
		{"unconstrained", xades.HistoricalClaimConstraints{}, nil},
		{"inclusive", xades.HistoricalClaimConstraints{SigningTimeFrom: claimed, SigningTimeThrough: claimed, ObjectReference: "#data", MIMEType: "application/xml", CountryName: "KZ"}, nil},
		{"too early", xades.HistoricalClaimConstraints{SigningTimeFrom: claimed.Add(time.Nanosecond)}, []string{"5.2.8.4.2.2"}},
		{"too late", xades.HistoricalClaimConstraints{SigningTimeThrough: claimed.Add(-time.Nanosecond)}, []string{"5.2.8.4.2.2"}},
		{"different reference", xades.HistoricalClaimConstraints{ObjectReference: "#other", MIMEType: "application/xml"}, []string{"5.2.8.4.2.3"}},
		{"different type", xades.HistoricalClaimConstraints{ObjectReference: "#data", MIMEType: "text/plain"}, []string{"5.2.8.4.2.3"}},
		{"different place", xades.HistoricalClaimConstraints{CountryName: "DE"}, []string{"5.2.8.4.2.4"}},
		{"all", xades.HistoricalClaimConstraints{SigningTimeFrom: now, ObjectReference: "#data", MIMEType: "text/plain", CountryName: "DE"}, []string{"5.2.8.4.2.2", "5.2.8.4.2.3", "5.2.8.4.2.4"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			config := opts
			config.Claims = tc.policy
			validator := newHistoricalValidator(t, config)
			config.Claims = xades.HistoricalClaimConstraints{}
			result, report, err := validator.Validate(t.Context(), doc, xmldsig.Signatures(doc)[0], chain.Leaf.Raw, now, material)
			if len(tc.failed) == 0 {
				if err != nil || report.Indication() != xades.Passed || !report.BestSignatureTime().Equal(now) || result.Baseline().ProductionPlace().CountryName != "KZ" || result.Baseline().DataObjects()[0].MIMEType != "application/xml" || result.Baseline().SigningTimeLexical() != claimed.Format(time.RFC3339) {
					t.Fatalf("unexpected claims or best time %s, error %v", report.BestSignatureTime(), err)
				}
				return
			}
			if result != nil || !errors.Is(err, xades.ErrHistoricalConstraint) || report.Indication() != xades.Indeterminate || report.SubIndication() != "SIG_CONSTRAINTS_FAILURE" {
				t.Fatalf("unexpected verdict %v %s %v", report.Indication(), report.SubIndication(), err)
			}
			var failed []string
			for _, step := range report.Steps() {
				if step.SubIndication == report.SubIndication() {
					failed = append(failed, step.Clause)
				}
			}
			if !slices.Equal(failed, tc.failed) {
				t.Fatalf("failed %v, want %v", failed, tc.failed)
			}
		})
	}
	for _, invalid := range []xades.HistoricalClaimConstraints{{SigningTimeFrom: now, SigningTimeThrough: claimed}, {MIMEType: "text/plain"}, {ObjectReference: "#data"}, {ObjectReference: "data", MIMEType: "text/plain"}} {
		opts.Claims = invalid
		if _, err := xades.NewHistoricalValidator(opts); !errors.Is(err, xades.ErrProfile) {
			t.Fatalf("invalid config %+v: %v", invalid, err)
		}
	}
}

func TestHistoricalPlainCounterCannotSupplyClaims(t *testing.T) {
	t.Parallel()
	chain := testcert.New(t)
	doc := historicalCounterFixture(t, chain, false, false, false)
	cfg := historicalCounterOptions(t, chain)
	child := cfg
	child.Claims = xades.HistoricalClaimConstraints{SigningTimeFrom: testcert.Now().Add(-time.Hour), CountryName: "KZ", ObjectReference: "#data", MIMEType: "application/xml"}
	cfg.CounterSignatures = &xades.HistoricalCounterSignaturePolicy{Require: true, Validator: newHistoricalValidator(t, child)}
	material := pki.Evidence{CRLs: [][]byte{testcert.CRL(t, chain)}}
	sigs := xmldsig.Signatures(doc)
	evidence := xades.ValidationEvidence{Signer: material, CounterSignatures: []xades.HistoricalCounterSignatureEvidence{{Signature: sigs[1], CertificateDER: chain.Leaf.Raw, Signer: material}}}
	result, report, err := newHistoricalValidator(t, cfg).Validate(t.Context(), doc, sigs[0], chain.Leaf.Raw, testcert.Now(), evidence)
	if result != nil || !errors.Is(err, xades.ErrHistoricalConstraint) || len(report.CounterSignatures()) != 1 || report.CounterSignatures()[0].Report.SubIndication() != "SIG_CONSTRAINTS_FAILURE" {
		t.Fatalf("counter result: %v, %v", report.CounterSignatures(), err)
	}
}

func TestHistoricalClaimCannotRecoverExpiredSigner(t *testing.T) {
	t.Parallel()
	chain, archived, unprotected, tsa := historicalArchivePair(t)
	zero := time.Duration(0)
	cfg := historicalCounterOptions(t, chain)
	cfg.TSA = tsa
	cfg.RequireAllTimestamps = true
	cfg.MissingTSAAccuracy = &zero
	cfg.Baseline.Signature.IDAttribute = document.Name{Local: "ID"}
	cfg.Claims = xades.HistoricalClaimConstraints{SigningTimeFrom: testcert.Now(), SigningTimeThrough: testcert.Now()}
	validator := newHistoricalValidator(t, cfg)
	at := testcert.Now().Add(48 * time.Hour)
	result, report, err := validator.Validate(t.Context(), archived, xmldsig.Signatures(archived)[0], chain.Leaf.Raw, at, xades.ValidationEvidence{})
	if err != nil || result == nil || result.PastSignerTrust() == nil || !report.BestSignatureTime().Equal(testcert.Now().Add(-time.Second)) {
		t.Fatalf("archived signature: %v, best time %s", err, report.BestSignatureTime())
	}
	if !bytes.Equal(mustSignatureValue(t, archived), mustSignatureValue(t, unprotected)) {
		t.Fatal("different signatures")
	}
	result, report, err = validator.Validate(t.Context(), unprotected, xmldsig.Signatures(unprotected)[0], chain.Leaf.Raw, at, xades.ValidationEvidence{})
	if result != nil || err == nil || report.Indication() != xades.Indeterminate || report.SubIndication() != "OUT_OF_BOUNDS_NO_POE" {
		t.Fatalf("missing archive: %v %s %v", report.Indication(), report.SubIndication(), err)
	}
}
