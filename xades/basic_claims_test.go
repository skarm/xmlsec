package xades_test

import (
	"errors"
	"testing"
	"time"

	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/pki"
	"github.com/skarm/xmlsec/timestamp"
	"github.com/skarm/xmlsec/xades"
	"github.com/skarm/xmlsec/xmldsig"
)

func checkTimedClaims(t *testing.T) ([]byte, testcert.Chain) {
	t.Helper()
	chain := testcert.New(t)
	now := testcert.Now()
	claimed := now.Add(-time.Second)
	doc := timedPastDocument(t, chain, now, nil)
	selected := xmldsig.Signatures(doc)[0]
	opts := timeOptions(t, chain)
	material := xades.ValidationEvidence{Signer: opts.Evidence, TSA: opts.Evidence}
	trust := pki.Config{Roots: [][]byte{chain.Root.Raw}, Revocation: pki.RequireCRL}
	for _, tc := range []struct {
		claims                 xades.BasicClaimConstraints
		wrongTime, wrongFormat bool
	}{
		{xades.BasicClaimConstraints{}, false, false},
		{xades.BasicClaimConstraints{SigningTimeFrom: claimed, SigningTimeThrough: claimed, ObjectReference: "#data-reference", MIMEType: "application/xml"}, false, false},
		{xades.BasicClaimConstraints{SigningTimeFrom: claimed.Add(time.Nanosecond)}, true, false},
		{xades.BasicClaimConstraints{SigningTimeThrough: claimed.Add(-time.Nanosecond)}, true, false},
		{xades.BasicClaimConstraints{ObjectReference: "#invoice-1"}, false, true},
		{xades.BasicClaimConstraints{MIMEType: "application/pdf"}, false, true},
		{xades.BasicClaimConstraints{SigningTimeThrough: claimed.Add(-time.Nanosecond), MIMEType: "text/plain"}, true, true},
	} {
		basic := xades.VerifyOptions{Claims: tc.claims}
		current, err := xades.NewValidator(xades.ValidatorConfig{Basic: basic, SignerPKI: trust, TSA: opts.TSA, MinimumLevel: xades.LevelBT})
		if err != nil {
			t.Fatal(err)
		}
		timed, err := xades.NewWithTimeValidator(xades.WithTimeConfig{Basic: basic, SignerPKI: trust, TSA: opts.TSA})
		if err != nil {
			t.Fatal(err)
		}
		first, a := current.ValidateEnveloped(t.Context(), doc, selected, chain.Leaf.Raw, now, material)
		second, report, b := timed.ValidateEnveloped(t.Context(), doc, selected, chain.Leaf.Raw, now, material)
		if tc.wrongTime || tc.wrongFormat {
			if first != nil || second != nil || report.Indication() != xades.Indeterminate || report.SubIndication() != "SIG_CONSTRAINTS_FAILURE" {
				t.Fatalf("incorrect result for %+v", tc)
			}
			for _, failure := range []error{a, b, report.Cause()} {
				if errors.Is(failure, xades.ErrClaimedSigningTime) != tc.wrongTime || errors.Is(failure, xades.ErrDataObjectFormat) != tc.wrongFormat {
					t.Fatalf("wrong reason for %+v: %v", tc, failure)
				}
			}
			continue
		}
		if a != nil || b != nil || report.Indication() != xades.Passed || !report.ProofTime().Equal(now) || !first.VerificationTime().Equal(now) {
			t.Fatalf("current=%v with-time=%v proof=%v", a, b, report.ProofTime())
		}
		for _, result := range []*xades.BasicResult{first.Basic(), second.Basic()} {
			if result.MIMEType() != "application/xml" || !result.ClaimedSigningTime().Equal(claimed) {
				t.Fatal("missing claims")
			}
		}
	}
	current, err := xades.NewValidator(xades.ValidatorConfig{SignerPKI: trust, TSA: opts.TSA, MinimumLevel: xades.LevelBT})
	if err != nil {
		t.Fatal(err)
	}
	timed, err := xades.NewWithTimeValidator(xades.WithTimeConfig{SignerPKI: trust, TSA: opts.TSA})
	if err != nil {
		t.Fatal(err)
	}
	expired := now.Add(48 * time.Hour)
	if currentResult, err := current.ValidateEnveloped(t.Context(), doc, selected, chain.Leaf.Raw, expired, material); err == nil || currentResult != nil {
		t.Fatal("expired signer accepted")
	}
	if timedResult, report, err := timed.ValidateEnveloped(t.Context(), doc, selected, chain.Leaf.Raw, expired, material); err == nil || timedResult != nil || report.Indication() != xades.Indeterminate {
		t.Fatal("expired TSA accepted")
	}
	for _, invalid := range []xades.BasicClaimConstraints{{SigningTimeFrom: now, SigningTimeThrough: claimed}, {ObjectReference: "data"}, {MIMEType: "!!"}} {
		basic := xades.VerifyOptions{Claims: invalid}
		if _, err := xades.NewValidator(xades.ValidatorConfig{Basic: basic, SignerPKI: trust, TSA: opts.TSA, MinimumLevel: xades.LevelBT}); !errors.Is(err, xades.ErrProfile) {
			t.Fatal(err)
		}
		if _, err := xades.NewWithTimeValidator(xades.WithTimeConfig{Basic: basic, SignerPKI: trust, TSA: opts.TSA}); !errors.Is(err, xades.ErrProfile) {
			t.Fatal(err)
		}
	}
	return mustXML(t, doc), chain
}

func TestAdESCurrentAndWithTimeClaims(t *testing.T) {
	t.Parallel()
	checkTimedClaims(t)
}

func TestAdESCurrentAndWithTimePlace(t *testing.T) {
	t.Parallel()
	checkTimedPlace(t, testcert.New(t))
}

func checkTimedPlace(t *testing.T, chain testcert.Chain) []byte {
	t.Helper()
	now := testcert.Now()
	place := xades.ProductionPlace{City: "Almaty", CountryName: "KZ"}
	base, signed, err := xades.SignBasicEnveloped(t.Context(), input(t), chain.LeafKey, chain.Leaf.Raw, xades.SignOptions{SignatureMethod: xmldsig.ECDSASHA256, ClaimedSigningTime: now.Add(-time.Second), ProductionPlace: place})
	if err != nil || signed.ClaimedProductionPlace() != place {
		t.Fatal(err)
	}
	if _, err := xades.VerifyBasicEnveloped(t.Context(), base, xmldsig.Signatures(base)[0], chain.Leaf.Raw, xades.VerifyOptions{}); !errors.Is(err, xades.ErrProfile) {
		t.Fatal("default profile widened", err)
	}
	opts := timeOptions(t, chain)
	visible, err := xades.VerifyBasicEnveloped(t.Context(), base, xmldsig.Signatures(base)[0], chain.Leaf.Raw, xades.VerifyOptions{Claims: xades.BasicClaimConstraints{AllowProductionPlace: true}})
	if err != nil || visible.ClaimedProductionPlace() != place {
		t.Fatal("unfiltered signed place unavailable", err)
	}
	opts.Basic.Claims.ProductionPlace = place
	timed, _, err := xades.AddSignatureTimestamp(t.Context(), base, xmldsig.Signatures(base)[0], chain.Leaf.Raw, datedTSA{chain, now, nil}, xades.AddTimestampOptions{Validation: opts, Request: timestamp.RequestOptions{Policy: tsaPolicy()}})
	if err != nil {
		t.Fatal(err)
	}
	trust := pki.Config{Roots: [][]byte{chain.Root.Raw}, Revocation: pki.RequireCRL}
	evidence := xades.ValidationEvidence{Signer: opts.Evidence, TSA: opts.Evidence}
	for _, tc := range []struct {
		country string
		absent  bool
	}{{"KZ", false}, {"DE", false}, {"KZ", true}} {
		doc := timed
		if tc.absent {
			doc = timedPastDocument(t, chain, now, nil)
		}
		basic := opts.Basic
		basic.Claims.ProductionPlace.CountryName = tc.country
		current, err := xades.NewValidator(xades.ValidatorConfig{Basic: basic, SignerPKI: trust, TSA: opts.TSA, MinimumLevel: xades.LevelBT})
		if err != nil {
			t.Fatal(err)
		}
		withTime, err := xades.NewWithTimeValidator(xades.WithTimeConfig{Basic: basic, SignerPKI: trust, TSA: opts.TSA, AllowEmbeddedValidationData: true})
		if err != nil {
			t.Fatal(err)
		}
		processes := xades.ValidationProcesses{Current: current, WithTime: withTime}
		for _, mode := range []xades.ValidationProcess{xades.ProcessCurrent, xades.ProcessWithTime} {
			result, report, err := processes.Validate(t.Context(), mode, doc, xmldsig.Signatures(doc)[0], chain.Leaf.Raw, now, evidence)
			if tc.absent || tc.country != "KZ" {
				if result != nil || !errors.Is(err, xades.ErrProductionPlace) || report.SubIndication != "SIG_CONSTRAINTS_FAILURE" || report.Indication != xades.Indeterminate {
					t.Fatal(mode, tc, err, report)
				}
				continue
			}
			if err != nil || result == nil || report.Indication != xades.Passed {
				t.Fatal(mode, tc, err)
			}
			if mode == xades.ProcessWithTime && result.WithTime.Basic().ClaimedProductionPlace() != place || mode == xades.ProcessCurrent && result.Current.Basic().ClaimedProductionPlace() != place {
				t.Fatal(mode, "wrong place")
			}
		}
	}
	return mustXML(t, timed)
}
