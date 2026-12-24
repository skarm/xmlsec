package xades_test

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/pki"
	"github.com/skarm/xmlsec/reference"
	"github.com/skarm/xmlsec/xades"
	"github.com/skarm/xmlsec/xmldsig"
)

func policyDocuments(t *testing.T, chain testcert.Chain) map[string]*document.Document {
	t.Helper()
	docs := map[string]*document.Document{}
	for _, id := range []string{"absent", "implied", "kz", "de", "unknown", "missing", "changed"} {
		var policy *xades.SignaturePolicy
		if id == "implied" {
			policy = &xades.SignaturePolicy{Implied: true}
		} else if id != "absent" {
			policy = &xades.SignaturePolicy{Identifier: xades.ObjectIdentifier{Identifier: "urn:policy:" + id}}
		}
		source := input(t)
		doc, _, err := xades.SignBaseline(t.Context(), source, source.Root(), chain.LeafKey, chain.Leaf.Raw, xades.BaselineSignOptions{
			Template:   xmldsig.SignatureTemplate{SignatureMethod: xmldsig.ECDSASHA256, References: []xmldsig.ReferenceTemplate{{ID: "data", URI: "#invoice-1", Transforms: []reference.Transform{{Algorithm: reference.EnvelopedSignature}}}}},
			Properties: xades.BaselineProperties{SigningTime: testcert.Now(), ProductionPlace: &xades.ProductionPlace{CountryName: "KZ"}, Policy: policy},
			Validation: xades.BaselineVerifyOptions{PolicyDocument: []byte("signed rules")},
		})
		if err != nil {
			t.Fatal(err)
		}
		docs[id] = doc
	}
	raw := bytes.Replace(mustXML(t, docs["de"]), []byte("urn:policy:de"), []byte("urn:policy:kz"), 1)
	changed, err := document.Parse(t.Context(), raw, document.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	docs["tampered"] = changed
	return docs
}

func checkHistoricalPolicyMapping(t *testing.T, chain testcert.Chain) map[string]*document.Document {
	t.Helper()
	local := func(country string, raw []byte) *xades.HistoricalValidator {
		t.Helper()
		cfg := historicalCounterOptions(t, chain)
		cfg.Claims.CountryName = country
		cfg.Baseline.Signature.VerifyLocalDigestsFirst = true
		cfg.Baseline.PolicyDocument = raw
		return newHistoricalValidator(t, cfg)
	}
	rules := []byte("signed rules")
	defaults := local("KZ", rules)
	mapping := map[xades.CreationPolicyID]*xades.HistoricalValidator{
		{Identifier: "urn:policy:kz"}:      defaults,
		{Identifier: "urn:policy:de"}:      local("DE", rules),
		{Identifier: "urn:policy:missing"}: local("KZ", nil),
		{Identifier: "urn:policy:changed"}: local("KZ", []byte("changed rules")),
	}
	selected, err := xades.NewHistoricalPolicies(defaults, mapping, false)
	if err != nil {
		t.Fatal(err)
	}
	clear(mapping)
	clear(rules)
	docs := policyDocuments(t, chain)
	material := xades.ValidationEvidence{Signer: pki.Evidence{CRLs: [][]byte{testcert.CRL(t, chain)}}}
	for _, tc := range []struct {
		id, sub string
		failure error
	}{
		{"absent", "", nil},
		{"implied", "", nil},
		{"kz", "", nil},
		{"de", "SIG_CONSTRAINTS_FAILURE", xades.ErrHistoricalConstraint},
		{"unknown", "POLICY_PROCESSING_ERROR", xades.ErrPolicyProcessing},
		{"missing", "SIGNATURE_POLICY_NOT_AVAILABLE", xades.ErrPolicyUnavailable},
		{"changed", "POLICY_PROCESSING_ERROR", xades.ErrPolicyProcessing},
		{"tampered", "HASH_FAILURE", xmldsig.ErrDigest},
	} {
		doc := docs[tc.id]
		for _, mode := range baselineScopes() {
			signed, assessment, failure := selected.ValidateProcess(t.Context(), "local-policy-v1", mode, doc, xmldsig.Signatures(doc)[0], chain.Leaf.Raw, testcert.Now(), material)
			view := assessment.Presentation()
			if view.PolicyID != "local-policy-v1" || assessment.Selected != mode || !errors.Is(failure, tc.failure) || assessment.SubIndication != tc.sub || (signed == nil) != (tc.failure != nil) {
				t.Fatal(mode, tc.id, failure, assessment)
			}
			switch {
			case tc.failure == nil:
				if view.Total != "TOTAL-PASSED" || len(view.SignerChainDER) != 2 || len(view.SignerStatus) != 1 || len(view.SignedAttributes) == 0 {
					t.Fatal(mode, tc.id, "incomplete report")
				}
			case tc.sub == "HASH_FAILURE":
				if view.Total != "TOTAL-FAILED" || view.Failure == nil || len(view.SignerChainDER) != 0 {
					t.Fatal(mode, tc.id, "missing failure")
				}
			default:
				if view.Total != "INDETERMINATE" || view.Recovery == "" || len(view.SignerChainDER) != 0 {
					t.Fatal(mode, tc.id, "missing reason")
				}
			}
		}
		result, report, err := selected.Validate(t.Context(), doc, xmldsig.Signatures(doc)[0], chain.Leaf.Raw, testcert.Now(), material)
		if !errors.Is(err, tc.failure) || report.SubIndication() != tc.sub || (result == nil) != (tc.failure != nil) {
			t.Fatalf("%s: %v %v", tc.id, err, report.SubIndication())
		}
		if tc.id == "kz" || tc.id == "de" {
			if report.CreationPolicy().Identifier != "urn:policy:"+tc.id {
				t.Fatal("missing policy")
			}
		} else if report.CreationPolicy().Identifier != "" {
			t.Fatal("unverified policy", tc.id)
		}
	}
	fallback, err := xades.NewHistoricalPolicies(defaults, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	doc := docs["unknown"]
	if result, report, err := fallback.Validate(t.Context(), doc, xmldsig.Signatures(doc)[0], chain.Leaf.Raw, testcert.Now(), material); err != nil || result == nil || report.CreationPolicy().Identifier != "urn:policy:unknown" {
		t.Fatal(err)
	}
	return docs
}

func TestHistoricalPolicyMapping(t *testing.T) {
	t.Parallel()
	chain := testcert.New(t)
	checkHistoricalPolicyMapping(t, chain)
	defaults := newHistoricalValidator(t, historicalCounterOptions(t, chain))
	for _, mapping := range []map[xades.CreationPolicyID]*xades.HistoricalValidator{{{}: defaults}, {{Identifier: "urn:policy"}: nil}, {{Identifier: "urn:policy", Qualifier: "bad"}: defaults}} {
		if result, err := xades.NewHistoricalPolicies(defaults, mapping, false); err == nil || result != nil {
			t.Fatal("invalid mapping")
		}
	}
}

func TestHistoricalValidationReport(t *testing.T) {
	t.Parallel()
	c := testcert.New(t)
	cfg := historicalCounterOptions(t, c)
	cfg.Baseline.Signature.VerifyLocalDigestsFirst = true
	validator := newHistoricalValidator(t, cfg)
	policy, err := xades.NewHistoricalPolicies(validator, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	doc := basicDocument(t, c)
	changed, err := document.Parse(t.Context(), bytes.Replace(mustXML(t, doc), []byte(">123<"), []byte(">124<"), 1), document.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	now := testcert.Now()
	crl := datedCRL(t, c, now, 2)
	extra := datedCRL(t, c, now.Add(-time.Hour), 1)
	for _, mode := range baselineScopes() {
		for _, tc := range []struct {
			doc    *document.Document
			status [][]byte
			total  string
		}{
			{doc, nil, "INDETERMINATE"},
			{doc, [][]byte{crl}, "TOTAL-PASSED"},
			{doc, [][]byte{extra, crl}, "TOTAL-PASSED"},
			{changed, nil, "TOTAL-FAILED"},
			{changed, [][]byte{extra, crl}, "TOTAL-FAILED"},
		} {
			for range 2 {
				result, report, err := policy.ValidateProcess(t.Context(), "offline", mode, tc.doc, xmldsig.Signatures(tc.doc)[0], c.Leaf.Raw, now, xades.ValidationEvidence{Signer: pki.Evidence{CRLs: tc.status}})
				view := report.Presentation()
				if view.Total != tc.total || (result != nil) != (tc.total == "TOTAL-PASSED") || (err == nil) != (result != nil) || view.PolicyID != "offline" || view.Report.Selected != mode || !view.VerificationTime.Equal(now) {
					t.Fatal(mode, tc.total, view.Total, err)
				}
				if result == nil && (len(view.SignerChainDER) != 0 || report.Cause == nil || report.SubIndication == "") {
					t.Fatal("missing diagnostic", mode, tc.total)
				}
			}
		}
		if result, report, err := policy.ValidateProcess(t.Context(), "", mode, doc, xmldsig.Signatures(doc)[0], c.Leaf.Raw, now, xades.ValidationEvidence{}); result != nil || !errors.Is(err, xades.ErrProfile) || report.TotalIndication() != "INDETERMINATE" {
			t.Fatal(mode, err)
		}
	}
}
