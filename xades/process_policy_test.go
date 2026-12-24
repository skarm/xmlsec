package xades_test

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/pki"
	"github.com/skarm/xmlsec/timestamp"
	"github.com/skarm/xmlsec/xades"
	"github.com/skarm/xmlsec/xmldsig"
)

func timedPolicyDocuments(t *testing.T, chain testcert.Chain) map[string]*document.Document {
	t.Helper()
	docs := map[string]*document.Document{}
	now := testcert.Now()
	for _, id := range []string{"absent", "implied", "kz", "de", "unknown", "missing", "changed"} {
		var policy *xades.BasicSignaturePolicy
		if id == "implied" {
			policy = &xades.BasicSignaturePolicy{}
		} else if id != "absent" {
			policy = &xades.BasicSignaturePolicy{ID: xades.CreationPolicyID{Identifier: "urn:policy:" + id}, Document: []byte("signed rules")}
		}
		place := xades.ProductionPlace{CountryName: "KZ"}
		base, _, err := xades.SignBasicEnveloped(t.Context(), input(t), chain.LeafKey, chain.Leaf.Raw, xades.SignOptions{SignatureMethod: xmldsig.ECDSASHA256, ClaimedSigningTime: now.Add(-time.Second), ProductionPlace: place, SignaturePolicy: policy})
		if err != nil {
			t.Fatal(id, err)
		}
		opts := timeOptions(t, chain)
		opts.Basic.Claims.ProductionPlace = place
		opts.Basic.AllowSignaturePolicy = true
		opts.Basic.PolicyDocument = []byte("signed rules")
		doc, _, err := xades.AddSignatureTimestamp(t.Context(), base, xmldsig.Signatures(base)[0], chain.Leaf.Raw, datedTSA{chain, now, nil}, xades.AddTimestampOptions{Validation: opts, Request: timestamp.RequestOptions{Policy: tsaPolicy()}})
		if err != nil {
			t.Fatal(id, err)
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

func checkProcessPolicies(t *testing.T, chain testcert.Chain) map[string]*document.Document {
	t.Helper()
	opts := timeOptions(t, chain)
	trust := pki.Config{Roots: [][]byte{chain.Root.Raw}, Revocation: pki.RequireCRL}
	local := func(country string, raw []byte) xades.ValidationProcesses {
		t.Helper()
		basic := xades.VerifyOptions{AllowSignaturePolicy: true, PolicyDocument: raw, Claims: xades.BasicClaimConstraints{ProductionPlace: xades.ProductionPlace{CountryName: country}}}
		current, err := xades.NewValidator(xades.ValidatorConfig{Basic: basic, SignerPKI: trust, TSA: opts.TSA, MinimumLevel: xades.LevelBT})
		if err != nil {
			t.Fatal(err)
		}
		timed, err := xades.NewWithTimeValidator(xades.WithTimeConfig{Basic: basic, SignerPKI: trust, TSA: opts.TSA, AllowEmbeddedValidationData: true})
		if err != nil {
			t.Fatal(err)
		}
		return xades.ValidationProcesses{Current: current, WithTime: timed}
	}
	rules := []byte("signed rules")
	defaults := local("KZ", rules)
	mapping := map[xades.CreationPolicyID]xades.ValidationProcesses{
		{Identifier: "urn:policy:kz"}:      defaults,
		{Identifier: "urn:policy:de"}:      local("DE", rules),
		{Identifier: "urn:policy:missing"}: local("KZ", nil),
		{Identifier: "urn:policy:changed"}: local("KZ", []byte("changed rules")),
	}
	selected, err := xades.NewValidationPolicies(defaults, mapping, false)
	if err != nil {
		t.Fatal(err)
	}
	clear(mapping)
	clear(rules)
	docs := timedPolicyDocuments(t, chain)
	material := xades.ValidationEvidence{Signer: opts.Evidence, TSA: opts.Evidence}
	for _, tc := range []struct {
		id, sub string
		failure error
	}{
		{"absent", "", nil},
		{"implied", "", nil},
		{"kz", "", nil},
		{"de", "SIG_CONSTRAINTS_FAILURE", xades.ErrProductionPlace},
		{"unknown", "POLICY_PROCESSING_ERROR", xades.ErrPolicyProcessing},
		{"missing", "SIGNATURE_POLICY_NOT_AVAILABLE", xades.ErrPolicyUnavailable},
		{"changed", "POLICY_PROCESSING_ERROR", xades.ErrPolicyProcessing},
		{"tampered", "HASH_FAILURE", xmldsig.ErrDigest},
	} {
		doc := docs[tc.id]
		for _, mode := range []xades.ValidationProcess{xades.ProcessCurrent, xades.ProcessWithTime} {
			result, report, err := selected.Validate(t.Context(), mode, doc, xmldsig.Signatures(doc)[0], chain.Leaf.Raw, testcert.Now(), material)
			if !errors.Is(err, tc.failure) || report.SubIndication != tc.sub || (result == nil) != (tc.failure != nil) || report.Selected != mode {
				t.Fatal(tc.id, mode, err, report)
			}
			if tc.id == "kz" {
				basic := result.Current.Basic()
				if mode == xades.ProcessWithTime {
					basic = result.WithTime.Basic()
				}
				if basic.CreationPolicy().Identifier != "urn:policy:kz" {
					t.Fatal("wrong policy")
				}
			}
		}
	}
	fallback, err := xades.NewValidationPolicies(defaults, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	doc := docs["unknown"]
	if result, _, err := fallback.Validate(t.Context(), "", doc, xmldsig.Signatures(doc)[0], chain.Leaf.Raw, testcert.Now(), material); err != nil || result.WithTime == nil {
		t.Fatal(err)
	}
	mapping[xades.CreationPolicyID{Identifier: "urn:policy:weaker"}] = xades.ValidationProcesses{Current: defaults.Current}
	if _, err := xades.NewValidationPolicies(defaults, mapping, false); !errors.Is(err, xades.ErrProfile) {
		t.Fatal("weaker mapped process", err)
	}
	return docs
}

func TestAdESProcessPolicies(t *testing.T) {
	t.Parallel()
	checkProcessPolicies(t, testcert.New(t))
}
