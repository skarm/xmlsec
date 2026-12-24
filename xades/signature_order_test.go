package xades_test

import (
	"bytes"
	"encoding/base64"
	"errors"
	"testing"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/reference"
	"github.com/skarm/xmlsec/xades"
	"github.com/skarm/xmlsec/xmldsig"
)

func checkLocalDigestOrder(t *testing.T) (testcert.Chain, map[string][]byte) {
	t.Helper()
	chain := testcert.New(t)
	doc := basicDocument(t, chain)
	raw := mustXML(t, doc)
	signature := mustSignatureValue(t, doc)
	original := base64.StdEncoding.EncodeToString(signature)
	signature[0] ^= 1
	broken := bytes.Replace(raw, []byte(original), []byte(base64.StdEncoding.EncodeToString(signature)), 1)
	both := bytes.Replace(broken, []byte(">123<"), []byte(">124<"), 1)
	missing := bytes.Replace(both, []byte(`Id="signed-properties"`), []byte(`Id="not-found"`), 1)
	variants := map[string][]byte{"valid": raw, "signature": broken, "both": both, "missing": missing}
	cfg := historicalCounterOptions(t, chain)
	cfg.Baseline.Signature.VerifyLocalDigestsFirst = true
	validator := newHistoricalValidator(t, cfg)
	evidence := xades.ValidationEvidence{Signer: timeOptions(t, chain).Evidence}
	for _, tc := range []struct {
		label, sub, uri string
		err             error
		indication      xades.Indication
	}{
		{"valid", "", "", nil, xades.Passed},
		{"signature", "SIG_CRYPTO_FAILURE", "", xmldsig.ErrSignature, xades.Failed},
		{"both", "HASH_FAILURE", "#invoice-1", xmldsig.ErrDigest, xades.Failed},
		{"missing", "SIGNED_DATA_NOT_FOUND", "#signed-properties", reference.ErrUnresolvedID, xades.Indeterminate},
	} {
		parsed, err := document.Parse(t.Context(), variants[tc.label], document.DefaultLimits())
		if err != nil {
			t.Fatal(err)
		}
		selected := xmldsig.Signatures(parsed)[0]
		for _, mode := range baselineScopes() {
			result, report, err := validator.ValidateProcess(t.Context(), mode, parsed, selected, chain.Leaf.Raw, testcert.Now(), evidence)
			if (result == nil) != (tc.err != nil) || !errors.Is(err, tc.err) || report.Indication() != tc.indication || report.SubIndication() != tc.sub {
				t.Fatal(tc.label, mode, err, report.SubIndication())
			}
			if tc.uri != "" {
				failure, ok := errors.AsType[*xmldsig.ReferenceError](report.Cause())
				if !ok || failure.URI != tc.uri {
					t.Fatal("wrong failed reference", err)
				}
			}
		}
		if tc.label == "both" {
			for _, ordered := range []bool{false, true} {
				want := xmldsig.ErrSignature
				if ordered {
					want = xmldsig.ErrDigest
				}
				if result, err := xades.VerifyBasicEnveloped(t.Context(), parsed, selected, chain.Leaf.Raw, xades.VerifyOptions{VerifyLocalDigestsFirst: ordered}); result != nil || !errors.Is(err, want) {
					t.Fatal("basic verification order", err)
				}
			}
		}
	}
	return chain, variants
}

func TestAdESLocalDigestOrder(t *testing.T) {
	t.Parallel()
	checkLocalDigestOrder(t)
}

func TestAdESLocalDigestIsolation(t *testing.T) {
	t.Parallel()
	chain := testcert.New(t)
	doc := basicDocument(t, chain)
	sig := xmldsig.Signatures(doc)[0]
	opt := xades.VerifyOptions{VerifyLocalDigestsFirst: true, Policy: xmldsig.Policy{MaxCanonicalBytes: 1}}
	if result, err := xades.VerifyBasicEnveloped(t.Context(), doc, sig, chain.Leaf.Raw, opt); result != nil || !errors.Is(err, xmldsig.ErrPolicy) && !errors.Is(err, reference.ErrLimit) {
		t.Fatal("ordered digest exceeded byte budget", err)
	}
	for _, opt := range []xmldsig.SignatureOptions{
		{External: &xmldsig.ExternalReferences{}},
		{OmittedURI: "urn:external"},
		{AllowXPointerSchemes: true},
		{Manifests: xmldsig.ManifestPolicy{AllowExternal: true}},
		{Manifests: xmldsig.ManifestPolicy{AllowTransformed: true}},
		{Processing: reference.Options{AllowXMLDTD: true}},
		{Processing: reference.Options{AllowedTransforms: []string{"urn:custom"}}},
	} {
		opt.VerifyLocalDigestsFirst = true
		opt.AllowUnspecifiedCoverage = true
		result, report, err := xmldsig.VerifySignatureDetailed(t.Context(), doc, sig, chain.Leaf.PublicKey, opt)
		if result != nil || !errors.Is(err, xmldsig.ErrPolicy) || report.SignatureValue != xmldsig.NotChecked || len(report.References) > 0 {
			t.Fatal("unsafe processing started", report, err)
		}
	}
}
