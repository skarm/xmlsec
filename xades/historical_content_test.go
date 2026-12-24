package xades_test

import (
	"crypto/x509"
	"errors"
	"testing"
	"time"

	"github.com/skarm/xmlsec/c14n"
	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/pki"
	"github.com/skarm/xmlsec/reference"
	"github.com/skarm/xmlsec/timestamp"
	"github.com/skarm/xmlsec/xades"
	"github.com/skarm/xmlsec/xmldsig"
)

func signedContentDocument(t *testing.T, chain testcert.Chain, individual, valid bool) *document.Document {
	t.Helper()
	source := input(t)
	tsa := timeOptions(t, chain)
	raw := []byte(`<invoice xmlns="urn:test:invoice" ID="invoice-1"><Amount>123</Amount></invoice>`)
	if !valid {
		raw = []byte("unrelated object")
	}
	request, err := timestamp.CreateRequest(t.Context(), raw, timestamp.RequestOptions{Policy: tsaPolicy()})
	if err != nil {
		t.Fatal(err)
	}
	token, err := tsa.TSA.Fetch(t.Context(), &localTSA{chain: chain}, request, tsa.At, tsa.Evidence)
	if err != nil {
		t.Fatal(err)
	}
	stamp := xades.DataTimestampProperty{TokenDER: token.TokenDER(), Individual: individual}
	if individual {
		stamp.ObjectReferences = []string{"#data"}
	}
	doc, _, err := xades.SignBaseline(t.Context(), source, source.Root(), chain.LeafKey, chain.Leaf.Raw, xades.BaselineSignOptions{
		Template:   xmldsig.SignatureTemplate{SignatureMethod: xmldsig.ECDSASHA256, References: []xmldsig.ReferenceTemplate{{ID: "data", URI: "#invoice-1", Transforms: []reference.Transform{{Algorithm: reference.EnvelopedSignature}, {Algorithm: c14n.Exclusive}}}}},
		Properties: xades.BaselineProperties{SigningTime: testcert.Now().Add(time.Second), DataTimestamps: []xades.DataTimestampProperty{stamp}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return doc
}

func checkHistoricalContent(t *testing.T, chain testcert.Chain, individual, valid bool) []byte {
	t.Helper()
	doc := signedContentDocument(t, chain, individual, valid)
	tsa := timeOptions(t, chain)
	at := testcert.Now().Add(2 * time.Second)
	zero := time.Duration(0)
	cfg := historicalCounterOptions(t, chain)
	cfg.MissingTSAAccuracy = &zero
	cfg.RequireDataTimestamp = true
	evidence := xades.ValidationEvidence{Signer: tsa.Evidence, TSA: tsa.Evidence}
	for _, strict := range []bool{false, true} {
		cfg.RequireAllTimestamps = strict
		for _, mode := range baselineScopes() {
			trusted, report, err := newHistoricalValidator(t, cfg).ValidateProcess(t.Context(), mode, doc, xmldsig.Signatures(doc)[0], chain.Leaf.Raw, at, evidence)
			if len(report.Timestamps()) != 1 || !report.Timestamps()[0].Content {
				t.Fatal("missing content diagnostic", err)
			}
			if valid {
				if err != nil || trusted == nil || !report.BestSignatureTime().Equal(at) || report.Timestamps()[0].Indication != xades.Passed {
					t.Fatal("content proof affected signature time", err)
				}
			} else if !errors.Is(err, xades.ErrHistoricalConstraint) || trusted != nil || report.Indication() != xades.Indeterminate || report.SubIndication() != "SIG_CONSTRAINTS_FAILURE" || report.Timestamps()[0].SubIndication != "HASH_FAILURE" {
				t.Fatal("missing constraint or imprint diagnostic", err)
			}
		}
	}
	return mustXML(t, doc)
}

func TestHistoricalDataTimestampConstraint(t *testing.T) {
	t.Parallel()
	chain := testcert.New(t)
	for _, individual := range []bool{true, false} {
		for _, valid := range []bool{true, false} {
			checkHistoricalContent(t, chain, individual, valid)
		}
	}
	cfg := historicalCounterOptions(t, chain)
	cfg.RequireDataTimestamp = true
	doc := timedPastDocument(t, chain, testcert.Now(), nil)
	material := timeOptions(t, chain).Evidence
	for _, mode := range baselineScopes() {
		result, report, err := newHistoricalValidator(t, cfg).ValidateProcess(t.Context(), mode, doc, xmldsig.Signatures(doc)[0], chain.Leaf.Raw, testcert.Now(), xades.ValidationEvidence{Signer: material, TSA: material})
		if result != nil || !errors.Is(err, xades.ErrHistoricalConstraint) || report.SubIndication() != "SIG_CONSTRAINTS_FAILURE" {
			t.Fatal("signature timestamp supplied missing content time", err)
		}
	}
}

func checkContentCutoff(t *testing.T, c testcert.Chain, raw []byte) []byte {
	t.Helper()
	doc, err := document.Parse(t.Context(), raw, document.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	sig := xmldsig.Signatures(doc)[0]
	cfg := historicalCounterOptions(t, c)
	zero := time.Duration(0)
	cfg.MissingTSAAccuracy = &zero
	cfg.Baseline.Signature.VerifyLocalDigestsFirst = true
	validator := newHistoricalValidator(t, cfg)
	now := testcert.Now()
	at := now.Add(2 * time.Minute)
	var selected []byte
	for _, delta := range []time.Duration{-time.Second, 0, time.Second} {
		entry := x509.RevocationListEntry{SerialNumber: c.Leaf.SerialNumber, RevocationTime: now.Add(delta), ReasonCode: 1}
		crl := datedCRL(t, c, at, 2, entry)
		if delta < 0 {
			selected = crl
		}
		evidence := xades.ValidationEvidence{Signer: pki.Evidence{CRLs: [][]byte{crl}}, TSA: timeOptions(t, c).Evidence}
		for _, mode := range baselineScopes() {
			result, report, err := validator.ValidateProcess(t.Context(), mode, doc, sig, c.Leaf.Raw, at, evidence)
			if result != nil || err == nil || len(report.Timestamps()) != 1 || report.Timestamps()[0].Indication != xades.Passed || !report.Timestamps()[0].Generation.Equal(now) {
				t.Fatal(mode, delta, err, report.Timestamps())
			}
			if delta < 0 {
				if report.Indication() != xades.Failed || report.SubIndication() != "REVOKED" {
					t.Fatal(mode, delta, report.Indication(), report.SubIndication())
				}
			} else if report.Indication() != xades.Indeterminate || report.SubIndication() != "REVOKED_NO_POE" {
				t.Fatal(mode, delta, report.Indication(), report.SubIndication())
			}
		}
	}
	return selected
}

func TestHistoricalContentCutoff(t *testing.T) {
	t.Parallel()
	c := testcert.New(t)
	checkContentCutoff(t, c, checkHistoricalContent(t, c, false, true))
}

func TestHistoricalLateSignedContent(t *testing.T) {
	t.Parallel()
	c := expiredChain(t)
	doc := signedContentDocument(t, c, false, true)
	cfg := historicalCounterOptions(t, c)
	zero := time.Duration(0)
	cfg.MissingTSAAccuracy = &zero
	validator := newHistoricalValidator(t, cfg)
	now := testcert.Now().Add(time.Minute)
	for _, cutoff := range []time.Time{{}, c.Leaf.NotAfter} {
		evidence := xades.ValidationEvidence{Signer: pki.Evidence{CRLs: [][]byte{retainedCRL(t, c, cutoff)}}, TSA: timeOptions(t, c).Evidence}
		for _, mode := range baselineScopes() {
			result, report, err := validator.ValidateProcess(t.Context(), mode, doc, xmldsig.Signatures(doc)[0], c.Leaf.Raw, now, evidence)
			if result != nil || err == nil || report.Indication() != xades.Failed || report.SubIndication() != "EXPIRED" {
				t.Fatal(mode, cutoff, err, report.SubIndication())
			}
		}
	}
}
