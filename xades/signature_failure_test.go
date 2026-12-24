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

func TestAdESSignatureFailure(t *testing.T) {
	t.Parallel()
	chain := testcert.New(t)
	doc := timedPastDocument(t, chain, testcert.Now(), nil)
	raw := mustXML(t, doc)
	value := mustSignatureValue(t, doc)
	signed := base64.StdEncoding.EncodeToString(value)
	value[0] ^= 1
	timed := timeValidator(t, chain)
	cfg := historicalCounterOptions(t, chain)
	current, err := xades.NewValidator(xades.ValidatorConfig{SignerPKI: cfg.SignerPKI.PKI, TSA: cfg.TSA, MinimumLevel: xades.LevelBT})
	if err != nil {
		t.Fatal(err)
	}

	historical := newHistoricalValidator(t, historicalCounterOptions(t, chain))
	for _, tc := range []struct {
		before, after, sub, uri string
		err                     error
	}{
		{">123<", ">124<", "HASH_FAILURE", "#invoice-1", xmldsig.ErrDigest},
		{"application/xml", "application/pdf", "HASH_FAILURE", "#signed-properties", xmldsig.ErrDigest},
		{signed, base64.StdEncoding.EncodeToString(value), "SIG_CRYPTO_FAILURE", "", xmldsig.ErrSignature},
		{`ID="invoice-1"`, `ID="invoice-2"`, "SIGNED_DATA_NOT_FOUND", "#invoice-1", nil},
	} {
		altered := bytes.Replace(raw, []byte(tc.before), []byte(tc.after), 1)
		if bytes.Equal(raw, altered) {
			t.Fatal("fixture unchanged")
		}
		changed, err := document.Parse(t.Context(), altered, document.DefaultLimits())
		if err != nil {
			t.Fatal(err)
		}
		sig := xmldsig.Signatures(changed)[0]
		got, report, err := historical.Validate(t.Context(), changed, sig, chain.Leaf.Raw, testcert.Now(), xades.ValidationEvidence{})
		want := xades.Failed
		if tc.err == nil {
			want = xades.Indeterminate
		}
		if got != nil || report.Indication() != want || report.SubIndication() != tc.sub || err == nil {
			t.Fatalf("%s: %v %v %v", tc.sub, report.Indication(), report.SubIndication(), err)
		}
		if tc.uri != "" {
			ref, ok := errors.AsType[*xmldsig.ReferenceError](report.Cause())
			if !ok || ref.URI != tc.uri {
				t.Fatalf("reported reference %v, want %s", ref, tc.uri)
			}
		}
		if tc.err == nil {
			if !errors.Is(err, reference.ErrUnresolvedID) || !errors.Is(err, reference.ErrInput) {
				t.Fatal(err)
			}
			continue
		}
		if result, err := current.ValidateEnveloped(t.Context(), changed, sig, chain.Leaf.Raw, testcert.Now(), xades.ValidationEvidence{}); result != nil || !errors.Is(err, tc.err) {
			t.Fatalf("current %s: %v", tc.sub, err)
		}
		result, detail, err := timed.ValidateEnveloped(t.Context(), changed, sig, chain.Leaf.Raw, testcert.Now(), xades.ValidationEvidence{})
		if result != nil || !errors.Is(err, tc.err) || detail.Indication() != xades.Failed || detail.SubIndication() != tc.sub {
			t.Fatalf("%s: %v %v %v", tc.sub, detail.Indication(), detail.SubIndication(), err)
		}
	}
}
