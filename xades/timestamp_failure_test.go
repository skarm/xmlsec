package xades_test

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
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

func TestAdESTimestampOutcomes(t *testing.T) {
	t.Parallel()
	chain := testcert.New(t)
	now := testcert.Now()
	doc := timedPastDocument(t, chain, now, nil)
	raw := mustXML(t, doc)
	sig := xmldsig.Signatures(doc)[0]
	cfg := historicalCounterOptions(t, chain)
	zero := time.Duration(0)
	cfg.MissingTSAAccuracy = &zero
	cfg.RequireAllTimestamps = true
	current, err := xades.NewValidator(xades.ValidatorConfig{SignerPKI: cfg.SignerPKI.PKI, TSA: cfg.TSA, MinimumLevel: xades.LevelBT})
	if err != nil {
		t.Fatal(err)
	}
	timed := timeValidator(t, chain)
	history := newHistoricalValidator(t, cfg)
	material := timeOptions(t, chain).Evidence
	evidence := xades.ValidationEvidence{Signer: material, TSA: material}
	first, err := current.ValidateEnveloped(t.Context(), doc, sig, chain.Leaf.Raw, now, evidence)
	if err != nil {
		t.Fatal(err)
	}
	second, _, err := timed.ValidateEnveloped(t.Context(), doc, sig, chain.Leaf.Raw, now, evidence)
	if err != nil {
		t.Fatal(err)
	}
	_, report, err := history.Validate(t.Context(), doc, sig, chain.Leaf.Raw, now, evidence)
	if err != nil || len(report.Timestamps()) != 1 {
		t.Fatal(err)
	}
	verified := report.Timestamps()[0]
	for _, result := range []*timestamp.Result{first.Timestamps()[0], second.Timestamps()[0]} {
		info := result.Info()
		if !info.GenTime().Equal(now) || !verified.Generation.Equal(now) || verified.ImprintHash != crypto.SHA256 || verified.ImprintHex != hex.EncodeToString(info.Imprint().Digest) || verified.Indication != xades.Passed {
			t.Fatal("missing verified token information")
		}
	}
	token := first.Timestamps()[0].TokenDER()
	altered := bytes.Clone(token)
	altered[len(altered)-1] ^= 1
	request, err := timestamp.CreateRequest(t.Context(), []byte("unrelated"), timestamp.RequestOptions{Policy: tsaPolicy()})
	if err != nil {
		t.Fatal(err)
	}
	other, err := cfg.TSA.Fetch(t.Context(), &localTSA{chain: chain}, request, now, material)
	if err != nil {
		t.Fatal(err)
	}
	for sub, replacement := range map[string][]byte{"HASH_FAILURE": other.TokenDER(), "SIG_CRYPTO_FAILURE": altered} {
		encode := base64.StdEncoding.EncodeToString
		changed, err := document.Parse(t.Context(), bytes.Replace(raw, []byte(encode(token)), []byte(encode(replacement)), 1), document.DefaultLimits())
		if err != nil {
			t.Fatal(err)
		}
		selected := xmldsig.Signatures(changed)[0]
		a, errA := current.ValidateEnveloped(t.Context(), changed, selected, chain.Leaf.Raw, now, evidence)
		b, _, errB := timed.ValidateEnveloped(t.Context(), changed, selected, chain.Leaf.Raw, now, evidence)
		c, diagnostic, errC := history.Validate(t.Context(), changed, selected, chain.Leaf.Raw, now, evidence)
		if a != nil || b != nil || c != nil || errC == nil || len(diagnostic.Timestamps()) != 1 {
			t.Fatal("wrong acceptance", errA, errB, errC)
		}
		id := sha256.Sum256(replacement)
		for _, failure := range []error{errA, errB} {
			item, ok := errors.AsType[*xades.TimestampValidationError](failure)
			if !ok || item.Indication() != xades.Failed || item.SubIndication() != sub || item.Archive() || item.TokenSHA256() != hex.EncodeToString(id[:]) || !errors.Is(failure, xades.ErrTimestamp) {
				t.Fatal(sub, failure)
			}
		}
		rejected := diagnostic.Timestamps()[0]
		if rejected.Indication != xades.Failed || rejected.SubIndication != sub || rejected.ImprintHash != 0 || rejected.ImprintHex != "" || rejected.TokenSHA256 != hex.EncodeToString(id[:]) {
			t.Fatalf("%s: %+v", sub, rejected)
		}
	}
}

func TestAdESTimestampTrustFailure(t *testing.T) {
	t.Parallel()
	chain := testcert.New(t)
	now := testcert.Now()
	doc := timedPastDocument(t, chain, now, nil)
	selected := xmldsig.Signatures(doc)[0]
	cfg := historicalCounterOptions(t, chain)
	current, err := xades.NewValidator(xades.ValidatorConfig{SignerPKI: cfg.SignerPKI.PKI, TSA: cfg.TSA, MinimumLevel: xades.LevelBT})
	if err != nil {
		t.Fatal(err)
	}
	timed := timeValidator(t, chain)
	for _, tc := range []struct {
		sub  string
		crls [][]byte
	}{
		{"TRY_LATER", nil},
		{"", [][]byte{testcert.CRL(t, chain, chain.TSA)}},
	} {
		material := xades.ValidationEvidence{Signer: timeOptions(t, chain).Evidence}
		material.TSA.CRLs = tc.crls
		a, errA := current.ValidateEnveloped(t.Context(), doc, selected, chain.Leaf.Raw, now, material)
		b, _, errB := timed.ValidateEnveloped(t.Context(), doc, selected, chain.Leaf.Raw, now, material)
		if a != nil || b != nil {
			t.Fatal("untrusted TSA")
		}
		for _, failure := range []error{errA, errB} {
			item, ok := errors.AsType[*xades.TimestampValidationError](failure)
			if !ok || item.Indication() != xades.Indeterminate || item.SubIndication() != tc.sub || tc.sub == "" && !errors.Is(failure, pki.ErrRevoked) {
				t.Fatal(tc.sub, failure)
			}
		}
	}
}
