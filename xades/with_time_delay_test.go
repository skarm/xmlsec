package xades_test

import (
	"errors"
	"testing"
	"time"

	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/pki"
	"github.com/skarm/xmlsec/xades"
	"github.com/skarm/xmlsec/xmldsig"
)

func TestAdESWithTimeTimestampDelay(t *testing.T) {
	t.Parallel()
	chain := testcert.New(t)
	now := testcert.Now()
	accuracy := 250 * time.Millisecond
	doc := timedPastDocument(t, chain, now.Add(-accuracy), &accuracy)
	selected := xmldsig.Signatures(doc)[0]
	opts := timeOptions(t, chain)
	material := xades.ValidationEvidence{Signer: opts.Evidence, TSA: opts.Evidence}
	cfg := xades.WithTimeConfig{SignerPKI: pki.Config{Roots: [][]byte{chain.Root.Raw}, Revocation: pki.RequireCRL}, TSA: opts.TSA}
	for _, limit := range []time.Duration{-time.Second, 0, time.Second - time.Nanosecond, time.Second, time.Second + time.Nanosecond} {
		delay := limit
		cfg.TimestampDelay = &delay
		validator, err := xades.NewWithTimeValidator(cfg)
		if limit < 0 {
			if validator != nil || !errors.Is(err, xades.ErrProfile) {
				t.Fatalf("negative delay: %v", err)
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		delay = 2 * time.Second
		result, report, err := validator.ValidateEnveloped(t.Context(), doc, selected, chain.Leaf.Raw, now, material)
		if !report.ProofTime().Equal(now) {
			t.Fatalf("wrong proof time %s", report.ProofTime())
		}
		if limit > time.Second {
			if err != nil || result == nil || report.Indication() != xades.Passed {
				t.Fatalf("inside: %v", err)
			}
		} else if !errors.Is(err, xades.ErrTimestampDelay) || result != nil || report.Indication() != xades.Indeterminate || report.SubIndication() != "SIG_CONSTRAINTS_FAILURE" {
			t.Fatalf("%v: %v %s", limit, err, report.SubIndication())
		}
	}
}
