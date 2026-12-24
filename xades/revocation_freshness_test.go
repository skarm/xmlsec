package xades_test

import (
	"crypto"
	"errors"
	"testing"
	"time"

	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/pki"
	"github.com/skarm/xmlsec/xades"
	"github.com/skarm/xmlsec/xmldsig"
)

func checkFreshnessPair(t *testing.T, chain testcert.Chain) ([]byte, []byte) {
	t.Helper()
	now := testcert.Now()
	doc := timedPastDocument(t, chain, now.Add(-10*time.Second), nil)
	sig := xmldsig.Signatures(doc)[0]
	opts := timeOptions(t, chain)
	trust := pki.Config{Roots: [][]byte{chain.Root.Raw}, Revocation: pki.RequireCRL}
	evidence := xades.ValidationEvidence{Signer: opts.Evidence, TSA: opts.Evidence}
	for _, tc := range []struct {
		signer, tsa    time.Duration
		current, timed bool
	}{
		{time.Minute + time.Nanosecond, time.Hour, true, true},
		{time.Minute, time.Hour, false, true},
		{50*time.Second + time.Nanosecond, time.Hour, false, true},
		{50 * time.Second, time.Hour, false, false},
		{time.Hour, time.Minute, false, false},
		{time.Hour, time.Minute + time.Nanosecond, true, true},
	} {
		signer, tsa := tc.signer, tc.tsa
		policy := &xades.RevocationFreshness{Signer: &signer, TSA: &tsa}
		current, err := xades.NewValidator(xades.ValidatorConfig{Freshness: policy, SignerPKI: trust, TSA: opts.TSA, MinimumLevel: xades.LevelBT})
		if err != nil {
			t.Fatal(err)
		}
		timed, err := xades.NewWithTimeValidator(xades.WithTimeConfig{Freshness: policy, SignerPKI: trust, TSA: opts.TSA})
		if err != nil {
			t.Fatal(err)
		}
		signer, tsa = 0, 0
		a, errA := current.ValidateEnveloped(t.Context(), doc, sig, chain.Leaf.Raw, now, evidence)
		b, report, errB := timed.ValidateEnveloped(t.Context(), doc, sig, chain.Leaf.Raw, now, evidence)
		if (a != nil) != tc.current || (errA == nil) != tc.current || !tc.current && !errors.Is(errA, xades.ErrRevocationFreshness) {
			t.Fatalf("current %+v: %v", tc, errA)
		}
		if (b != nil) != tc.timed || (errB == nil) != tc.timed || !tc.timed && (!errors.Is(errB, xades.ErrRevocationFreshness) || report.SubIndication() != "TRY_LATER" || report.Indication() != xades.Indeterminate) {
			t.Fatalf("timed %+v: %v", tc, errB)
		}
	}
	checkRoleConstraints(t, chain, doc, evidence)
	return mustXML(t, doc), opts.Evidence.CRLs[0]
}

func TestAdESRevocationFreshness(t *testing.T) {
	t.Parallel()
	chain := testcert.New(t)
	checkFreshnessPair(t, chain)
	negative := -time.Second
	cfg := xades.ValidatorConfig{Freshness: &xades.RevocationFreshness{Signer: &negative}, SignerPKI: pki.Config{Roots: [][]byte{chain.Root.Raw}, Revocation: pki.RequireCRL}, MinimumLevel: xades.LevelBB}
	if _, err := xades.NewValidator(cfg); !errors.Is(err, xades.ErrProfile) {
		t.Fatal("negative age", err)
	}
	cfg.AllowUncheckedSignerRevocation = true
	cfg.Freshness = &xades.RevocationFreshness{}
	cfg.SignerPKI.Revocation = pki.NoRevocation
	if _, err := xades.NewValidator(cfg); !errors.Is(err, xades.ErrProfile) {
		t.Fatal("unchecked signer", err)
	}
}

func checkOCSPFreshness(t *testing.T, chain testcert.Chain) []byte {
	t.Helper()
	now := testcert.Now()
	doc := basicDocument(t, chain)
	query, err := pki.CreateOCSPRequest(chain.Leaf.Raw, chain.Root.Raw, crypto.SHA256, nil)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := pki.CreateOCSPResponse(t.Context(), query, chain.Leaf.Raw, chain.Root.Raw, chain.Root.Raw, chain.RootKey, pki.OCSPResponseTemplate{Status: pki.OCSPGood, ProducedAt: now.Add(-time.Second), ThisUpdate: now.Add(-time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	evidence := xades.ValidationEvidence{Signer: pki.Evidence{OCSPResponses: [][]byte{raw}}}
	equal, inside := time.Second, time.Second+time.Nanosecond
	for _, policy := range []*time.Duration{nil, &equal, &inside} {
		cfg := xades.ValidatorConfig{Freshness: &xades.RevocationFreshness{Signer: policy}, SignerPKI: pki.Config{Roots: [][]byte{chain.Root.Raw}, Revocation: pki.RequireOCSP}, MinimumLevel: xades.LevelBB}
		current, err := xades.NewValidator(cfg)
		if err != nil {
			t.Fatal(err)
		}
		result, err := current.ValidateEnveloped(t.Context(), doc, xmldsig.Signatures(doc)[0], chain.Leaf.Raw, now, evidence)
		if policy == &inside {
			if result == nil || err != nil {
				t.Fatal("inside", err)
			}
		} else if result != nil || !errors.Is(err, xades.ErrRevocationFreshness) {
			t.Fatal("missing or equal limit", err)
		}
	}
	return raw
}

func TestAdESMissingNextUpdate(t *testing.T) {
	t.Parallel()
	checkOCSPFreshness(t, testcert.New(t))
}
