package xades //nolint:testpackage // Reuses independent signer, archive and distributed fixtures.

import (
	"bytes"
	"context"
	"crypto"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/skarm/xmlsec/c14n"
	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/evidence/ers"
	"github.com/skarm/xmlsec/internal/historical"
	"github.com/skarm/xmlsec/timestamp"
	"github.com/skarm/xmlsec/xmldsig"
)

func scheduledSeals(t *testing.T, format SealingEvidenceRecordFormat, layout string) (sealingFixture, *HistoricalResult) {
	t.Helper()
	var f sealingFixture
	switch layout {
	case "direct":
		f = newSealingFixture(t)
	case "indirect":
		f = newIndirectSealingFixture(t)
	default:
		f = distributedFixture(t, layout == "mixed")
	}
	f.cfg.EvidenceRecords.UseSignedDataRevocation = format == SealingEvidenceDER
	var result *HistoricalResult
	for i, age := range []int{40, 20, 10} {
		issuer, _ := f.issuer(t, f.at.Add(-time.Duration(age)*time.Second), int64(i+1))
		// The first seal becomes immutable when the second serial property is added.
		opts := SealingEvidenceRecordOptions{
			Format: format, Parallel: i == 2,
			CollectSignedData:        i == 0 && format == SealingEvidenceDER,
			CollectTimestampEvidence: i == 0 && format == SealingEvidenceXML,
		}
		next, r, err := f.validator(t).AddSealingEvidenceRecord(t.Context(), f.doc, xmldsig.Signatures(f.doc)[0], f.chain.Leaf.Raw, f.at, f.input, issuer, opts)
		if err != nil {
			t.Fatal(err)
		}
		f.doc, f.cfg.Baseline.Indirect, result = next, r.Baseline().IndirectProperties(), r
	}
	return f, result
}

func TestSealingRenewalLifecycle(t *testing.T) {
	t.Parallel()
	for _, format := range []SealingEvidenceRecordFormat{SealingEvidenceDER, SealingEvidenceXML} {
		for _, layout := range []string{"direct", "indirect", "mixed", "distributed"} {
			t.Run(string(format)+"/"+layout, func(t *testing.T) {
				t.Parallel()
				f, before := scheduledSeals(t, format, layout)
				ctx := t.Context()
				frozen := before.EvidenceRecords()[0].TokensSHA256()
				policy := SealingRenewalPolicy{Interval: 20 * time.Second, MinimumHash: crypto.SHA384, UpgradeAt: f.at.Add(time.Second), CollectPrevious: true, CollectTimestamp: true}
				plan, err := before.SealingRenewalPlan(policy)
				if err != nil || len(plan) != 2 || !plan[0].Due || plan[0].Hash != 0 || !plan[0].DueAt.Equal(f.at) || plan[1].Due || plan[1].Hash != crypto.SHA384 || !plan[1].DueAt.Equal(policy.UpgradeAt) {
					t.Fatal(plan, err)
				}

				// Renew one peer at the age boundary and then both at each hash cutover.
				for i, hash := range []crypto.Hash{crypto.SHA256, crypto.SHA384, crypto.SHA512} {
					issuers := make([]ers.TokenIssuer, 2)
					issuers[0], _ = f.issuer(t, f.at.Add(time.Duration(2*i-8)*time.Second), int64(10+2*i))
					if i > 0 {
						issuers[1], _ = f.issuer(t, f.at.Add(time.Duration(2*i-7)*time.Second), int64(11+2*i))
						policy.UpgradeAt, policy.MinimumHash = f.at, hash
					}
					next, renewed, err := f.validator(t).RenewDueSealingEvidenceRecords(ctx, f.doc, xmldsig.Signatures(f.doc)[0], f.chain.Leaf.Raw, f.at, f.input, issuers, policy)
					if err != nil {
						t.Fatal(i, err)
					}
					records := renewed.EvidenceRecords()
					if len(records) != 3 || !slices.Equal(records[0].TokensSHA256(), frozen) || len(records[1].TokensSHA256()) != i+2 || len(records[2].TokensSHA256()) != i+1 || records[1].LastHash() != hash || records[2].LastHash() != hash {
						t.Fatal("wrong peer, digest or sequence length", i)
					}
					binding := renewed.Baseline().IndirectProperties()
					if binding != nil && next != f.doc {
						t.Fatal("rewrote signature document")
					}
					if layout == "mixed" || layout == "distributed" {
						prior := f.cfg.Baseline.Indirect.Evidence
						if binding.Evidence[0].Document != prior[0].Document || binding.Evidence[1].Document == prior[1].Document {
							t.Fatal("changed the wrong external location")
						}
					}
					f.doc, f.cfg.Baseline.Indirect = next, binding
				}
				// No detached TSA material, no issuer and no downgrade on an immediate replay.
				f.input.TSA.CRLs = nil
				policy.MinimumHash = crypto.SHA256
				next, result, err := f.validator(t).RenewDueSealingEvidenceRecords(ctx, f.doc, xmldsig.Signatures(f.doc)[0], f.chain.Leaf.Raw, f.at, f.input, nil, policy)
				if err != nil || next != f.doc || result.EvidenceRecords()[1].LastHash() != crypto.SHA512 {
					t.Fatal("replay", err)
				}
			})
		}
	}
}

func TestSealingRenewalFailure(t *testing.T) {
	t.Parallel()
	f, before := scheduledSeals(t, SealingEvidenceDER, "direct")
	original, err := f.doc.XML(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	policy := SealingRenewalPolicy{Interval: 10 * time.Second}
	first, called := f.issuer(t, f.at.Add(-time.Second), 9)
	check := func(ctx context.Context, p SealingRenewalPolicy, issuers []ers.TokenIssuer, want error) {
		t.Helper()
		next, result, err := f.validator(t).RenewDueSealingEvidenceRecords(ctx, f.doc, xmldsig.Signatures(f.doc)[0], f.chain.Leaf.Raw, f.at, f.input, issuers, p)
		if next != nil || result != nil || !errors.Is(err, want) {
			t.Fatal("unexpected failure", err)
		}
	}
	for _, bad := range []SealingRenewalPolicy{{}, {Interval: -1}, {Interval: 1, MinimumHash: crypto.SHA1}, {Interval: 1, UpgradeAt: f.at}} {
		if plan, err := before.SealingRenewalPlan(bad); plan != nil || !errors.Is(err, ers.ErrPolicy) {
			t.Fatal(plan, err)
		}
	}
	check(t.Context(), policy, []ers.TokenIssuer{first}, ers.ErrPolicy)
	check(t.Context(), policy, []ers.TokenIssuer{first, ers.TokenIssuerFunc(nil)}, ers.ErrPolicy)
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	check(cancelled, policy, []ers.TokenIssuer{first, first}, context.Canceled)
	f.cfg.MaxTimestamps = 4
	check(t.Context(), policy, []ers.TokenIssuer{first, first}, historical.ErrLimit)
	f.cfg.MaxTimestamps = 0
	if *called != [32]byte{} {
		t.Fatal("invalid batch reached first issuer")
	}

	outage := errors.New("second TSA unavailable")
	second := ers.TokenIssuerFunc(func(context.Context, timestamp.Imprint) ([]byte, error) { return nil, outage })
	check(t.Context(), policy, []ers.TokenIssuer{first, second}, outage)
	if *called == [32]byte{} {
		t.Fatal("did not exercise partial issuance")
	}
	unchanged, err := f.doc.XML(t.Context())
	if err != nil || !bytes.Equal(unchanged, original) {
		t.Fatal("source changed", err)
	}
	stale, _ := f.issuer(t, f.at.Add(-10*time.Second), 10)
	check(t.Context(), policy, []ers.TokenIssuer{stale, second}, ErrEvidenceRecord)
}

func TestSealingRenewalEmbedded(t *testing.T) {
	t.Parallel()
	for _, format := range []SealingEvidenceRecordFormat{SealingEvidenceDER, SealingEvidenceXML} {
		t.Run(string(format), func(t *testing.T) {
			t.Parallel()
			f := newSealingFixture(t)
			ctx := t.Context()
			f.cfg.EvidenceRecords.RequireEmbeddedValidation = true
			f.cfg.EvidenceRecords.UseSignedDataRevocation = format == SealingEvidenceDER
			doc, item := f.timedSource(t)
			item.Material.CRLs = nil
			initial := SealingEvidenceRecordOptions{
				Format: format, SignerValidation: ValidationMaterial{CRLs: f.input.Signer.CRLs},
				ValidationData: []SealingTimestampData{item}, CollectSignedData: format == SealingEvidenceDER,
				CollectTimestampEvidence: format == SealingEvidenceXML,
			}
			issuer, _ := f.issuer(t, f.at.Add(-time.Minute), 1)
			sealed, before, err := f.validator(t).AddSealingEvidenceRecord(ctx, doc, xmldsig.Signatures(doc)[0], f.chain.Leaf.Raw, f.at, ValidationEvidence{}, issuer, initial)
			if err != nil {
				t.Fatal(err)
			}
			prior := before.Baseline().UnsignedSignatureProperties()
			policy := SealingRenewalPolicy{Interval: time.Minute, CollectTimestamp: true, MinimumHash: crypto.SHA384}
			issuer, called := f.issuer(t, f.at.Add(-time.Second), 2)
			sig := xmldsig.Signatures(sealed)[0]
			if next, result, err := f.validator(t).RenewDueSealingEvidenceRecords(ctx, sealed, sig, f.chain.Leaf.Raw, f.at, f.input, []ers.TokenIssuer{issuer}, policy); err == nil || next != nil || result != nil || *called != [32]byte{} {
				t.Fatal("detached material reached issuer", err)
			}
			next, _, err := f.validator(t).RenewDueSealingEvidenceRecords(ctx, sealed, sig, f.chain.Leaf.Raw, f.at, ValidationEvidence{}, []ers.TokenIssuer{issuer}, policy)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := next.XML(ctx)
			if err != nil {
				t.Fatal(err)
			}
			loaded, err := document.Parse(ctx, raw, document.DefaultLimits())
			if err != nil {
				t.Fatal(err)
			}
			replay, _, err := f.validator(t).Validate(ctx, loaded, xmldsig.Signatures(loaded)[0], f.chain.Leaf.Raw, f.at, ValidationEvidence{})
			if err != nil {
				t.Fatal(err)
			}
			entries := replay.Baseline().UnsignedSignatureProperties()
			if len(entries) != 4 || len(prior) != len(entries) || entries[3].Name() != sealingName(sealingProperty) || replay.EvidenceRecords()[0].LastHash() != crypto.SHA384 {
				t.Fatal("placement or hash change")
			}
			for i := range 3 {
				if !bytes.Equal(sealingTestCanonical(t, prior[i], c14n.Exclusive), sealingTestCanonical(t, entries[i], c14n.Exclusive)) {
					t.Fatal("changed prior validation data", i)
				}
			}
		})
	}
}
