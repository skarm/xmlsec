package xades //nolint:testpackage // Reuses the archive layout and issuer fixtures.

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/evidence/ers"
	"github.com/skarm/xmlsec/xmldsig"
)

func TestSealingRenewalJob(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f, _ := scheduledSeals(t, SealingEvidenceXML, "distributed")
		start := time.Now()
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		var loads, commits int
		job := &SealingRenewalJob{Now: func() time.Time { return f.at.Add(time.Since(start)) }, MaxWait: 3 * time.Second}
		job.Load = func(ctx context.Context, at time.Time) (SealingSnapshot, error) {
			loads++
			if loads > 7 {
				t.Fatal("unexpected extra reload")
			}
			if err := job.Run(ctx); !errors.Is(err, ErrEvidenceRecord) {
				t.Fatal("duplicate job", err)
			}
			a, _ := f.issuer(t, at.Add(-time.Second), int64(loads*2+10))
			b, _ := f.issuer(t, at.Add(-time.Second), int64(loads*2+11))
			return SealingSnapshot{
				Validator: f.validator(t), Document: f.doc, Signature: xmldsig.Signatures(f.doc)[0],
				CertificateDER: f.chain.Leaf.Raw, Evidence: f.input, Issuers: []ers.TokenIssuer{a, b},
				Policy: SealingRenewalPolicy{Interval: 25 * time.Second, CollectPrevious: true, CollectTimestamp: true},
				Commit: func(_ context.Context, doc *document.Document, result *HistoricalResult) error {
					commits++
					want := time.Duration(10*commits-5) * time.Second
					if doc != f.doc || at.Sub(f.at) != want || len(result.EvidenceRecords()[commits].TokensSHA256()) != 2 {
						t.Fatal("wrong deadline or record", commits, at)
					}
					f.cfg.Baseline.Indirect = result.Baseline().IndirectProperties()
					if commits == 2 {
						cancel()
					}
					return nil
				},
			}, nil
		}
		if err := job.Run(ctx); !errors.Is(err, context.Canceled) || commits != 2 || loads != 7 {
			t.Fatal(err, commits, loads)
		}
	})
}

func TestSealingRenewalJobFailure(t *testing.T) {
	f, _ := scheduledSeals(t, SealingEvidenceDER, "direct")
	issuer, called := f.issuer(t, f.at.Add(-time.Second), 123)
	failed := errors.New("revision conflict")
	current := SealingSnapshot{
		Validator: f.validator(t), Document: f.doc, Signature: xmldsig.Signatures(f.doc)[0],
		CertificateDER: f.chain.Leaf.Raw, Evidence: f.input, Issuers: []ers.TokenIssuer{issuer, nil},
		Policy: SealingRenewalPolicy{Interval: 20 * time.Second},
	}
	job := SealingRenewalJob{
		Now: func() time.Time { return f.at }, MaxWait: time.Minute,
		Load: func(context.Context, time.Time) (SealingSnapshot, error) { return current, nil },
	}
	if err := job.Run(t.Context()); !errors.Is(err, ErrEvidenceRecord) || *called != [32]byte{} {
		t.Fatal("missing commit reached TSA", err)
	}
	current.Commit = func(context.Context, *document.Document, *HistoricalResult) error { return failed }
	if err := job.Run(t.Context()); !errors.Is(err, failed) || *called == [32]byte{} {
		t.Fatal("commit error lost", err)
	}
}
