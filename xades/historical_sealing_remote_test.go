//go:build darwin || linux

package xades //nolint:testpackage // Uses the local sealing fixtures.

import (
	"context"
	"crypto/tls"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/evidence/ers"
	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/timestamp"
	"github.com/skarm/xmlsec/xmldsig"
)

func TestRemoteSealingRecovery(t *testing.T) {
	ctx := t.Context()
	s := newSealingStore(t)
	f, _ := scheduledSeals(t, SealingEvidenceDER, "direct")
	issuer, _ := f.issuer(t, f.at.Add(-time.Second), 123)
	var calls, commits, lookups atomic.Int32
	var id [32]byte
	var saved []byte
	snap := SealingSnapshot{
		Revision: [32]byte{1}, Validator: f.validator(t), Document: f.doc, Signature: xmldsig.Signatures(f.doc)[0],
		CertificateDER: f.chain.Leaf.Raw, Evidence: f.input,
		Policy: SealingRenewalPolicy{Interval: 20 * time.Second},
		Issuers: []ers.TokenIssuer{ers.TokenIssuerFunc(func(ctx context.Context, imp timestamp.Imprint) ([]byte, error) {
			calls.Add(1)
			id, _ = SealingRequestID(ctx)
			raw, err := issuer.Issue(ctx, imp)
			if err != nil {
				return nil, err
			}
			saved = raw
			return nil, errors.New("lost reply")
		}), nil},
		Commit: func(context.Context, *document.Document, *HistoricalResult) error { commits.Add(1); return nil },
	}
	job := &SealingRenewalJob{Store: s, Now: func() time.Time { return f.at }, Load: func(context.Context, time.Time) (SealingSnapshot, error) { return snap, nil }}
	if _, err := job.RunOnce(ctx); !errors.Is(err, ErrSealingPending) || len(saved) == 0 {
		t.Fatal(err)
	}
	job.Store = openSealingStore(t, s.Root.Name())
	job.RecoverToken = func(_ context.Context, revision [32]byte, r SealingRequest) ([]byte, error) {
		if revision != snap.Revision || r.ID != id || len(r.Token) != 0 {
			return nil, ErrEvidenceRecord
		}
		if lookups.Add(1) == 1 {
			return nil, nil
		}
		return saved, nil
	}
	dial, pin := testcert.MutualTLS(t, func(conn *tls.Conn, p [32]byte) { _ = job.ServeRenewal(ctx, conn, p, 5*time.Second) })
	c := SealingController{ArchiveID: s.ID, OwnerCertificateSHA256: pin, Dial: dial, Timeout: 5 * time.Second}
	bad := c
	bad.ArchiveID[0]++
	if _, err := bad.RunOnce(ctx); err == nil {
		t.Fatal("wrong archive")
	}
	bad = c
	bad.OwnerCertificateSHA256[0]++
	if _, err := bad.RunOnce(ctx); err == nil || lookups.Load() != 0 {
		t.Fatal("wrong owner")
	}
	if _, err := c.RunOnce(ctx); err == nil || lookups.Load() != 1 || calls.Load() != 1 || commits.Load() != 0 {
		t.Fatal("unknown request retried", err)
	}
	due, err := c.RunOnce(ctx)
	if err != nil || !due.After(f.at) || calls.Load() != 1 || commits.Load() != 1 || lookups.Load() != 2 {
		t.Fatal(due, err, calls.Load(), commits.Load())
	}
}
