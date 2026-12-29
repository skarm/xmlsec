//go:build darwin || linux

package xades //nolint:testpackage // Reuses native sealing fixtures and exercises crash recovery.

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/evidence/ers"
	"github.com/skarm/xmlsec/timestamp"
	"github.com/skarm/xmlsec/xmldsig"
)

func openSealingStore(t *testing.T, path string) *SealingRenewalStore {
	t.Helper()
	root, err := os.OpenRoot(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	return &SealingRenewalStore{Root: root, ID: [32]byte{23}}
}

func newSealingStore(t *testing.T) *SealingRenewalStore {
	t.Helper()
	path := t.TempDir()
	if err := os.Chmod(path, 0o700); err != nil {
		t.Fatal(err)
	}
	s := openSealingStore(t, path)
	if err := s.Initialize(t.Context()); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestSealingRenewalStoreReplay(t *testing.T) {
	s := newSealingStore(t)
	ctx := t.Context()
	f, _ := scheduledSeals(t, SealingEvidenceXML, "distributed")
	first, _ := f.issuer(t, f.at.Add(-2*time.Second), 123)
	second, _ := f.issuer(t, f.at.Add(-time.Second), 124)
	outage := errors.New("response lost")
	failed := errors.New("commit failed")
	var calls, commits int
	var recovered []byte
	var requestID [32]byte
	snapshot := SealingSnapshot{
		Revision: [32]byte{1}, Validator: f.validator(t), Document: f.doc, Signature: xmldsig.Signatures(f.doc)[0],
		CertificateDER: f.chain.Leaf.Raw, Evidence: f.input,
		Policy: SealingRenewalPolicy{Interval: 10 * time.Second, CollectPrevious: true, CollectTimestamp: true},
		Issuers: []ers.TokenIssuer{
			ers.TokenIssuerFunc(func(ctx context.Context, imprint timestamp.Imprint) ([]byte, error) {
				calls++
				return first.Issue(ctx, imprint)
			}),
			ers.TokenIssuerFunc(func(ctx context.Context, imprint timestamp.Imprint) ([]byte, error) {
				calls++
				raw, err := second.Issue(ctx, imprint)
				if err != nil {
					t.Fatal(err)
				}
				requestID, _ = SealingRequestID(ctx)
				recovered = raw
				return nil, outage
			}),
		},
		Commit: func(_ context.Context, doc *document.Document, result *HistoricalResult) error {
			commits++
			if commits == 1 {
				return failed
			}
			if doc != f.doc || result.Baseline().IndirectProperties() == nil {
				t.Fatal("missing external update")
			}
			return nil
		},
	}
	job := &SealingRenewalJob{Store: s, Now: func() time.Time { return f.at }, Load: func(context.Context, time.Time) (SealingSnapshot, error) { return snapshot, nil }}
	if _, err := job.RunOnce(ctx); !errors.Is(err, outage) || !errors.Is(err, ErrSealingPending) || calls != 2 || commits != 0 {
		t.Fatal(err, calls, commits)
	}
	job.Store = openSealingStore(t, s.Root.Name())
	if _, err := job.RunOnce(ctx); !errors.Is(err, ErrSealingPending) || calls != 2 {
		t.Fatal(err, calls)
	}
	p, err := s.Pending(ctx)
	if err != nil || len(p.Requests) != 2 || len(p.Requests[0].Token) == 0 || p.Requests[1].ID != requestID || p.Requests[1].RecordIndex != 1 || len(p.Requests[1].Token) != 0 || p.CommitStarted {
		t.Fatal("wrong journal", err)
	}
	if err := s.Resolve(ctx, p.Version, recovered); err != nil {
		t.Fatal(err)
	}
	if err := s.Discard(ctx, p.Version); !errors.Is(err, ErrSealingPending) {
		t.Fatal("stale version", err)
	}
	if _, err := job.RunOnce(ctx); !errors.Is(err, failed) || calls != 2 || commits != 1 {
		t.Fatal(err, calls, commits)
	}
	p, err = s.Pending(ctx)
	if err != nil || !p.CommitStarted || !bytes.Equal(p.Requests[1].Token, recovered) {
		t.Fatal("missing response", err)
	}
	snapshot.Revision[0] = 2
	if _, err := job.RunOnce(ctx); !errors.Is(err, ErrSealingPending) || calls != 2 || commits != 1 {
		t.Fatal(err, calls, commits)
	}
	snapshot.Revision[0] = 1
	if next, err := job.RunOnce(ctx); err != nil || !next.After(f.at) || calls != 2 || commits != 2 {
		t.Fatal(err, next, calls, commits)
	}
	if p, err = s.Pending(ctx); err != nil || len(p.Requests) != 0 {
		t.Fatal("uncleared batch", err)
	}
	job.Now = func() time.Time { return f.at.Add(-time.Second) }
	if _, err := job.RunOnce(ctx); !errors.Is(err, ErrEvidenceRecord) {
		t.Fatal("clock rollback", err)
	}
}

func TestSealingRenewalStoreCrash(t *testing.T) {
	const key = "XMLSEC_TEST_SEALING_CRASH"
	if path := os.Getenv(key); path != "" {
		s := openSealingStore(t, path)
		f, _ := scheduledSeals(t, SealingEvidenceDER, "direct")
		job := SealingRenewalJob{Store: s, Now: func() time.Time { return f.at }, Load: func(context.Context, time.Time) (SealingSnapshot, error) {
			return SealingSnapshot{
				Revision: [32]byte{7}, Validator: f.validator(t), Document: f.doc,
				Signature: xmldsig.Signatures(f.doc)[0], CertificateDER: f.chain.Leaf.Raw, Evidence: f.input,
				Policy: SealingRenewalPolicy{Interval: 20 * time.Second},
				Issuers: []ers.TokenIssuer{ers.TokenIssuerFunc(func(ctx context.Context, _ timestamp.Imprint) ([]byte, error) {
					wait, cancel := context.WithTimeout(ctx, 30*time.Millisecond)
					defer cancel()
					if _, err := openSealingStore(t, path).Pending(wait); !errors.Is(err, context.DeadlineExceeded) {
						t.Fatal("concurrent lock acquired", err)
					}
					os.Exit(37)
					return nil, nil
				}), nil},
				Commit: func(context.Context, *document.Document, *HistoricalResult) error { return nil },
			}, nil
		}}
		_, err := job.RunOnce(t.Context())
		t.Fatal("expected process exit", err)
	}
	s := newSealingStore(t)
	ctx := t.Context()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestSealingRenewalStoreCrash$")
	cmd.Env = append(os.Environ(), key+"="+s.Root.Name())
	output, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 37 {
		t.Fatal(err, string(output))
	}
	p, err := s.Pending(ctx)
	if err != nil || len(p.Requests) != 1 || len(p.Requests[0].Imprint.Digest) == 0 || p.Requests[0].ID == [32]byte{} {
		t.Fatal("missing intent", err)
	}
	job := SealingRenewalJob{Store: s, Now: func() time.Time { return time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC) }, Load: func(context.Context, time.Time) (SealingSnapshot, error) {
		t.Fatal("unresolved request")
		return SealingSnapshot{}, nil
	}}
	if _, err := job.RunOnce(ctx); !errors.Is(err, ErrSealingPending) {
		t.Fatal(err)
	}
	if err := s.Resolve(ctx, p.Version, nil); err != nil {
		t.Fatal(err)
	}
	if p, err := s.Pending(ctx); err != nil || len(p.Requests) != 0 {
		t.Fatal(err)
	}
}

func TestSealingRenewalStoreIntegrity(t *testing.T) {
	s := newSealingStore(t)
	ctx := t.Context()
	if err := s.Initialize(ctx); !errors.Is(err, ErrSealingStore) {
		t.Fatal("reinitialized", err)
	}
	other := *s
	other.ID[0]++
	if _, err := other.Pending(ctx); !errors.Is(err, ErrSealingStore) {
		t.Fatal("wrong archive", err)
	}
	if err := s.Root.WriteFile(sealingTemp, []byte("partial"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Pending(ctx); err != nil {
		t.Fatal(err)
	}
	if err := s.Root.WriteFile(sealingState, []byte("corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Pending(ctx); !errors.Is(err, ErrSealingStore) {
		t.Fatal("corrupt journal", err)
	}
	if err := s.Root.Remove(sealingState); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Pending(ctx); !errors.Is(err, ErrSealingStore) {
		t.Fatal("lost journal", err)
	}
}

func TestSealingRenewalStoreRejectsInvalidRecovery(t *testing.T) {
	s := newSealingStore(t)
	ctx := t.Context()
	f, _ := scheduledSeals(t, SealingEvidenceDER, "direct")
	var calls int
	snapshot := SealingSnapshot{
		Revision: [32]byte{1}, Validator: f.validator(t), Document: f.doc,
		Signature: xmldsig.Signatures(f.doc)[0], CertificateDER: f.chain.Leaf.Raw, Evidence: f.input,
		Policy: SealingRenewalPolicy{Interval: 20 * time.Second},
		Issuers: []ers.TokenIssuer{ers.TokenIssuerFunc(func(context.Context, timestamp.Imprint) ([]byte, error) {
			calls++
			return nil, context.DeadlineExceeded
		}), nil},
		Commit: func(context.Context, *document.Document, *HistoricalResult) error {
			t.Fatal("invalid recovery committed")
			return nil
		},
	}
	job := SealingRenewalJob{Store: s, Now: func() time.Time { return f.at }, Load: func(context.Context, time.Time) (SealingSnapshot, error) { return snapshot, nil }}
	if _, err := job.RunOnce(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	p, err := s.Pending(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Resolve(ctx, p.Version, []byte("invalid response")); err != nil {
		t.Fatal(err)
	}
	if _, err := job.RunOnce(ctx); err == nil || calls != 1 {
		t.Fatal("invalid token accepted or retried", err, calls)
	}
	p, err = s.Pending(ctx)
	if err != nil || len(p.Requests) != 1 || p.CommitStarted {
		t.Fatal(err)
	}
	if err := s.Discard(ctx, p.Version); err != nil {
		t.Fatal(err)
	}
	if _, err := job.RunOnce(ctx); !errors.Is(err, context.DeadlineExceeded) || calls != 2 {
		t.Fatal("explicit retry", err, calls)
	}
}
