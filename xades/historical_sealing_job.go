package xades

import (
	"context"
	"sync/atomic"
	"time"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/evidence/ers"
)

// SealingSnapshot holds one consistent archive revision, including the
// validator's indirect bindings. Keep all inputs immutable during a pass.
type SealingSnapshot struct {
	// Revision is required with Store. Supply a unique nonzero identifier
	// covering the document, indirect bindings, policy and issuer selection.
	// Commit must atomically change it when replacing the snapshot.
	Revision       [32]byte
	Validator      *HistoricalValidator
	Document       *document.Document
	Signature      document.Element
	CertificateDER []byte
	Evidence       ValidationEvidence
	Issuers        []ers.TokenIssuer
	Policy         SealingRenewalPolicy
	// Commit must atomically replace this revision and all indirect bindings
	// from the supplied result, or return an error on conflict. It is called
	// only after a complete batch of one or more successful renewals.
	Commit func(context.Context, *document.Document, *HistoricalResult) error
}

// SealingRenewalJob supervises one archive. Do not copy it or change its
// fields while running. Without Store the application serializes writers.
type SealingRenewalJob struct {
	// Store optionally serializes passes and journals TSA requests across restarts.
	Store *SealingRenewalStore
	// RecoverToken optionally looks up an unanswered request in a trusted TSA
	// log. It must not issue a new token. An empty answer leaves the request
	// pending. The journal lock stays held during lookup.
	RecoverToken func(context.Context, [32]byte, SealingRequest) ([]byte, error)
	// Load obtains the latest snapshot and evidence at each validation instant.
	Load func(context.Context, time.Time) (SealingSnapshot, error)
	// MaxWait bounds the time before reloading policies even when no seal is due.
	MaxWait time.Duration
	// Now supplies trusted validation time. Nil selects time.Now.
	Now     func() time.Time
	running atomic.Bool
}

// Run checks the archive immediately, then wakes at each deadline or
// MaxWait, whichever comes first. The first failure stops the job, including
// a rejected commit. Reconcile any external TSA calls before restarting.
func (j *SealingRenewalJob) Run(ctx context.Context) error {
	if j == nil || ctx == nil || j.Load == nil || j.RecoverToken != nil && j.Store == nil || j.MaxWait <= 0 || !j.running.CompareAndSwap(false, true) {
		return ErrEvidenceRecord
	}
	defer j.running.Store(false)

	var previous time.Time

	for ctx.Err() == nil {
		deadline, end, err := j.pass(ctx, previous)
		if err != nil {
			return err
		}

		previous = end

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(min(j.MaxWait, deadline.Sub(previous))):
		}
	}

	return ctx.Err()
}

// RunOnce loads and checks the archive once, returning its next deadline.
// MaxWait is ignored. The same coordination as in Run applies.
func (j *SealingRenewalJob) RunOnce(ctx context.Context) (time.Time, error) {
	if j == nil || ctx == nil || j.Load == nil || j.RecoverToken != nil && j.Store == nil || !j.running.CompareAndSwap(false, true) {
		return time.Time{}, ErrEvidenceRecord
	}
	defer j.running.Store(false)

	deadline, _, err := j.pass(ctx, time.Time{})

	return deadline, err
}

func (j *SealingRenewalJob) pass(ctx context.Context, previous time.Time) (time.Time, time.Time, error) {
	var deadline, end time.Time

	now := j.Now
	if now == nil {
		now = time.Now
	}

	run := func(journal *sealingJournal) error {
		at := now()
		if at.IsZero() || at.Before(previous) {
			return ErrEvidenceRecord
		}

		if journal != nil {
			if err := journal.start(ctx, at, j.RecoverToken); err != nil {
				return err
			}
		}

		snapshot, err := j.Load(ctx, at)
		if err != nil {
			return err
		}

		if journal != nil {
			if err := journal.bind(&snapshot); err != nil {
				return err
			}
		}

		deadline, err = snapshot.renew(ctx, at)
		if err != nil {
			return err
		}

		end = now()
		if end.Before(at) {
			return ErrEvidenceRecord
		}

		if journal != nil {
			return journal.finish(end)
		}

		return nil
	}

	if err := ctx.Err(); err != nil {
		return time.Time{}, time.Time{}, err
	}

	var err error
	if j.Store == nil {
		err = run(nil)
	} else {
		err = j.Store.locked(ctx, false, run)
	}

	if err != nil {
		return time.Time{}, time.Time{}, err
	}

	return deadline, end, nil
}

func (s SealingSnapshot) renew(ctx context.Context, at time.Time) (time.Time, error) {
	if s.Commit == nil {
		return time.Time{}, ErrEvidenceRecord
	}

	_, result, err := s.renewDue(ctx, at)
	if err != nil {
		return time.Time{}, err
	}

	plan, err := result.SealingRenewalPlan(s.Policy)
	if err != nil {
		return time.Time{}, err
	}

	next := plan[0].DueAt
	for _, step := range plan {
		if step.DueAt.Before(next) {
			next = step.DueAt
		}
	}

	if !next.After(at) {
		return time.Time{}, ErrEvidenceRecord
	}

	return next, nil
}
