package xades

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"os"
	"slices"
	"time"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/evidence/ers"
	"github.com/skarm/xmlsec/internal/nilcheck"
	"github.com/skarm/xmlsec/timestamp"
)

type sealingRequestKey struct{}

// SealingRequestID returns the durable request ID inside a coordinated
// issuer callback. Use it to correlate a call with an external TSA log.
func SealingRequestID(ctx context.Context) ([32]byte, bool) {
	id, ok := ctx.Value(sealingRequestKey{}).([32]byte)

	return id, ok
}

// SealingRequest describes one attempted TSA call. Empty Token means that
// the response is unknown. A stored token has not necessarily passed validation.
type SealingRequest struct {
	ID          [32]byte
	RecordIndex int
	Imprint     timestamp.Imprint
	Token       []byte
}

// SealingRecovery describes the unfinished batch, if any. Version guards
// reconciliation against concurrent changes. CommitStarted means the application
// may already have published a replacement snapshot.
type SealingRecovery struct {
	Version       [32]byte
	Revision      [32]byte
	Requests      []SealingRequest
	CommitStarted bool
}

// Pending returns a detached copy. An empty Requests slice means no pending work.
func (s *SealingRenewalStore) Pending(ctx context.Context) (SealingRecovery, error) {
	var recovery SealingRecovery

	err := s.locked(ctx, false, func(j *sealingJournal) error {
		recovery = j.state.Batch
		recovery.Version = j.checksum

		return nil
	})

	return recovery, err
}

// Resolve supplies the missing response to the last request. Only after
// confirming no issuance, pass nil to explicitly authorize a fresh attempt.
// The job checks all responses through the normal validation path on restart.
func (s *SealingRenewalStore) Resolve(ctx context.Context, version [32]byte, token []byte) error {
	return s.locked(ctx, false, func(j *sealingJournal) error {
		batch := &j.state.Batch

		n := len(batch.Requests)
		if version != j.checksum || n == 0 || len(batch.Requests[n-1].Token) != 0 {
			return ErrSealingPending
		}

		switch {
		case token == nil:
			batch.Requests = batch.Requests[:n-1]
			if n == 1 {
				*batch = SealingRecovery{}
			}
		case len(token) == 0 || len(token) > maxSealingState:
			return ErrSealingStore
		default:
			batch.Requests[n-1].Token = token
		}

		return j.save()
	})
}

// Discard clears an entire batch after external reconciliation of all TSA
// calls and any attempted commit. This can authorize fresh TSA calls.
func (s *SealingRenewalStore) Discard(ctx context.Context, version [32]byte) error {
	return s.locked(ctx, false, func(j *sealingJournal) error {
		if version != j.checksum || len(j.state.Batch.Requests) == 0 {
			return ErrSealingPending
		}

		j.state.Batch = SealingRecovery{}

		return j.save()
	})
}

type sealingJournal struct {
	store    *SealingRenewalStore
	dir      *os.File
	checksum [32]byte
	state    struct {
		ID    [32]byte
		At    time.Time
		Batch SealingRecovery
	}
	cursor int
}

func (j *sealingJournal) start(ctx context.Context, at time.Time, lookup func(context.Context, [32]byte, SealingRequest) ([]byte, error)) error {
	if at.Before(j.state.At) {
		return ErrEvidenceRecord
	}

	batch := &j.state.Batch
	for i, request := range batch.Requests {
		if len(request.Token) != 0 {
			continue
		}

		if lookup == nil || i != len(batch.Requests)-1 || batch.CommitStarted {
			return ErrSealingPending
		}

		request.Imprint.Digest = bytes.Clone(request.Imprint.Digest)

		token, err := lookup(ctx, batch.Revision, request)
		if err != nil || len(token) == 0 || len(token) > maxSealingState || ctx.Err() != nil {
			return errors.Join(ErrSealingPending, err, ctx.Err())
		}

		batch.Requests[i].Token = bytes.Clone(token)

		if err := j.save(); err != nil {
			return errors.Join(ErrSealingPending, err)
		}
	}

	j.state.At = at.UTC()

	return nil
}

func (j *sealingJournal) bind(s *SealingSnapshot) error {
	batch := &j.state.Batch

	if s.Commit == nil || s.Revision == [32]byte{} {
		return ErrEvidenceRecord
	}

	if len(batch.Requests) != 0 && batch.Revision != s.Revision {
		return ErrSealingPending
	}

	batch.Revision = s.Revision
	s.Issuers = slices.Clone(s.Issuers)

	for i, issuer := range s.Issuers {
		if !nilcheck.IsNil(issuer) {
			s.Issuers[i] = ers.TokenIssuerFunc(func(ctx context.Context, imprint timestamp.Imprint) ([]byte, error) {
				return j.issue(ctx, i, issuer, imprint)
			})
		}
	}

	commit := s.Commit
	s.Commit = func(ctx context.Context, doc *document.Document, result *HistoricalResult) error {
		if j.cursor != len(batch.Requests) {
			return ErrSealingPending
		}

		batch.CommitStarted = true

		if err := j.save(); err != nil {
			return err
		}

		return commit(ctx, doc, result)
	}

	return nil
}

func (j *sealingJournal) issue(ctx context.Context, index int, issuer ers.TokenIssuer, imprint timestamp.Imprint) ([]byte, error) {
	batch := &j.state.Batch
	if j.cursor < len(batch.Requests) {
		request := batch.Requests[j.cursor]
		if request.RecordIndex != index || request.Imprint.Hash != imprint.Hash || !bytes.Equal(request.Imprint.Digest, imprint.Digest) {
			return nil, ErrSealingPending
		}

		j.cursor++

		return bytes.Clone(request.Token), nil
	}

	request := SealingRequest{RecordIndex: index, Imprint: imprint}
	request.Imprint.Digest = bytes.Clone(imprint.Digest)
	rand.Read(request.ID[:])
	batch.Requests = append(batch.Requests, request)

	if err := j.save(); err != nil {
		return nil, err
	}

	raw, err := issuer.Issue(context.WithValue(ctx, sealingRequestKey{}, request.ID), imprint)
	if err != nil || len(raw) == 0 || len(raw) > maxSealingState {
		return nil, errors.Join(ErrSealingPending, err)
	}

	batch.Requests[j.cursor].Token = bytes.Clone(raw)
	j.cursor++

	if err := j.save(); err != nil {
		return nil, errors.Join(ErrSealingPending, err)
	}

	return raw, nil
}

func (j *sealingJournal) finish(end time.Time) error {
	if j.cursor != len(j.state.Batch.Requests) {
		return ErrSealingPending
	}

	j.state.At = end.UTC()
	j.state.Batch = SealingRecovery{}

	return j.save()
}
