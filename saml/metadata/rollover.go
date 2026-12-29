package metadata

import (
	"context"
	"errors"
	"sync/atomic"
	"time"
)

// Rollover coordinates a single operator-approved key transition. Keep the
// publication stable and serialize rollovers for one entity. Use a separate
// controller store from those used by the signing and decryption services.
// Do not copy or change this configuration during use.
type Rollover struct {
	Store    PublicationStore
	EntityID string
	Version  PublicationVersion
	Replicas []PublicationReplica
	// AttemptTimeout bounds one publication attempt. RetryInterval is the
	// delay after an unsuccessful attempt (at least one second).
	AttemptTimeout, RetryInterval time.Duration
	// Activate switches local keys for the exact approved publication. Check
	// local metadata and honor cancellation. Never access the controller store
	// from this callback. It runs under the publication lock.
	Activate func(context.Context, PublicationVersion) error
	running  atomic.Bool
}

// Run retries delivery until all replicas are ready or ctx expires. Supply
// a deadline. An activation error is final: reconcile local key state before
// scheduling another rollover. A newer controller version stops the job.
func (r *Rollover) Run(ctx context.Context) error {
	if r == nil || ctx == nil || r.Activate == nil || r.AttemptTimeout <= 0 || r.RetryInterval < time.Second || !r.Version.valid() || !validReplicas(r.Replicas) {
		return ErrMetadata
	}

	if _, ok := ctx.Deadline(); !ok || !r.running.CompareAndSwap(false, true) {
		return ErrMetadata
	}
	defer r.running.Store(false)

	for {
		attempted := false

		err := r.Store.publish(ctx, r.EntityID, r.Version, r.AttemptTimeout, r.Replicas, func(ctx context.Context, v PublicationVersion) error {
			attempted = true
			return r.Activate(ctx, v)
		})
		if attempted {
			return err
		}

		if _, ok := errors.AsType[*deliveryFailure](err); !ok {
			return err
		}

		select {
		case <-ctx.Done():
			return errors.Join(ctx.Err(), err)
		case <-time.After(r.RetryInterval):
		}
	}
}

type deliveryFailure struct{ cause error }

func (e *deliveryFailure) Error() string { return e.cause.Error() }
func (e *deliveryFailure) Unwrap() error { return e.cause }
