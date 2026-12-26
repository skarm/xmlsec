package xmlenc

import (
	"context"
	"crypto"
	"crypto/rsa"
	"time"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/nilcheck"
)

// ScheduledRecipient releases each inline RSA-OAEP SHA-256 and AES-256-GCM
// byte or XML result on a public schedule. A slot remains occupied until release
// and worker completion, including after cancellation or an overrun.
// A shared recipient bounds concurrent work even for a slow provider.
// This controls application release, not CPU time or network scheduling.
type ScheduledRecipient struct {
	key   crypto.Decrypter
	delay time.Duration
	slots chan struct{}
}

// NewScheduledRecipient configures an application-wide delay and capacity.
// The provider must be concurrency-safe and remain valid for outstanding
// operations. Use AdaptContextDecrypter for cancellable external providers.
func NewScheduledRecipient(key crypto.Decrypter, delay time.Duration, capacity int) (*ScheduledRecipient, error) {
	if nilcheck.IsNil(key) || delay <= 0 || capacity < 1 || capacity > 65536 {
		return nil, ErrPolicy
	}

	pub, ok := key.Public().(*rsa.PublicKey)
	if !ok || validateRSAKey(pub) != nil {
		return nil, ErrPolicy
	}

	return &ScheduledRecipient{key: key, delay: delay, slots: make(chan struct{}, capacity)}, nil
}

// DecryptBytes accepts only the default inline profile. Invalid messages,
// provider failures, unavailable slots and late results all return exactly
// ErrDecrypt with no plaintext. Caller cancellation can return earlier.
// A provider that ignores cancellation keeps its slot until it returns.
func (s *ScheduledRecipient) DecryptBytes(ctx context.Context, doc *document.Document) ([]byte, error) {
	result, err := s.schedule(ctx, func(work context.Context) (scheduledResult, error) {
		data, e := DecryptBytes(work, doc, s.key, RSAOptions{}, DecryptOptions{})
		if e == nil && data == nil {
			data = []byte{}
		}

		return scheduledResult{data: data}, e
	})

	return result.data, err
}

// DecryptContent restores a selected Content envelope under the same
// release schedule and concurrency budget as DecryptBytes. The selection
// must belong to doc. Failure returns no snapshot or parent handle.
func (s *ScheduledRecipient) DecryptContent(ctx context.Context, doc *document.Document, selected document.Element) (*document.Document, document.Element, error) {
	return s.restore(ctx, doc, selected, DecryptContent)
}

// DecryptElement restores a selected Element envelope under the same
// release schedule and concurrency budget as DecryptBytes. Failure returns
// no snapshot or element handle.
func (s *ScheduledRecipient) DecryptElement(ctx context.Context, doc *document.Document, selected document.Element) (*document.Document, document.Element, error) {
	return s.restore(ctx, doc, selected, DecryptElement)
}

type scheduledResult struct {
	data    []byte
	doc     *document.Document
	element document.Element
}

type restoreXML func(context.Context, *document.Document, document.Element, crypto.Decrypter, RSAOptions, DecryptOptions) (*document.Document, document.Element, error)

func (s *ScheduledRecipient) restore(ctx context.Context, doc *document.Document, selected document.Element, restore restoreXML) (*document.Document, document.Element, error) {
	out, err := s.schedule(ctx, func(work context.Context) (scheduledResult, error) {
		restored, element, e := restore(work, doc, selected, s.key, RSAOptions{}, DecryptOptions{})
		return scheduledResult{doc: restored, element: element}, e
	})

	return out.doc, out.element, err
}

type scheduledWork func(context.Context) (scheduledResult, error)

func (s *ScheduledRecipient) schedule(ctx context.Context, decrypt scheduledWork) (scheduledResult, error) {
	if ctx == nil || s == nil || s.slots == nil {
		return scheduledResult{}, ErrPolicy
	}

	if err := ctx.Err(); err != nil {
		return scheduledResult{}, err
	}

	end := time.Now().Add(s.delay)

	timer := time.NewTimer(time.Until(end))
	defer timer.Stop()

	work, cancel := context.WithCancel(ctx)
	defer cancel()

	ready := make(chan scheduledResult)

	select {
	case s.slots <- struct{}{}:
		go s.run(work, decrypt, end, ready)
	default:
	}

	select {
	case <-ctx.Done():
		return scheduledResult{}, ctx.Err()
	case <-timer.C:
	}

	if err := ctx.Err(); err != nil {
		return scheduledResult{}, err
	}

	select {
	case out := <-ready:
		<-s.slots

		if out.data != nil || out.doc != nil {
			return out, nil
		}
	default:
	}

	return scheduledResult{}, ErrDecrypt
}

func (s *ScheduledRecipient) run(ctx context.Context, decrypt scheduledWork, end time.Time, ready chan<- scheduledResult) {
	out, err := decrypt(ctx)
	if err != nil || !time.Now().Before(end) {
		clear(out.data)
		out = scheduledResult{}
	}

	select {
	case ready <- out:
	case <-ctx.Done():
		clear(out.data)
		<-s.slots
	}
}
