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
// byte result on a public schedule. A slot remains occupied until release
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
	if ctx == nil || s == nil || s.slots == nil {
		return nil, ErrPolicy
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	end := time.Now().Add(s.delay)

	timer := time.NewTimer(time.Until(end))
	defer timer.Stop()

	work, cancel := context.WithCancel(ctx)
	defer cancel()

	ready := make(chan []byte)

	select {
	case s.slots <- struct{}{}:
		go s.run(work, doc, end, ready)
	default:
	}

	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-timer.C:
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	select {
	case data := <-ready:
		<-s.slots

		if data != nil {
			return data, nil
		}
	default:
	}

	return nil, ErrDecrypt
}

func (s *ScheduledRecipient) run(ctx context.Context, doc *document.Document, end time.Time, ready chan<- []byte) {
	data, err := DecryptBytes(ctx, doc, s.key, RSAOptions{}, DecryptOptions{})
	if err != nil || !time.Now().Before(end) {
		clear(data)
		data = nil
	} else if data == nil {
		data = []byte{}
	}

	select {
	case ready <- data:
	case <-ctx.Done():
		clear(data)
		<-s.slots
	}
}
