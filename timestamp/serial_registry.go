package timestamp

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"time"
)

// GenerationClient addresses one durable allocation registry over a
// dedicated, mutually authenticated TLS connection. Dial must honor ctx.
// Pin the same registry ID and history for every allocator of an issuer.
type GenerationClient struct {
	RegistryID              [32]byte
	ServerCertificateSHA256 [32]byte
	Dial                    func(context.Context) (*tls.Conn, error)
	Timeout                 time.Duration
}

// generationHeader binds both identities. A distinct tag and generation zero
// keep registry operations disjoint from worker range requests.
func generationHeader(registry, issuer [32]byte) [requestSize]byte {
	id := sha256.Sum256(append(registry[:], issuer[:]...))
	header := rangeHeader(id, 0)
	copy(header[:], "TSA-EPOCH/1")

	return header
}

// ServeGeneration grants one permanently consumed generation to a pinned
// allocator of issuerID and closes conn. Run on a dedicated TLS 1.3 listener
// with verified client certificates. Use one protected, bound registry for
// all allocator hosts. Never recreate the registry after losing its history.
func (s AnchoredSerialStore) ServeGeneration(ctx context.Context, conn *tls.Conn, issuerID, clientPin [32]byte, timeout time.Duration) error {
	if s.ID == [32]byte{} || issuerID == [32]byte{} || s.ID == issuerID {
		if conn != nil {
			_ = conn.Close()
		}

		return ErrPolicy
	}

	return s.serveEpoch(ctx, conn, clientPin, timeout, generationHeader(s.ID, issuerID))
}

// Start reconciles an allocator's local store and obtains a fresh generation
// from the remote registry. Never clone a running allocator or resume an old
// generation. Retry a failed start with a new connection and fresh challenge.
func (c GenerationClient) Start(ctx context.Context, store AnchoredSerialStore) (*SerialRangeAuthority, error) {
	return c.StartWithFallback(ctx, store)
}

func (c GenerationClient) start(ctx context.Context, store AnchoredSerialStore) (*SerialRangeAuthority, error) {
	client := SerialRangeClient{Dial: c.Dial, Timeout: c.Timeout, ServerCertificateSHA256: c.ServerCertificateSHA256}

	generation, err := client.requestEpoch(ctx, generationHeader(c.RegistryID, store.ID))
	if err != nil {
		return nil, err
	}

	return &SerialRangeAuthority{store: store, generation: generation}, nil
}

// StartWithFallback tries alternate authenticated routes to the SAME
// generation registry. Every route must use the same durable history, ID
// and issuer binding. Use a parent deadline to bound all attempts. A lost
// reply consumes its generation even when another route succeeds.
func (c GenerationClient) StartWithFallback(ctx context.Context, store AnchoredSerialStore, alternates ...GenerationClient) (*SerialRangeAuthority, error) {
	if ctx == nil || len(alternates) > 31 {
		return nil, ErrPolicy
	}

	routes := append([]GenerationClient{c}, alternates...)
	for _, route := range routes {
		if route.RegistryID != c.RegistryID || route.RegistryID == [32]byte{} || route.RegistryID == store.ID || route.Timeout <= 0 || route.ServerCertificateSHA256 == [32]byte{} || route.Dial == nil {
			return nil, ErrPolicy
		}
	}

	if err := store.Reconcile(ctx); err != nil {
		return nil, err
	}

	var failures error

	for _, route := range routes {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		a, err := route.start(ctx, store)
		if err == nil {
			return a, nil
		}

		if failures == nil {
			failures = err
		} else {
			failures = errors.Join(failures, err)
		}
	}

	return nil, failures
}
