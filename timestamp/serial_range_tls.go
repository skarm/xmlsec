package timestamp

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"io"
	"math/big"
	"os"
	"time"
)

// SerialRangeAuthority allocates disjoint ranges for remote TSA processes.
// Use a dedicated authenticated listener. Do not copy running issuers.
type SerialRangeAuthority struct {
	store      AnchoredSerialStore
	generation uint64
}

// NewSerialRangeAuthority consumes one never-reused generation from an
// independent, dedicated registry on every start. Preserve that registry
// across replacement of the working store and its anchor. Both stores
// must be bound in advance. All authorities for an issuer must use the
// same registry. Never roll back or recreate the registry.
func NewSerialRangeAuthority(ctx context.Context, registry, store AnchoredSerialStore) (*SerialRangeAuthority, error) {
	for _, root := range []*os.Root{registry.Root, registry.Anchor} {
		for _, working := range []*os.Root{store.Root, store.Anchor} {
			if err := checkSerialJournals(ctx, root, working); err != nil {
				return nil, err
			}
		}
	}

	if err := store.Reconcile(ctx); err != nil {
		return nil, err
	}

	generation, err := registry.reserveEpoch(ctx)
	if err != nil {
		return nil, err
	}

	return &SerialRangeAuthority{store: store, generation: generation}, nil
}

// Generation is the nonzero high word to provision on clients for this run.
func (a *SerialRangeAuthority) Generation() uint64 {
	if a == nil {
		return 0
	}

	return a.generation
}

// SerialRangeClient pins an issuer, allocation generation and TLS peer.
// Dial must honor cancellation and open a fresh mutually authenticated TLS
// connection to the configured authority. Use a dedicated client certificate.
type SerialRangeClient struct {
	ID                      [32]byte
	Generation              uint64
	ServerCertificateSHA256 [32]byte
	Dial                    func(context.Context) (*tls.Conn, error)
	Timeout                 time.Duration
}

const (
	rangeTag         = "TSA-RANGE/1"
	idOffset         = len(rangeTag)
	generationOffset = idOffset + 32
	challengeOffset  = generationOffset + 8
	requestSize      = challengeOffset + 32
)

func rangeHeader(id [32]byte, generation uint64) [requestSize]byte {
	var header [requestSize]byte
	copy(header[:], rangeTag)
	copy(header[idOffset:], id[:])
	binary.BigEndian.PutUint64(header[generationOffset:], generation)

	return header
}

// Serve handles one request and closes conn. Require verified client
// certificates on the listener and pin the authorized issuer's leaf here.
// A failed write can consume a reservation. Never reassign it on retry.
func (a *SerialRangeAuthority) Serve(ctx context.Context, conn *tls.Conn, clientCertificateSHA256 [32]byte, timeout time.Duration) error {
	if a.Generation() == 0 || a.store.ID == [32]byte{} {
		if conn != nil {
			_ = conn.Close()
		}

		return ErrPolicy
	}

	return a.store.serveEpoch(ctx, conn, clientCertificateSHA256, timeout, rangeHeader(a.store.ID, a.generation))
}

func (s AnchoredSerialStore) serveEpoch(ctx context.Context, conn *tls.Conn, clientCertificateSHA256 [32]byte, timeout time.Duration, expected [requestSize]byte) error {
	if conn == nil {
		return ErrPolicy
	}
	defer func() { _ = conn.Close() }()

	if ctx == nil || timeout <= 0 || clientCertificateSHA256 == [32]byte{} {
		return ErrPolicy
	}

	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stop()

	if err := verifyRangePeer(ctx, conn, clientCertificateSHA256); err != nil {
		return err
	}

	var response [requestSize + 8]byte
	if _, err := io.ReadFull(conn, response[:requestSize]); err != nil {
		return err
	}

	if !bytes.Equal(response[:challengeOffset], expected[:challengeOffset]) {
		return ErrPolicy
	}

	epoch, err := s.reserveEpoch(ctx)
	if err != nil {
		return err
	}

	binary.BigEndian.PutUint64(response[requestSize:], epoch)
	_, err = conn.Write(response[:])

	return err
}

// Reserve obtains a fresh range of 2^32 serials for TSAConfig.NextSerial.
// The resulting function works offline. Discard it on restart. A failed
// attempt returns no range. Never retry by restoring an earlier response.
func (c SerialRangeClient) Reserve(ctx context.Context) (func(context.Context) (*big.Int, error), error) {
	if ctx == nil || c.Dial == nil || c.Timeout <= 0 || c.Generation == 0 || c.ID == [32]byte{} || c.ServerCertificateSHA256 == [32]byte{} {
		return nil, ErrPolicy
	}

	epoch, err := c.requestEpoch(ctx, rangeHeader(c.ID, c.Generation))
	if err != nil {
		return nil, err
	}

	return serialRange(c.Generation, epoch), nil
}

func (c SerialRangeClient) requestEpoch(ctx context.Context, request [requestSize]byte) (uint64, error) {
	ctx, cancel := context.WithTimeout(ctx, c.Timeout)
	defer cancel()

	if err := ctx.Err(); err != nil {
		return 0, err
	}

	conn, err := c.Dial(ctx)
	if conn != nil {
		defer func() { _ = conn.Close() }()
	}

	if err != nil {
		return 0, err
	}

	if conn == nil {
		return 0, ErrPolicy
	}

	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stop()

	if err := verifyRangePeer(ctx, conn, c.ServerCertificateSHA256); err != nil {
		return 0, err
	}

	if _, err := rand.Read(request[challengeOffset:]); err != nil {
		return 0, err
	}

	if _, err := conn.Write(request[:]); err != nil {
		return 0, err
	}

	var response [requestSize + 8]byte
	if _, err := io.ReadFull(conn, response[:]); err != nil {
		return 0, err
	}

	epoch := binary.BigEndian.Uint64(response[requestSize:])
	if epoch == 0 || !bytes.Equal(request[:], response[:requestSize]) {
		return 0, ErrPolicy
	}

	if err := ctx.Err(); err != nil {
		return 0, err
	}

	return epoch, nil
}

func verifyRangePeer(ctx context.Context, conn *tls.Conn, pin [32]byte) error {
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return err
	}

	if err := conn.HandshakeContext(ctx); err != nil {
		return err
	}

	state := conn.ConnectionState()
	if state.Version < tls.VersionTLS13 || len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 ||
		sha256.Sum256(state.PeerCertificates[0].Raw) != pin {
		return ErrPolicy
	}

	return ctx.Err()
}

func (s AnchoredSerialStore) reserveEpoch(ctx context.Context) (uint64, error) {
	next, err := s.Reserve(ctx)
	if err != nil {
		return 0, err
	}

	first, err := next(ctx)
	if err != nil {
		return 0, err
	}

	first.Rsh(first, 32)

	if !first.IsUint64() || first.Sign() == 0 {
		return 0, ErrPolicy
	}

	return first.Uint64(), nil
}
