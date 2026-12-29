package xades

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"io"
	"time"
)

// SealingController triggers a pass on the single durable owner of an archive.
// Dial must open a new verified mutual TLS connection and respect cancellation.
// A lost reply leaves the result unknown. Retry against the same journal.
type SealingController struct {
	ArchiveID              [32]byte
	OwnerCertificateSHA256 [32]byte
	Dial                   func(context.Context) (*tls.Conn, error)
	Timeout                time.Duration
}

const renewalTag = "XADES-RENEW/1"

type renewalRequest [len(renewalTag) + 64]byte

func renewalHeader(id [32]byte) renewalRequest {
	var header renewalRequest
	copy(header[:], renewalTag)
	copy(header[len(renewalTag):], id[:])

	return header
}

// RunOnce requests a due check. The owner selects the clock, policy, keys,
// snapshot and TSA. The returned deadline is UTC with nanosecond precision.
func (c SealingController) RunOnce(ctx context.Context) (time.Time, error) {
	if ctx == nil || c.Dial == nil || c.ArchiveID == [32]byte{} || c.Timeout <= 0 || c.OwnerCertificateSHA256 == [32]byte{} {
		return time.Time{}, ErrEvidenceRecord
	}

	ctx, cancel := context.WithTimeout(ctx, c.Timeout)
	defer cancel()

	if err := ctx.Err(); err != nil {
		return time.Time{}, err
	}

	conn, err := c.Dial(ctx)
	if conn != nil {
		defer func() { _ = conn.Close() }()
	}

	if err != nil {
		return time.Time{}, err
	}

	if conn == nil {
		return time.Time{}, ErrEvidenceRecord
	}

	stop := context.AfterFunc(ctx, func() { _ = conn.NetConn().Close() })
	defer stop()

	if err = checkRenewalPeer(ctx, conn, c.OwnerCertificateSHA256); err != nil {
		return time.Time{}, err
	}

	req := renewalHeader(c.ArchiveID)
	rand.Read(req[len(req)-32:])

	if _, err = conn.Write(req[:]); err != nil {
		return time.Time{}, err
	}

	var response [len(req) + 15]byte
	if _, err = io.ReadFull(conn, response[:]); err != nil {
		return time.Time{}, err
	}

	var due time.Time
	if !bytes.Equal(response[:len(req)], req[:]) || due.UnmarshalBinary(response[len(req):]) != nil || due.IsZero() {
		return time.Time{}, ErrEvidenceRecord
	}

	return due.UTC(), ctx.Err()
}

// ServeRenewal handles one authenticated trigger and closes conn. Require
// verified client certificates on a dedicated TLS 1.3 listener. Pin one
// authorized scheduler per call. Every owner for this archive must share
// the same locked store and the same atomic revision history.
func (j *SealingRenewalJob) ServeRenewal(ctx context.Context, conn *tls.Conn, pin [32]byte, timeout time.Duration) error {
	if conn == nil {
		return ErrEvidenceRecord
	}
	defer func() { _ = conn.Close() }()

	if j == nil || j.Store == nil || j.Store.ID == [32]byte{} || ctx == nil || pin == [32]byte{} || timeout <= 0 {
		return ErrEvidenceRecord
	}

	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	stop := context.AfterFunc(ctx, func() { _ = conn.NetConn().Close() })
	defer stop()

	if err := checkRenewalPeer(ctx, conn, pin); err != nil {
		return err
	}

	var req renewalRequest
	if _, err := io.ReadFull(conn, req[:]); err != nil {
		return err
	}

	expected := renewalHeader(j.Store.ID)
	if !bytes.Equal(req[:len(req)-32], expected[:len(req)-32]) {
		return ErrEvidenceRecord
	}

	due, err := j.RunOnce(ctx)
	if err != nil {
		return err
	}

	data, err := due.UTC().MarshalBinary()
	if err != nil {
		return err
	}

	_, err = conn.Write(append(req[:], data...))

	return err
}

func checkRenewalPeer(ctx context.Context, conn *tls.Conn, pin [32]byte) error {
	end, _ := ctx.Deadline()
	if err := conn.SetDeadline(end); err != nil {
		return err
	}

	if err := conn.HandshakeContext(ctx); err != nil {
		return err
	}

	state := conn.ConnectionState()
	if state.Version < tls.VersionTLS13 || len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 || sha256.Sum256(state.PeerCertificates[0].Raw) != pin {
		return ErrEvidenceRecord
	}

	return ctx.Err()
}
