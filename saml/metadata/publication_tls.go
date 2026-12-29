package metadata

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"time"
)

// PublicationReplica pins a distinct replica on a dedicated mutual TLS
// management channel. Dial must honor cancellation and open a fresh connection.
type PublicationReplica struct {
	Dial              func(context.Context) (*tls.Conn, error)
	CertificateSHA256 [32]byte
}

const publicationTag = "SAML-PUBLICATION/1"

// Publish distributes the current policy to preinitialized replicas, requiring
// all to refresh and acknowledge the same live publication within timeout.
// Keep policy stable and clocks synchronized during rollout. Partial progress
// survives errors. Retry with the identical policy before switching keys.
func (s PublicationStore) Publish(ctx context.Context, id string, want PublicationVersion, timeout time.Duration, replicas ...PublicationReplica) error {
	if ctx == nil || timeout <= 0 || !want.valid() || !validReplicas(replicas) {
		return ErrMetadata
	}

	return s.publish(ctx, id, want, timeout, replicas, nil)
}

func validReplicas(replicas []PublicationReplica) bool {
	if len(replicas) == 0 || len(replicas) > 4096 {
		return false
	}

	seen := make(map[[32]byte]bool)
	for _, r := range replicas {
		if r.Dial == nil || r.CertificateSHA256 == [32]byte{} || seen[r.CertificateSHA256] {
			return false
		}

		seen[r.CertificateSHA256] = true
	}

	return true
}

func (s PublicationStore) publish(ctx context.Context, id string, want PublicationVersion, timeout time.Duration, replicas []PublicationReplica, activate func(context.Context, PublicationVersion) error) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	p, raw, err := s.snapshot(ctx, id)
	if err != nil {
		return err
	}

	if p.Version != want {
		return ErrMetadata
	}

	var earliest time.Time

	for i, r := range replicas {
		expiry, err := r.send(ctx, raw)
		if err != nil {
			return &deliveryFailure{fmt.Errorf("replica %d: %w", i, err)}
		}

		if earliest.IsZero() || expiry.Before(earliest) {
			earliest = expiry
		}
	}

	dir, err := s.lock(ctx, id)
	if err != nil {
		return err
	}
	defer func() { _ = dir.Close() }()

	_, latest, err := s.load(id)
	if err != nil {
		return err
	}

	if !bytes.Equal(raw, latest) {
		return ErrMetadata
	}

	if !time.Now().Before(earliest) {
		return &deliveryFailure{ErrExpired}
	}

	if activate != nil {
		activation, cancelActivation := context.WithDeadline(ctx, earliest)
		defer cancelActivation()

		if err := activation.Err(); err != nil {
			return err
		}

		return activate(activation, want)
	}

	return ctx.Err()
}

func (r PublicationReplica) send(ctx context.Context, raw []byte) (time.Time, error) {
	conn, err := r.Dial(ctx)
	if err != nil {
		return time.Time{}, err
	}

	if conn == nil {
		return time.Time{}, ErrMetadata
	}
	defer func() { _ = conn.Close() }()

	stop := context.AfterFunc(ctx, func() { _ = conn.NetConn().Close() })
	defer stop()

	if err = checkPeer(ctx, conn, r.CertificateSHA256); err != nil {
		return time.Time{}, err
	}

	size := len(raw)
	if size > maxManifest {
		return time.Time{}, ErrMetadata
	}

	var challenge [32]byte
	rand.Read(challenge[:])
	msg := append([]byte(publicationTag), challenge[:]...)
	msg = binary.BigEndian.AppendUint32(msg, uint32(size))

	msg = append(msg, raw...)
	if _, err = conn.Write(msg); err != nil {
		return time.Time{}, err
	}

	var ack [sha256.Size + 8]byte
	if _, err = io.ReadFull(conn, ack[:]); err != nil {
		return time.Time{}, err
	}

	sum := sha256.Sum256(msg)
	if !bytes.Equal(ack[:sha256.Size], sum[:]) {
		return time.Time{}, ErrMetadata
	}

	var millis int64
	if _, err = binary.Decode(ack[sha256.Size:], binary.BigEndian, &millis); err != nil {
		return time.Time{}, err
	}

	expiry := time.UnixMilli(millis)
	if !time.Now().Before(expiry) {
		return time.Time{}, ErrExpired
	}

	return expiry, ctx.Err()
}

// ServePublication handles one connection and closes it. The pinned controller
// is authorized to replace all publisher keys for id. Require client certificate
// verification on the listener and use a distinct certificate per replica.
func (s *RefreshSet) ServePublication(ctx context.Context, id string, conn *tls.Conn, controllerPin [32]byte, timeout time.Duration) error {
	if conn == nil {
		return ErrMetadata
	}
	defer func() { _ = conn.Close() }()

	peer := s.peer(id)
	if ctx == nil || timeout <= 0 || peer == nil || peer.config.Store == nil || controllerPin == [32]byte{} {
		return ErrMetadata
	}

	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	stop := context.AfterFunc(ctx, func() { _ = conn.NetConn().Close() })
	defer stop()

	if err := checkPeer(ctx, conn, controllerPin); err != nil {
		return err
	}

	var header [len(publicationTag) + 32 + 4]byte
	if _, err := io.ReadFull(conn, header[:]); err != nil {
		return err
	}

	n := binary.BigEndian.Uint32(header[len(header)-4:])
	if string(header[:len(publicationTag)]) != publicationTag || n == 0 || n > maxManifest {
		return ErrMetadata
	}

	raw := make([]byte, n)
	if _, err := io.ReadFull(conn, raw); err != nil {
		return err
	}

	until, err := peer.apply(ctx, id, raw)
	if err != nil {
		return err
	}

	sum := sha256.Sum256(append(header[:], raw...))
	_, err = conn.Write(binary.BigEndian.AppendUint64(sum[:], uint64(until.UnixMilli())))

	return err
}

func (r *RefreshingResolver) apply(ctx context.Context, id string, raw []byte) (time.Time, error) {
	store := r.config.Store
	if err := store.install(ctx, id, nil, raw); err != nil {
		return time.Time{}, err
	}

	if err := r.Refresh(ctx); err != nil {
		return time.Time{}, err
	}

	p, latest, err := store.snapshot(ctx, id)
	if err != nil {
		return time.Time{}, err
	}

	now := r.config.Now()
	r.mu.Lock()
	defer r.mu.Unlock()

	if !bytes.Equal(raw, latest) || r.current == nil || r.currentVersion != p.Version || now.IsZero() || !now.Before(r.current.refreshDeadline()) {
		return time.Time{}, ErrExpired
	}

	return r.current.refreshDeadline(), ctx.Err()
}

func checkPeer(ctx context.Context, conn *tls.Conn, pin [32]byte) error {
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return err
	}

	if err := conn.HandshakeContext(ctx); err != nil {
		return err
	}

	state := conn.ConnectionState()
	if state.Version < tls.VersionTLS13 || len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 || sha256.Sum256(state.PeerCertificates[0].Raw) != pin {
		return ErrMetadata
	}

	return ctx.Err()
}
