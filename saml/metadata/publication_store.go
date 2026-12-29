package metadata

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"os"
	"time"

	"github.com/skarm/xmlsec/internal/dirlock"
	"github.com/skarm/xmlsec/saml/internal/xmlsig"
)

// PublicationStore persists the trusted publisher keys and version for one
// entity. Use an immutable policy and a dedicated private local directory
// (0700, Linux or Darwin). Protect the directory against rollback externally.
// The caller owns Root and must keep it open and stable.
type PublicationStore struct {
	Root    *os.Root
	Options Options
}

const (
	publicationPath = "publication.v1"
	pendingPath     = "pending"
	maxManifest     = 256 << 10
)

type manifest struct {
	Entity  string
	Version PublicationVersion
	Keys    [][]byte
}

func (m manifest) encode() ([]byte, error) {
	data, err := json.Marshal(m)
	if err != nil || len(data) > maxManifest-sha256.Size {
		return nil, ErrMetadata
	}

	sum := sha256.Sum256(data)

	return append(data, sum[:]...), nil
}

func (s PublicationStore) decode(id string, data []byte) (Publication, error) {
	var m manifest
	if len(data) <= sha256.Size || len(data) > maxManifest || json.Unmarshal(data[:len(data)-sha256.Size], &m) != nil || m.Entity != id || !m.Version.valid() || len(m.Keys) == 0 || len(m.Keys) > xmlsig.MaxTrustedKeys {
		return Publication{}, ErrMetadata
	}

	canonical, err := m.encode()
	if err != nil || !bytes.Equal(data, canonical) {
		return Publication{}, ErrMetadata
	}

	keys := make([]crypto.PublicKey, len(m.Keys))
	for i, der := range m.Keys {
		key, err := x509.ParsePKIXPublicKey(der)
		if err != nil {
			return Publication{}, ErrMetadata
		}

		keys[i] = key
	}

	v, err := NewVerifier(Config{TrustedKeys: keys, Options: s.Options})
	if err != nil {
		return Publication{}, err
	}

	return Publication{Version: m.Version, Verifier: v}, nil
}

// Initialize provisions an empty store from independent trusted inputs.
// Only public keys with a PKIX representation are supported.
func (s PublicationStore) Initialize(ctx context.Context, id string, v PublicationVersion, keys []crypto.PublicKey) error {
	return s.change(ctx, id, PublicationVersion{}, v, keys)
}

// Advance replaces exactly expected with a higher generation.
func (s PublicationStore) Advance(ctx context.Context, id string, expected, v PublicationVersion, keys []crypto.PublicKey) error {
	if !expected.valid() {
		return ErrMetadata
	}

	return s.change(ctx, id, expected, v, keys)
}

func (s PublicationStore) change(ctx context.Context, id string, expected, v PublicationVersion, keys []crypto.PublicKey) error {
	if len(keys) == 0 || len(keys) > xmlsig.MaxTrustedKeys || v.Generation <= expected.Generation {
		return ErrMetadata
	}

	verifier, err := NewVerifier(Config{TrustedKeys: keys, Options: s.Options})
	if err != nil {
		return err
	}

	m := manifest{Entity: id, Version: v}

	for _, k := range verifier.keys {
		der, err := x509.MarshalPKIXPublicKey(k)
		if err != nil {
			return ErrMetadata
		}

		m.Keys = append(m.Keys, der)
	}

	raw, err := m.encode()
	if err != nil {
		return err
	}

	return s.install(ctx, id, &expected, raw)
}

// Read reloads and validates the durable policy, including after a restart.
func (s PublicationStore) Read(ctx context.Context, id string) (Publication, error) {
	p, _, err := s.snapshot(ctx, id)
	return p, err
}

func (s PublicationStore) snapshot(ctx context.Context, id string) (Publication, []byte, error) {
	dir, err := s.lock(ctx, id)
	if err != nil {
		return Publication{}, nil, err
	}
	defer func() { _ = dir.Close() }()

	return s.load(id)
}

func (s PublicationStore) lock(ctx context.Context, id string) (*os.File, error) {
	if ctx == nil || s.Root == nil || !validEntityID(id) {
		return nil, ErrMetadata
	}

	d, err := s.Root.Open(".")
	if err != nil {
		return nil, err
	}

	info, err := d.Stat()
	if err != nil || !info.IsDir() || !dirlock.Private(info, 0o700) {
		_ = d.Close()
		return nil, ErrMetadata
	}

	for {
		if err = ctx.Err(); err != nil {
			break
		}

		err = dirlock.TryAcquire(d)
		if !errors.Is(err, dirlock.ErrBusy) {
			if err == nil {
				err = d.Sync()
			}

			if err == nil {
				return d, nil
			}

			break
		}

		select {
		case <-ctx.Done():
		case <-time.After(5 * time.Millisecond):
		}
	}

	_ = d.Close()

	return nil, err
}

func (s PublicationStore) load(id string) (Publication, []byte, error) {
	info, err := s.Root.Lstat(publicationPath)
	if err != nil {
		return Publication{}, nil, err
	}

	if !info.Mode().IsRegular() || !dirlock.Private(info, 0o600) || info.Size() > maxManifest {
		return Publication{}, nil, ErrMetadata
	}

	f, err := s.Root.Open(publicationPath)
	if err != nil {
		return Publication{}, nil, err
	}
	defer func() { _ = f.Close() }()

	raw, err := io.ReadAll(io.LimitReader(f, maxManifest+1))
	if err != nil {
		return Publication{}, nil, err
	}

	p, err := s.decode(id, raw)

	return p, raw, err
}

// A remote retry (nil expected) may repeat only the exact same policy.
func (s PublicationStore) install(ctx context.Context, id string, expected *PublicationVersion, raw []byte) error {
	next, err := s.decode(id, raw)
	if err != nil {
		return err
	}

	dir, err := s.lock(ctx, id)
	if err != nil {
		return err
	}
	defer func() { _ = dir.Close() }()

	if expected != nil && !expected.valid() {
		if _, err = dir.Readdirnames(1); !errors.Is(err, io.EOF) {
			return ErrMetadata
		}
	} else {
		old, prev, err := s.load(id)
		if err != nil {
			return err
		}

		if expected == nil && bytes.Equal(prev, raw) {
			return nil
		}

		if expected != nil && *expected != old.Version || next.Version.Generation <= old.Version.Generation {
			return ErrMetadata
		}
	}

	if err = ctx.Err(); err != nil {
		return err
	}

	return s.replace(dir, raw)
}

func (s PublicationStore) replace(dir *os.File, raw []byte) error {
	info, err := s.Root.Lstat(pendingPath)
	if err == nil {
		if !info.Mode().IsRegular() || !dirlock.Private(info, 0o600) {
			return ErrMetadata
		}

		if err = s.Root.Remove(pendingPath); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	f, err := s.Root.OpenFile(pendingPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}

	if _, err = f.Write(raw); err == nil {
		err = f.Sync()
	}

	if closeErr := f.Close(); err == nil {
		err = closeErr
	}

	if err != nil {
		return err
	}

	if err = s.Root.Rename(pendingPath, publicationPath); err != nil {
		return err
	}

	return dir.Sync()
}
