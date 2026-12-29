//go:build darwin || linux

package metadata_test

import (
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/saml/idp"
	"github.com/skarm/xmlsec/saml/metadata"
	"github.com/skarm/xmlsec/saml/protocol"
	"github.com/skarm/xmlsec/saml/replay"
)

func TestRolloverRestart(t *testing.T) {
	const env = "XMLSEC_ROLLOVER_TEST_DIR"
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	open := func(path string, data []byte) (*metadata.RefreshSet, metadata.PublicationStore) {
		store := openPublication(t, path)
		source := metadata.WellKnownResolver{EntityID: refreshID, Client: &http.Client{Transport: &publication{raw: data}}}
		set, err := metadata.NewRefreshSet([]metadata.RefreshConfig{{Store: &store, Source: source, Interval: time.Minute}}, nil, 1)
		if err != nil {
			t.Fatal(err)
		}
		return set, store
	}
	if dir := os.Getenv(env); dir != "" {
		data, err := os.ReadFile(filepath.Join(dir, "signed.xml"))
		if err != nil {
			t.Fatal(err)
		}
		set, _ := open(filepath.Join(dir, "replica"), data)
		if err = set.Refresh(ctx, refreshID); err != nil {
			t.Fatal(err)
		}
		if v, err := set.CurrentVersion(refreshID); err != nil || v.Generation != 2 || v.SHA256 != sha256.Sum256(data) {
			t.Fatal(v, err)
		}
		return
	}
	old, next := testcert.New(t), testcert.New(t)
	raw := refreshWire(t, next, next.Leaf.Raw, true)
	first := metadata.PublicationVersion{Generation: 1, SHA256: sha256.Sum256(refreshWire(t, old, old.Leaf.Raw, true))}
	target := metadata.PublicationVersion{Generation: 2, SHA256: sha256.Sum256(raw)}
	dir := t.TempDir()
	path := filepath.Join(dir, "replica")
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	set, replica := open(path, raw)
	controller := openPublication(t, t.TempDir())
	for _, store := range []metadata.PublicationStore{controller, replica} {
		if err := store.Initialize(ctx, refreshID, first, []crypto.PublicKey{old.RootKey.Public()}); err != nil {
			t.Fatal(err)
		}
	}
	if err := controller.Advance(ctx, refreshID, first, target, []crypto.PublicKey{next.RootKey.Public()}); err != nil {
		t.Fatal(err)
	}
	dial, pin := testcert.MutualTLS(t, func(conn *tls.Conn, p [32]byte) { _ = set.ServePublication(ctx, refreshID, conn, p, 4*time.Second) })
	cache, err := replay.NewMemoryStore(replay.Config{})
	if err != nil {
		t.Fatal(err)
	}
	identity, err := idp.NewIdentityProvider(idp.Config{EntityID: refreshID, Metadata: set, Replay: cache, AllowSigningKeyRotation: true, Signing: protocol.SigningKey{Key: old.LeafKey, CertificateDER: old.Leaf.Raw}})
	if err != nil {
		t.Fatal(err)
	}
	if err = identity.RotateSigningKey(ctx, next.LeafKey, next.Leaf.Raw, time.Now()); err == nil {
		t.Fatal("unpublished switch")
	}
	var calls, activated int
	route := metadata.PublicationReplica{CertificateSHA256: pin, Dial: func(ctx context.Context) (*tls.Conn, error) {
		calls++
		if calls == 1 {
			return nil, net.ErrClosed
		}
		return dial(ctx)
	}}
	job := metadata.Rollover{Store: controller, EntityID: refreshID, Version: target, AttemptTimeout: 4 * time.Second, RetryInterval: time.Second, Replicas: []metadata.PublicationReplica{route}}
	job.Activate = func(ctx context.Context, v metadata.PublicationVersion) error {
		activated++
		got, err := set.CurrentVersion(refreshID)
		if err != nil || got != v || v != target || ctx.Err() != nil {
			t.Fatal(got, err)
		}
		return identity.RotateSigningKey(ctx, next.LeafKey, next.Leaf.Raw, time.Now())
	}
	if err := job.Run(ctx); err != nil || activated != 1 || calls != 2 {
		t.Fatal(err, activated, calls)
	}
	fail := errors.New("key service unavailable")
	job.Activate = func(context.Context, metadata.PublicationVersion) error { activated++; return fail }
	if err := job.Run(ctx); !errors.Is(err, fail) || activated != 2 || calls != 3 {
		t.Fatal(err, activated, calls)
	}
	job.Version = first
	if err := job.Run(ctx); !errors.Is(err, metadata.ErrMetadata) || calls != 3 {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "signed.xml"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestRolloverRestart$")
	cmd.Env = append(os.Environ(), env+"="+dir)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
}
