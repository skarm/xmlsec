package sp //nolint:testpackage // Reuses the local SP configuration and trusted entity fixtures.

import (
	"bytes"
	"context"
	"crypto"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/saml/binding"
	"github.com/skarm/xmlsec/saml/metadata"
	"github.com/skarm/xmlsec/saml/protocol"
)

// Pause one lookup after the rotation has read the active key. A second
// rotation can publish while the first caller still has a stale snapshot.
type pausedPublication struct {
	metadata.Resolver
	pause           atomic.Bool
	started, resume chan struct{}
}

func (r *pausedPublication) Lookup(ctx context.Context, id string, at time.Time) (*metadata.Entity, error) {
	if r.pause.CompareAndSwap(true, false) {
		close(r.started)
		select {
		case <-r.resume:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return r.Resolver.Lookup(ctx, id, at)
}

func TestRotateSigningKeyDuringBegin(t *testing.T) {
	t.Parallel()
	ctx, at := t.Context(), testcert.Now()
	cfg, source, requests, _ := serviceProviderConfig(t)
	resolver := &pausedPublication{Resolver: source, started: make(chan struct{}), resume: make(chan struct{})}
	cfg.Metadata = resolver
	source.entities = trustedMetadataEntities(t, cfg, time.Hour, time.Hour, singleSignOnURL)
	old := cfg.Signing
	next := testcert.New(t)
	fixed, err := NewServiceProvider(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := fixed.RotateSigningKey(ctx, old.Key, old.CertificateDER, at); !errors.Is(err, ErrPolicy) {
		t.Fatal(err)
	}
	cfg.AllowSigningKeyRotation = true
	sp, err := NewServiceProvider(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := sp.RotateSigningKey(ctx, next.LeafKey, next.Leaf.Raw, at); !errors.Is(err, ErrPolicy) {
		t.Fatal("unpublished", err)
	}
	begin := BeginOptions{IDP: idpEntityID, At: at, BrowserBinding: bytes.Repeat([]byte{7}, 32)}
	opts := protocol.RequestOptions{Issuer: spEntityID, Destination: singleSignOnURL, ACS: []metadata.Endpoint{{Binding: metadata.HTTPPost, Location: assertionConsumerURL}}, At: at}
	check := func(expected crypto.PublicKey) {
		t.Helper()
		out, err := sp.Begin(ctx, begin)
		if err != nil {
			t.Fatal(err)
		}
		req, err := protocol.VerifyRedirectRequest(ctx, out.RawQuery(), []crypto.PublicKey{expected}, opts, binding.Options{})
		if err != nil || req.ID() != requests.pending.RequestID {
			t.Fatal("signed request", err)
		}
	}
	check(old.Key.Public())
	cfg.Signing = protocol.SigningKey{Key: next.LeafKey, CertificateDER: next.Leaf.Raw}
	previous := source.entities
	source.entities = trustedMetadataEntities(t, cfg, time.Hour, time.Hour, singleSignOnURL)
	if out, err := sp.Begin(ctx, begin); out != nil || !errors.Is(err, ErrPolicy) || requests.puts != 1 {
		t.Fatal("removed key", err, requests.puts)
	}
	if err := sp.RotateSigningKey(ctx, next.LeafKey, next.Root.Raw, at); !errors.Is(err, ErrPolicy) {
		t.Fatal("wrong certificate", err)
	}
	if err := sp.RotateSigningKey(ctx, next.LeafKey, next.Leaf.Raw, at.Add(time.Hour)); !errors.Is(err, metadata.ErrExpired) {
		t.Fatal("expired", err)
	}

	resolver.pause.Store(true)
	done := make(chan error, 1)
	go func() { done <- sp.RotateSigningKey(ctx, next.LeafKey, next.Leaf.Raw, at) }()
	select {
	case <-resolver.started:
	case err := <-done:
		t.Fatalf("missing metadata check: %v", err)
	}
	cert := bytes.Clone(next.Leaf.Raw)
	err = sp.RotateSigningKey(ctx, next.LeafKey, cert, at)
	close(resolver.resume)
	if stale := <-done; !errors.Is(stale, ErrPolicy) || err != nil {
		t.Fatalf("concurrent switch %v, stale %v", err, stale)
	}
	clear(cert)
	if !bytes.Equal(sp.active.Load().CertificateDER, next.Leaf.Raw) {
		t.Fatal("certificate was not copied")
	}
	check(next.LeafKey.Public())
	source.entities = previous
	if out, err := sp.Begin(ctx, begin); out != nil || !errors.Is(err, ErrPolicy) || requests.puts != 2 {
		t.Fatal("replacement no longer published", err)
	}
}

func TestSPRotationKeepsPreparedPOST(t *testing.T) {
	t.Parallel()
	ctx, at := t.Context(), testcert.Now()
	cfg, source, requests, _ := serviceProviderConfig(t)
	cfg.AllowSigningKeyRotation = true
	old, next := cfg.Signing, testcert.New(t)
	source.entities = make(map[string]*metadata.Entity)
	for _, spec := range []metadata.EntityDescriptor{
		{EntityID: spEntityID, ValidUntil: at.Add(time.Hour), SP: &metadata.RoleDescriptor{
			Keys:      []metadata.KeyDescriptor{{CertificateDER: old.CertificateDER}, {CertificateDER: next.Leaf.Raw}},
			Endpoints: map[string][]metadata.Endpoint{metadata.AssertionConsumerService: {{Binding: metadata.HTTPPost, Location: assertionConsumerURL, Indexed: true}}},
		}},
		{EntityID: idpEntityID, ValidUntil: at.Add(time.Hour), IDP: &metadata.RoleDescriptor{
			Keys:      []metadata.KeyDescriptor{{CertificateDER: testcert.New(t).Leaf.Raw}},
			Endpoints: map[string][]metadata.Endpoint{metadata.SingleSignOnService: {{Binding: metadata.HTTPPost, Location: singleSignOnURL}}},
		}},
	} {
		doc, err := metadata.Build(ctx, spec, at, metadata.Options{})
		if err != nil {
			t.Fatal(err)
		}
		raw, err := doc.XML(ctx)
		if err != nil {
			t.Fatal(err)
		}
		snapshot, err := metadata.ParseTrusted(ctx, raw, at, metadata.Options{})
		if err != nil {
			t.Fatal(err)
		}
		source.entities[spec.EntityID], err = snapshot.Find(spec.EntityID, at)
		if err != nil {
			t.Fatal(err)
		}
	}
	sp, err := NewServiceProvider(cfg)
	if err != nil {
		t.Fatal(err)
	}
	begin := BeginOptions{Binding: metadata.HTTPPost, IDP: idpEntityID, At: at, BrowserBinding: bytes.Repeat([]byte{7}, 32)}
	first, err := sp.Begin(ctx, begin)
	if err != nil {
		t.Fatal(err)
	}
	if err := sp.RotateSigningKey(ctx, next.LeafKey, next.Leaf.Raw, at); err != nil {
		t.Fatal(err)
	}
	second, err := sp.Begin(ctx, begin)
	if err != nil {
		t.Fatal(err)
	}
	if first.RequestID() == second.RequestID() || requests.puts != 2 {
		t.Fatal("pending requests")
	}
	check := func(out *Outbound, key crypto.PublicKey) {
		t.Helper()
		var form bytes.Buffer
		if _, err := out.WritePOST(ctx, &form); err != nil {
			t.Fatal(err)
		}
		msg, err := binding.DecodePOST(ctx, form.Bytes(), binding.Request, binding.POSTLimits{})
		if err != nil {
			t.Fatal(err)
		}
		opts := protocol.RequestOptions{Issuer: spEntityID, Destination: singleSignOnURL, ACS: []metadata.Endpoint{{Binding: metadata.HTTPPost, Location: assertionConsumerURL}}, At: at}
		verified, err := protocol.VerifyAuthnRequest(ctx, msg.UnverifiedDocument(), []crypto.PublicKey{key}, opts)
		if err != nil || verified.ID() != out.RequestID() {
			t.Fatal("POST signature", err)
		}
	}
	check(first, old.Key.Public())
	check(second, next.LeafKey.Public())
}
