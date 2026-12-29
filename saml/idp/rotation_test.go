package idp //nolint:testpackage // Reuses the local request, metadata and replay fixtures.

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"io"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/saml/metadata"
	"github.com/skarm/xmlsec/saml/protocol"
)

// Pause the first signature so rotation happens between the assertion and
// envelope signing operations.
type handoverSigner struct {
	crypto.Signer
	first           sync.Once
	started, resume chan struct{}
}

func (s *handoverSigner) Sign(r io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	s.first.Do(func() {
		close(s.started)
		<-s.resume
	})
	return s.Signer.Sign(r, digest, opts)
}

func TestRotateSigningKeyDuringIssue(t *testing.T) {
	t.Parallel()
	ctx, at := t.Context(), testcert.Now()
	until := at.Add(time.Hour)
	cfg, _ := issuanceConfig(t, metadata.HTTPPost, until, until)
	cfg.Replay = &issuanceReplayStore{}
	old := &handoverSigner{Signer: cfg.Signing.Key, started: make(chan struct{}), resume: make(chan struct{})}
	cfg.Signing.Key = old
	fixed, err := NewIdentityProvider(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := fixed.RotateSigningKey(ctx, old, cfg.Signing.CertificateDER, at); !errors.Is(err, ErrPolicy) {
		t.Fatalf("unexpected opt-in: %v", err)
	}

	cfg.AllowSigningKeyRotation = true
	cfg.UnsolicitedSPs = []string{spEntityID}
	provider, err := NewIdentityProvider(cfg)
	if err != nil {
		t.Fatal(err)
	}
	next := testcert.New(t)
	if err := provider.RotateSigningKey(ctx, next.LeafKey, next.Leaf.Raw, at); !errors.Is(err, ErrPolicy) {
		t.Fatalf("unpublished key: %v", err)
	}
	resolver := cfg.Metadata.(*metadataResolverSpy)
	publish := func(use string) {
		t.Helper()
		resolver.entities[idpEntityID] = issuanceEntity(t, metadata.EntityDescriptor{
			EntityID: idpEntityID, ValidUntil: until,
			IDP: &metadata.RoleDescriptor{
				Keys:      []metadata.KeyDescriptor{{Use: "signing", CertificateDER: cfg.Signing.CertificateDER}, {Use: use, CertificateDER: next.Leaf.Raw}},
				Endpoints: map[string][]metadata.Endpoint{metadata.SingleSignOnService: {{Binding: metadata.HTTPPost, Location: singleSignOnURL}}},
			},
		})
	}
	publish("encryption")
	if err := provider.RotateSigningKey(ctx, next.LeafKey, next.Leaf.Raw, at); !errors.Is(err, ErrPolicy) {
		t.Fatalf("encryption-only key: %v", err)
	}
	publish("signing")
	if err := provider.RotateSigningKey(ctx, next.LeafKey, next.Root.Raw, at); !errors.Is(err, ErrPolicy) {
		t.Fatalf("mismatched certificate: %v", err)
	}
	if err := provider.RotateSigningKey(ctx, next.LeafKey, next.Leaf.Raw, until); !errors.Is(err, metadata.ErrExpired) {
		t.Fatalf("expired role: %v", err)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if err := provider.RotateSigningKey(canceled, next.LeafKey, next.Leaf.Raw, at); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled rotation: %v", err)
	}

	request, err := provider.wrap(signedAndVerifiedRequest(t, false, false, false), "", false, at)
	if err != nil {
		t.Fatal(err)
	}
	auth := Authentication{NameID: "alice", AuthnInstant: at, AuthnContext: authenticationContext, SessionIndex: "one"}
	done := make(chan error, 1)
	go func() {
		issued, err := provider.Issue(ctx, request, auth, at)
		if err != nil {
			done <- err
			return
		}
		_, err = protocol.VerifyResponse(ctx, issued.Document(), []crypto.PublicKey{old.Public()}, issuanceResponseOptions(request.ID(), at))
		done <- err
	}()
	select {
	case err := <-done:
		t.Fatalf("no initial signature: %v", err)
	case <-old.started:
	}
	cert := bytes.Clone(next.Leaf.Raw)
	err = provider.RotateSigningKey(ctx, next.LeafKey, cert, at)
	close(old.resume)
	if initialErr := <-done; initialErr != nil {
		t.Fatalf("in-flight issuance: %v", initialErr)
	}
	if err != nil {
		t.Fatal(err)
	}
	clear(cert)
	issued, err := provider.IssueUnsolicited(ctx, UnsolicitedOptions{SP: spEntityID, At: at}, auth)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := protocol.VerifyUnsolicitedResponse(ctx, issued.Document(), []crypto.PublicKey{next.LeafKey.Public()}, issuanceResponseOptions("", at)); err != nil {
		t.Fatalf("new issuance: %v", err)
	}
}

type pausedResolver struct {
	metadata.Resolver
	pause           atomic.Bool
	started, resume chan struct{}
}

func (r *pausedResolver) Lookup(ctx context.Context, id string, at time.Time) (*metadata.Entity, error) {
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

func TestSubjectDecryptionHandover(t *testing.T) {
	t.Parallel()
	ctx, at := t.Context(), testcert.Now()
	until := at.Add(time.Hour)
	cfg, _ := issuanceConfig(t, metadata.HTTPPost, until, until)
	cfg.Replay = &issuanceReplayStore{}
	cfg.AllowSubject = true
	cfg.AllowDecryptionKeyRotation = true
	if _, err := NewIdentityProvider(cfg); !errors.Is(err, ErrPolicy) {
		t.Fatal("missing initial policy", err)
	}
	c := testcert.New(t)
	generate := func() (*rsa.PrivateKey, metadata.KeyDescriptor) {
		t.Helper()
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		template := *c.Leaf
		template.KeyUsage = x509.KeyUsageKeyEncipherment
		cert := testcert.Issue(t, &template, c.Root, &key.PublicKey, c.RootKey)
		return key, metadata.KeyDescriptor{Use: "encryption", CertificateDER: cert.Raw}
	}
	old, first := generate()
	next, second := generate()
	cfg.SubjectDecryption = &protocol.DecryptionOptions{Keys: []crypto.Decrypter{old}, MaxDecryptions: 7}
	source := cfg.Metadata.(*metadataResolverSpy)
	resolver := &pausedResolver{Resolver: source, started: make(chan struct{}), resume: make(chan struct{})}
	cfg.Metadata = resolver
	provider, err := NewIdentityProvider(cfg)
	if err != nil {
		t.Fatal(err)
	}
	publish := func(keys ...metadata.KeyDescriptor) {
		t.Helper()
		source.entities[idpEntityID] = issuanceEntity(t, metadata.EntityDescriptor{EntityID: idpEntityID, ValidUntil: until, IDP: &metadata.RoleDescriptor{Keys: keys, Endpoints: map[string][]metadata.Endpoint{metadata.SingleSignOnService: {{Binding: metadata.HTTPPost, Location: singleSignOnURL}}}}})
	}
	rotate := func(keys ...crypto.Decrypter) error { return provider.RotateDecryptionKeys(ctx, keys, at) }
	check := func(expected ...crypto.Decrypter) {
		t.Helper()
		opt, _, err := provider.requestPolicy(ctx, spEntityID, singleSignOnURL, metadata.HTTPPost, at)
		if len(expected) == 0 {
			if !errors.Is(err, ErrPolicy) {
				t.Fatal("retired provider still active", err)
			}
			return
		}
		o := opt.SubjectDecryption
		if err != nil || o == nil || o.MaxDecryptions != 7 || len(o.Keys) != len(expected) {
			t.Fatal("unexpected policy", err, o)
		}
		for i, k := range expected {
			if o.Keys[i] != k {
				t.Fatal("provider order", i)
			}
		}
	}
	publish(first)
	for _, keys := range [][]crypto.Decrypter{nil, {nil}, {next, old}, {old, old}} {
		if err := rotate(keys...); !errors.Is(err, ErrPolicy) {
			t.Fatal("invalid provider set", err)
		}
	}
	check(old)
	publish(first, second)
	resolver.pause.Store(true)
	done := make(chan error, 1)
	go func() { done <- rotate(old) }()
	select {
	case <-resolver.started:
	case err := <-done:
		t.Fatal("lookup skipped", err)
	}
	err = rotate(next, old)
	close(resolver.resume)
	if stale := <-done; err != nil || !errors.Is(stale, ErrPolicy) {
		t.Fatal("concurrent update", err, stale)
	}
	check(next, old)
	publish(second)
	check(next)
	if err := rotate(next); err != nil {
		t.Fatal(err)
	}
	publish(first, second)
	check(next)
	publish(first)
	check()
}
