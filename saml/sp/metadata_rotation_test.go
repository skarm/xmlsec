package sp //nolint:testpackage // Reuses the local SP configuration and trusted entity fixtures.

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/saml/idp"
	"github.com/skarm/xmlsec/saml/metadata"
	"github.com/skarm/xmlsec/saml/protocol"
	"github.com/skarm/xmlsec/saml/replay"
	"github.com/skarm/xmlsec/xmldsig"
)

func TestLiveIDPSigningKeyRotation(t *testing.T) {
	t.Parallel()
	liveRotation(t, false)
}

func TestCoordinatedSigningKeyRotation(t *testing.T) {
	t.Parallel()
	liveRotation(t, true)
}

func liveRotation(t *testing.T, coordinated bool) {
	t.Helper()
	ctx, at := t.Context(), testcert.Now()
	publisher, old, next := testcert.New(t), testcert.New(t), testcert.New(t)
	verifier, err := metadata.NewVerifier(metadata.Config{TrustedKeys: []crypto.PublicKey{publisher.LeafKey.Public()}})
	if err != nil {
		t.Fatal(err)
	}

	var current atomic.Value
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", metadata.MediaType)
		_, _ = w.Write(current.Load().([]byte))
	}))
	defer server.Close()

	cfg, local, _, _ := serviceProviderConfig(t)
	local.entities = trustedMetadataEntities(t, cfg, time.Hour, time.Hour, singleSignOnURL)
	source := metadata.RefreshConfig{
		Source: metadata.WellKnownResolver{EntityID: idpEntityID, Verifier: verifier, Client: server.Client()},
		URL:    server.URL, Interval: time.Minute, Now: func() time.Time { return at },
	}
	var identityMetadata metadata.Resolver
	var refresh func([]byte)
	if coordinated {
		var publication metadata.Publication
		var offline bool
		replica := func(secondary bool) *metadata.RefreshSet {
			t.Helper()
			c := source
			c.Source.Verifier = nil
			c.Publication = func(_ context.Context, id string) (metadata.Publication, error) {
				if id != idpEntityID || secondary && offline {
					return metadata.Publication{}, metadata.ErrMetadata
				}
				return publication, nil
			}
			set, err := metadata.NewRefreshSet([]metadata.RefreshConfig{c}, local, 1)
			if err != nil {
				t.Fatal(err)
			}
			return set
		}
		spView, idpView := replica(false), replica(true)
		cfg.Metadata, identityMetadata = spView, idpView
		refresh = func(raw []byte) {
			t.Helper()
			publication.Version.Generation++
			publication.Version.SHA256 = sha256.Sum256(raw)
			publication.Verifier = verifier
			if publication.Version.Generation == 2 {
				offline = true
				if err := metadata.RefreshReplicas(ctx, idpEntityID, publication.Version, spView, idpView); err == nil {
					t.Fatal("one failed replica permitted switch")
				}
				a, err := spView.CurrentVersion(idpEntityID)
				if err != nil || a != publication.Version {
					t.Fatal(a, err)
				}
				b, err := idpView.CurrentVersion(idpEntityID)
				if err != nil || b.Generation != 1 {
					t.Fatal(b, err)
				}
				offline = false
			}
			if err := metadata.RefreshReplicas(ctx, idpEntityID, publication.Version, spView, idpView); err != nil {
				t.Fatal(err)
			}
		}
	} else {
		source.Fallback = local
		resolver, err := metadata.NewRefreshingResolver(source)
		if err != nil {
			t.Fatal(err)
		}
		cfg.Metadata, identityMetadata = resolver, resolver
		refresh = func([]byte) {
			t.Helper()
			if err := resolver.Refresh(ctx); err != nil {
				t.Fatal(err)
			}
		}
	}
	cfg.UnsolicitedIDPs = []string{idpEntityID}
	cfg.Replay, err = replay.NewMemoryStore(replay.Config{})
	if err != nil {
		t.Fatal(err)
	}
	service, err := NewServiceProvider(cfg)
	if err != nil {
		t.Fatal(err)
	}

	publish := func(keys ...testcert.Chain) {
		t.Helper()
		role := &metadata.RoleDescriptor{
			Endpoints:     map[string][]metadata.Endpoint{metadata.SingleSignOnService: {{Binding: metadata.HTTPRedirect, Location: singleSignOnURL}}},
			NameIDFormats: []string{protocol.NameIDPersistent},
		}
		for _, k := range keys {
			role.Keys = append(role.Keys, metadata.KeyDescriptor{Use: "signing", CertificateDER: k.Leaf.Raw})
		}
		doc, err := metadata.Build(ctx, metadata.EntityDescriptor{EntityID: idpEntityID, ValidUntil: at.Add(time.Hour), IDP: role}, at, metadata.Options{})
		if err != nil {
			t.Fatal(err)
		}
		signed, err := metadata.Sign(ctx, doc, publisher.LeafKey, publisher.Leaf.Raw, xmldsig.ECDSASHA256, at, metadata.Options{})
		if err != nil {
			t.Fatal(err)
		}
		raw, err := signed.XML(ctx)
		if err != nil {
			t.Fatal(err)
		}
		current.Store(raw)
		refresh(raw)
	}

	identity, err := idp.NewIdentityProvider(idp.Config{
		EntityID: idpEntityID, Metadata: identityMetadata, Replay: cfg.Replay, UnsolicitedSPs: []string{spEntityID},
		AllowSigningKeyRotation: true,
		Signing:                 protocol.SigningKey{Key: old.LeafKey, CertificateDER: old.Leaf.Raw},
	})
	if err != nil {
		t.Fatal(err)
	}
	issue := func() []byte {
		t.Helper()
		issued, err := identity.IssueUnsolicited(ctx, idp.UnsolicitedOptions{SP: spEntityID, At: at}, idp.Authentication{
			NameID: "alice", NameIDFormat: protocol.NameIDPersistent, AuthnInstant: at, AuthnContext: "urn:test:password",
		})
		if err != nil {
			t.Fatal(err)
		}
		var form bytes.Buffer
		if _, err := issued.WritePOST(ctx, &form); err != nil {
			t.Fatal(err)
		}
		return form.Bytes()
	}
	consume := func(form []byte, want error) {
		t.Helper()
		got, err := service.ConsumeUnsolicitedPOST(ctx, form, UnsolicitedOptions{Issuer: idpEntityID, Destination: assertionConsumerURL, At: at})
		if !errors.Is(err, want) || (want == nil) != (got != nil) || got != nil && got.NameID() != "alice" {
			t.Fatalf("login = %v, %v, want %v", got, err, want)
		}
	}

	publish(old)
	if err := identity.RotateSigningKey(ctx, next.LeafKey, next.Leaf.Raw, at); err == nil {
		t.Fatal("unpublished key accepted")
	}
	consume(issue(), nil)
	inFlight := issue()
	publish(old, next)
	retired := issue()
	if err := identity.RotateSigningKey(ctx, next.LeafKey, next.Leaf.Raw, at); err != nil {
		t.Fatal(err)
	}
	consume(inFlight, nil)
	accepted := issue()
	consume(accepted, nil)
	publish(next)
	consume(retired, protocol.ErrSignature)
	consume(accepted, replay.ErrReplay)
	consume(issue(), nil)
}
