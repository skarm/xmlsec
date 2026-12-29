package metadata_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/saml/metadata"
	"github.com/skarm/xmlsec/xmldsig"
)

const refreshID = "https://idp.example.test/metadata"

// Simulate a verified TLS connection inside the virtual clock.
type publication struct {
	mu    sync.Mutex
	raw   []byte
	calls int
	delay time.Duration
}

func (p *publication) serve(raw []byte, delay time.Duration) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.raw, p.delay = raw, delay
}

func (p *publication) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.String() != refreshID {
		return nil, errors.New("unexpected publication URL")
	}
	p.mu.Lock()
	p.calls++
	raw, delay := p.raw, p.delay
	p.mu.Unlock()
	select {
	case <-req.Context().Done():
		return nil, req.Context().Err()
	case <-time.After(delay):
	}

	chain := []*x509.Certificate{{DNSNames: []string{"idp.example.test"}}}
	return &http.Response{
		StatusCode: http.StatusOK, Request: req,
		Header: http.Header{"Content-Type": {metadata.MediaType}},
		Body:   io.NopCloser(bytes.NewReader(raw)),
		TLS:    &tls.ConnectionState{PeerCertificates: chain, VerifiedChains: [][]*x509.Certificate{chain}},
	}, nil
}

func refreshWire(t *testing.T, c testcert.Chain, cert []byte, until bool) []byte {
	t.Helper()
	return refreshEntityWire(t, refreshID, c, cert, until)
}

func refreshEntityWire(t *testing.T, id string, c testcert.Chain, cert []byte, until bool) []byte {
	t.Helper()
	ctx, at := t.Context(), time.Now()
	doc, err := metadata.Build(ctx, metadata.EntityDescriptor{
		EntityID: id, ValidUntil: at.Add(time.Hour), CacheDuration: 10 * time.Second,
		IDP: &metadata.RoleDescriptor{
			CacheDuration: 6 * time.Second,
			Keys:          []metadata.KeyDescriptor{{CertificateDER: cert}},
			Endpoints: map[string][]metadata.Endpoint{
				metadata.SingleSignOnService: {{Binding: metadata.HTTPRedirect, Location: "https://idp.example.test/sso"}},
			},
		},
	}, at, metadata.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if !until {
		raw, err := doc.XML(ctx)
		if err != nil {
			t.Fatal(err)
		}
		raw = bytes.Replace(raw, []byte(` validUntil="`+at.Add(time.Hour).UTC().Format(time.RFC3339)+`"`), nil, 1)
		doc, err = document.Parse(ctx, raw, document.Limits{})
		if err != nil {
			t.Fatal(err)
		}
	}
	signed, err := metadata.Sign(ctx, doc, c.RootKey, c.Root.Raw, xmldsig.ECDSASHA256, at, metadata.Options{})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := signed.XML(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestAutomaticMetadataRefresh(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		chain := testcert.New(t)
		first := refreshWire(t, chain, chain.Leaf.Raw, true)
		second := refreshWire(t, chain, chain.Responder.Raw, true)
		p := &publication{}
		v, err := metadata.NewVerifier(metadata.Config{TrustedKeys: []crypto.PublicKey{chain.RootKey.Public()}})
		if err != nil {
			t.Fatal(err)
		}
		source := metadata.WellKnownResolver{EntityID: refreshID, Verifier: v, Client: &http.Client{Transport: p}}
		r, err := metadata.NewRefreshingResolver(metadata.RefreshConfig{Source: source, Interval: time.Minute})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		lookup := func(want []byte) *metadata.Role {
			t.Helper()
			e, err := r.Lookup(ctx, refreshID, time.Now())
			if err != nil {
				t.Fatal(err)
			}
			role, err := e.Role(metadata.IdentityProvider, time.Now())
			if err != nil || !role.MatchesTLSKey(want) || len(role.SigningKeys()) != 1 {
				t.Fatalf("unexpected role or key after %d fetches: %v", p.calls, err)
			}
			return role
		}
		done := make(chan error, 1)
		go func() { done <- r.Run(ctx) }()
		synctest.Wait()
		if p.calls != 1 || r.LastError() == nil {
			t.Fatal("expected an initial failed publication")
		}
		p.serve(first, 0)
		if err := r.Refresh(ctx); err != nil {
			t.Fatal(err)
		}
		// The manual recovery must shorten the initial one-minute retry delay.
		synctest.Wait()
		original := lookup(chain.Leaf.Raw)
		if err := r.Run(ctx); !errors.Is(err, metadata.ErrMetadata) {
			t.Fatal("duplicate refresh loop accepted")
		}

		// The shortest role lifetime shortens the polling interval to 3s.
		p.serve(bytes.Replace(second, []byte("/sso"), []byte("/wrong"), 1), 0)
		time.Sleep(3 * time.Second)
		synctest.Wait()
		if p.calls != 3 || r.LastError() == nil || lookup(chain.Leaf.Raw) != original {
			t.Fatal("signature failure replaced or extended the previous publication")
		}

		p.serve(second, time.Second)
		time.Sleep(1500 * time.Millisecond)
		synctest.Wait()
		if p.calls != 4 || lookup(chain.Leaf.Raw) != original {
			t.Fatal("reader waited for the pending request")
		}
		time.Sleep(time.Second)
		synctest.Wait()
		if r.LastError() != nil || lookup(chain.Responder.Raw).MatchesTLSKey(chain.Leaf.Raw) || !original.MatchesTLSKey(chain.Leaf.Raw) {
			t.Fatal("rotation did not atomically replace the previous keys")
		}

		p.serve(second, time.Minute)
		time.Sleep(3 * time.Second)
		synctest.Wait()
		queued, stop := context.WithCancel(ctx)
		queuedResult := make(chan error, 1)
		go func() { queuedResult <- r.Refresh(queued) }()
		synctest.Wait()
		stop()
		if err := <-queuedResult; !errors.Is(err, context.Canceled) {
			t.Fatalf("queued refresh ignored cancellation: %v", err)
		}
		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) || p.calls != 5 {
			t.Fatalf("Run returned %v after %d fetches", err, p.calls)
		}
		if _, err := r.Lookup(ctx, refreshID, time.Now()); !errors.Is(err, context.Canceled) {
			t.Fatal("lookup ignored cancellation")
		}
	})
}

func TestRefreshBounds(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, start := t.Context(), time.Now()
		chain := testcert.New(t)
		raw := refreshWire(t, chain, chain.Leaf.Raw, true)
		p := &publication{raw: raw}
		v, err := metadata.NewVerifier(metadata.Config{TrustedKeys: []crypto.PublicKey{chain.RootKey.Public()}})
		if err != nil {
			t.Fatal(err)
		}
		fallback, err := metadata.ParseTrusted(ctx, raw, start, metadata.Options{})
		if err != nil {
			t.Fatal(err)
		}
		source := metadata.WellKnownResolver{EntityID: refreshID, Verifier: v, Client: &http.Client{Transport: p}}
		for _, bad := range []metadata.RefreshConfig{
			{Source: source},
			{Source: source, Interval: time.Minute, URL: "http://example.test/"},
			{Source: source, Interval: time.Minute, Timeout: -time.Second},
			{Interval: time.Minute, URL: refreshID},
		} {
			if _, err := metadata.NewRefreshingResolver(bad); !errors.Is(err, metadata.ErrMetadata) {
				t.Fatal("invalid configuration accepted")
			}
		}

		r, err := metadata.NewRefreshingResolver(metadata.RefreshConfig{Source: source, Interval: time.Minute, Fallback: fallback, Timeout: 7 * time.Second})
		if err != nil {
			t.Fatal(err)
		}
		unavailable := func() {
			t.Helper()
			if e, err := r.Lookup(ctx, refreshID, start); e != nil || !errors.Is(err, metadata.ErrExpired) {
				t.Fatalf("accepted stale or fallback peer: %v %v", e, err)
			}
		}
		unavailable()
		p.raw = refreshWire(t, chain, chain.Leaf.Raw, false)
		if err := r.Refresh(ctx); !errors.Is(err, metadata.ErrMetadata) {
			t.Fatalf("absent signed validUntil: %v", err)
		}
		unavailable()
		p.raw = raw
		p.delay = 6 * time.Second
		if err := r.Refresh(ctx); !errors.Is(err, metadata.ErrExpired) {
			t.Fatalf("role expired during retrieval: %v", err)
		}
		unavailable()
		p.delay = 0
		if err := r.Refresh(ctx); err != nil {
			t.Fatal(err)
		}
		p.delay = time.Minute
		if err := r.Refresh(ctx); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("refresh timeout: %v", err)
		}
		e, err := r.Lookup(ctx, refreshID, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := e.Role(metadata.IdentityProvider, time.Now()); !errors.Is(err, metadata.ErrExpired) {
			t.Fatal("expired role still accepted")
		}
		time.Sleep(3 * time.Second)
		unavailable()
	})
}
