package sp //nolint:testpackage // Reuses the trusted metadata and request adapters.

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/saml/binding"
	"github.com/skarm/xmlsec/saml/internal/xmlsig"
	"github.com/skarm/xmlsec/saml/protocol"
	"github.com/skarm/xmlsec/saml/replay"
	"github.com/skarm/xmlsec/xmldsig"
)

func loginPair(t *testing.T, key protocol.SigningKey, requestID, relay string, change func(*protocol.AssertionData)) []byte {
	t.Helper()
	at, ctx := testcert.Now(), t.Context()
	spec := protocol.Response{
		ID: "_envelope", Issuer: idpEntityID, Audience: spEntityID, Destination: assertionConsumerURL, InResponseTo: requestID, IssueInstant: at,
		Assertion: protocol.AssertionData{ID: "_primary", NameID: "alice", NameIDFormat: protocol.NameIDPersistent, SessionIndex: "_session", NotBefore: at, NotOnOrAfter: at.Add(time.Minute), AuthnInstant: at, AuthnContext: "urn:test:password"},
	}
	sign := protocol.SignResponse
	if requestID == "" {
		sign = protocol.SignUnsolicitedResponse
	}
	first, err := sign(ctx, spec, key)
	if err != nil {
		t.Fatal(err)
	}
	spec.Assertion.ID = "_secondary"
	spec.Assertion.NotOnOrAfter = at.Add(3 * time.Minute)
	spec.Assertion.Attributes = []protocol.Attribute{{Name: "role", Values: []string{"admin"}}}
	if change != nil {
		change(&spec.Assertion)
	}
	extra, err := sign(ctx, spec, key)
	if err != nil {
		t.Fatal(err)
	}
	draft, err := tree.Clone(ctx, first)
	if err != nil {
		t.Fatal(err)
	}
	root := tree.Root(draft)
	removeDirectSignature(root)
	children := tree.Root(extra).Children
	child := tree.ImportSubtree(children[len(children)-1])
	child.Parent = root
	root.Children = append(root.Children, child)
	draft, err = tree.Reparse(ctx, draft, document.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	signed, err := xmlsig.Sign(ctx, draft, draft.Root(), xmlsig.SigningKey{Key: key.Key, Method: xmldsig.ECDSASHA256}, true)
	if err != nil {
		t.Fatal(err)
	}
	var form bytes.Buffer
	if _, err := binding.WritePOST(ctx, &form, signed, binding.Response, &relay, binding.POSTLimits{}); err != nil {
		t.Fatal(err)
	}
	return form.Bytes()
}

func TestConsumePOSTAssertionSet(t *testing.T) {
	c, resolver, pending, _ := serviceProviderConfig(t)
	resolver.entities = trustedMetadataEntities(t, c, time.Hour, time.Hour, singleSignOnURL)
	store, err := replay.NewMemoryStore(replay.Config{})
	if err != nil {
		t.Fatal(err)
	}
	c.Replay = store
	at, ctx := testcert.Now(), t.Context()
	browser := bytes.Repeat([]byte{1}, 32)
	strict, err := NewServiceProvider(c)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := strict.Begin(ctx, BeginOptions{IDP: idpEntityID, At: at, BrowserBinding: browser}); err != nil {
		t.Fatal(err)
	}
	p := pending.pending
	opts := ConsumeOptions{At: at, BrowserBinding: browser}
	form := loginPair(t, c.Signing, p.RequestID, p.RelayState, nil)
	if got, err := strict.ConsumePOST(ctx, form, opts); got != nil || !errors.Is(err, protocol.ErrProfile) {
		t.Fatalf("default accepted set: %v", err)
	}
	c.AllowMultipleAssertions = true
	service, err := NewServiceProvider(c)
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*protocol.AssertionData){
		"subject": func(a *protocol.AssertionData) { a.NameID = "bob" },
		"session": func(a *protocol.AssertionData) { a.SessionIndex = "_other" },
		"missing": func(a *protocol.AssertionData) { a.SessionIndex = "" },
		"expiry":  func(a *protocol.AssertionData) { a.SessionNotOnOrAfter = at.Add(time.Hour) },
		"authn":   func(a *protocol.AssertionData) { a.AuthnInstant = at.Add(-time.Minute) },
		"context": func(a *protocol.AssertionData) { a.AuthnContext = "urn:test:other" },
	} {
		t.Run(name, func(t *testing.T) {
			bad := loginPair(t, c.Signing, p.RequestID, p.RelayState, change)
			if got, err := service.ConsumePOST(ctx, bad, opts); got != nil || !errors.Is(err, protocol.ErrProfile) || store.Len() != 0 {
				t.Fatalf("inconsistent login: %v, records=%d", err, store.Len())
			}
		})
	}
	secondary := []replay.Entry{{Scope: scope("assertion", spEntityID, idpEntityID), ID: "_secondary", ExpiresAt: at.Add(time.Second)}}
	if err := store.Consume(ctx, secondary, at); err != nil {
		t.Fatal(err)
	}
	if got, err := service.ConsumePOST(ctx, form, opts); got != nil || !errors.Is(err, replay.ErrReplay) || store.Len() != 1 {
		t.Fatalf("partial consumption: %v, records=%d", err, store.Len())
	}
	opts.At = at.Add(time.Second)
	got, err := service.ConsumePOST(ctx, form, opts)
	if err != nil || got.AssertionID() != "_primary" || len(got.Attributes()) != 0 || store.Len() != 4 {
		t.Fatalf("primary login: %v, records=%d", err, store.Len())
	}
	secondary[0].ExpiresAt = at.Add(time.Minute)
	if err := store.Consume(ctx, secondary, opts.At); !errors.Is(err, replay.ErrReplay) {
		t.Fatalf("secondary ID not reserved: %v", err)
	}
}

func TestConsumeUnsolicitedPOSTAssertionSet(t *testing.T) {
	t.Parallel()
	c, resolver, pending, _ := serviceProviderConfig(t)
	resolver.entities = trustedMetadataEntities(t, c, time.Hour, time.Hour, singleSignOnURL)
	store, err := replay.NewMemoryStore(replay.Config{})
	if err != nil {
		t.Fatal(err)
	}
	c.Replay = store
	c.AllowMultipleAssertions = true
	c.UnsolicitedIDPs = []string{idpEntityID}
	index, denial := -1, errors.New("denied")
	var failure error
	c.SelectAssertion = func(_ context.Context, candidates []protocol.VerifiedAssertion) (int, error) {
		if len(candidates) != 2 || candidates[1].AssertionID() != "_secondary" {
			t.Fatal("missing candidates")
		}
		candidates[1] = candidates[0]
		return index, failure
	}
	service, err := NewServiceProvider(c)
	if err != nil {
		t.Fatal(err)
	}
	opts := UnsolicitedOptions{At: testcert.Now(), Issuer: idpEntityID, Destination: assertionConsumerURL}
	form := loginPair(t, c.Signing, "", "opaque", nil)
	for _, i := range []int{-1, 2, 1} {
		index = i
		want := ErrPolicy
		if i == 1 {
			failure, want = denial, denial
		}
		if result, err := service.ConsumeUnsolicitedPOST(t.Context(), form, opts); result != nil || !errors.Is(err, want) || store.Len() != 0 {
			t.Fatalf("rejected selection: %v", err)
		}
	}
	failure = nil
	opts.Authorize = func(_ context.Context, selected *protocol.VerifiedAssertion, _ *string) error {
		if selected.AssertionID() != "_secondary" {
			t.Fatal("wrong selection")
		}
		*selected = protocol.VerifiedAssertion{}
		return nil
	}
	got, err := service.ConsumeUnsolicitedPOST(t.Context(), form, opts)
	if err != nil || got.AssertionID() != "_secondary" || store.Len() != 3 || pending.gets != 0 {
		t.Fatalf("unsolicited login: %v, records=%d", err, store.Len())
	}
}
