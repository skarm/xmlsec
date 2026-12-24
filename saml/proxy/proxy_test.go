package proxy_test

import (
	"bytes"
	"crypto"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/saml/binding"
	"github.com/skarm/xmlsec/saml/idp"
	"github.com/skarm/xmlsec/saml/metadata"
	"github.com/skarm/xmlsec/saml/protocol"
	"github.com/skarm/xmlsec/saml/proxy"
	"github.com/skarm/xmlsec/saml/replay"
	"github.com/skarm/xmlsec/saml/sp"
	"github.com/skarm/xmlsec/saml/state"
)

const (
	consumerID      = "https://consumer.test/entity"
	proxyID         = "https://proxy.test/entity"
	upstreamID      = "https://upstream.test/entity"
	consumerACS     = "https://consumer.test/acs"
	proxyACS        = "https://proxy.test/acs"
	proxySSO        = "https://proxy.test/sso"
	upstreamSSO     = "https://upstream.test/sso"
	contextPassword = "urn:test:password"
)

func TestWebSSOProxy(t *testing.T) {
	t.Parallel()
	exerciseProxy(t, nil)
}

type wireCheck func(t *testing.T, fx proxyFixture, forms ...[]byte)

func exerciseProxy(t *testing.T, check wireCheck) {
	t.Helper()

	for _, tc := range []struct {
		name         string
		requestHops  uint16
		upstreamHops uint16
		audiences    []string
		wantErr      error
	}{
		{"bound forwarding", 2, 1, []string{consumerID}, nil},
		{"request disallows forwarding", 0, 1, nil, idp.ErrProxyCountExceeded},
		{"assertion disallows forwarding", 2, 0, nil, idp.ErrProxyCountExceeded},
		{"assertion audience disallows forwarding", 2, 2, []string{"urn:test:other"}, idp.ErrPolicy},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			fx := newProxyFixture(t)
			browser := bytes.Repeat([]byte{7}, 32)
			ctx := t.Context()
			old, err := fx.consumer.Begin(ctx, sp.BeginOptions{
				IDP: proxyID, Binding: metadata.HTTPPost, At: fx.at, BrowserBinding: browser,
				ForceAuthn: true, IsPassive: true, RequestedContexts: []string{contextPassword}, Scoping: &protocol.Scoping{
					ProxyCount: &tc.requestHops, IDPList: []protocol.IDPEntry{{ProviderID: upstreamID, Name: "upstream", Location: "../login-hint"}},
					GetComplete: "../complete-idps.xml",
				},
			})
			if err != nil {
				t.Fatal(err)
			}

			var form bytes.Buffer
			if _, err := old.WritePOST(ctx, &form); err != nil {
				t.Fatal(err)
			}

			first := bytes.Clone(form.Bytes())
			original, err := fx.identity.AcceptPOST(ctx, form.Bytes(), consumerID, proxySSO, fx.at)
			if err != nil {
				t.Fatal(err)
			}

			start := sp.BeginOptions{IDP: upstreamID, Binding: metadata.HTTPPost, At: fx.at, BrowserBinding: browser}
			flow, err := proxy.Begin(ctx, fx.identity, fx.service, original, start)
			if tc.requestHops == 0 {
				if flow != nil || !errors.Is(err, tc.wantErr) {
					t.Fatalf("no-hop request = %v, %v", flow, err)
				}

				rejected, err := fx.identity.Reject(ctx, original, protocol.Status{Code: protocol.Responder, Subcodes: []string{idp.ProxyCountExceeded}}, fx.at)
				if err != nil {
					t.Fatal(err)
				}

				form.Reset()
				if _, err := rejected.WritePOST(ctx, &form); err != nil {
					t.Fatal(err)
				}

				_, err = fx.consumer.ConsumePOST(ctx, form.Bytes(), sp.ConsumeOptions{At: fx.at, BrowserBinding: browser})
				var status *protocol.StatusError

				if !errors.As(err, &status) || status.Code != protocol.Responder || !reflect.DeepEqual(status.Subcodes, []string{idp.ProxyCountExceeded}) {
					t.Fatalf("authenticated proxy failure = %v", err)
				}

				return
			}

			if err != nil {
				t.Fatal(err)
			}

			form.Reset()
			if _, err := flow.Outbound().WritePOST(ctx, &form); err != nil {
				t.Fatal(err)
			}

			second := bytes.Clone(form.Bytes())
			message, err := binding.DecodePOST(ctx, form.Bytes(), binding.Request, binding.POSTLimits{})
			if err != nil {
				t.Fatal(err)
			}
			request, err := protocol.VerifyAuthnRequest(ctx, message.UnverifiedDocument(), []crypto.PublicKey{fx.proxyKey.Public()}, protocol.RequestOptions{
				Issuer: proxyID, Destination: upstreamSSO, At: fx.at, AllowScoping: true,
				ACS: []metadata.Endpoint{{Binding: metadata.HTTPPost, Location: proxyACS}},
			})
			if err != nil {
				t.Fatal(err)
			}

			scoping := request.Scoping()
			if !request.ForceAuthn() || !request.IsPassive() || !reflect.DeepEqual(request.RequestedContexts(), []string{contextPassword}) ||
				*scoping.ProxyCount != tc.requestHops-1 || !reflect.DeepEqual(scoping.RequesterIDs, []string{consumerID}) ||
				len(scoping.IDPList) != 1 || scoping.IDPList[0] != (protocol.IDPEntry{ProviderID: upstreamID, Name: "upstream", Location: "../login-hint"}) ||
				scoping.GetComplete != "../complete-idps.xml" {
				t.Fatalf("forwarded constraints not preserved: %+v", scoping)
			}

			upstream, err := fx.upstream.AcceptPOST(ctx, form.Bytes(), proxyID, upstreamSSO, fx.at)
			if err != nil {
				t.Fatal(err)
			}

			issued, err := fx.upstream.Issue(ctx, upstream, idp.Authentication{
				NameID: "upstream-alice", AuthnInstant: fx.at, AuthnContext: contextPassword, FreshAuthentication: true,
				ProxyRestriction: &protocol.ProxyRestriction{Count: &tc.upstreamHops, Audiences: tc.audiences},
			}, fx.at)
			if err != nil {
				t.Fatal(err)
			}

			form.Reset()
			if _, err := issued.WritePOST(ctx, &form); err != nil {
				t.Fatal(err)
			}

			third := bytes.Clone(form.Bytes())
			consume := sp.ConsumeOptions{At: fx.at, BrowserBinding: browser}
			wrong := consume
			wrong.ExpectedRequestID = old.RequestID()
			if selected, err := flow.AcceptPOST(ctx, form.Bytes(), wrong); selected != nil || !errors.Is(err, proxy.ErrPolicy) {
				t.Fatalf("different request = %v, %v", selected, err)
			}

			verified, err := flow.AcceptPOST(ctx, form.Bytes(), consume)
			if err != nil || verified.Assertion().NameID() != "upstream-alice" {
				t.Fatalf("upstream response = %v, %v", verified, err)
			}
			if selected, err := flow.AcceptPOST(ctx, form.Bytes(), consume); selected != nil || !errors.Is(err, replay.ErrReplay) {
				t.Fatalf("upstream replay = %v, %v", selected, err)
			}

			mapped := idp.Authentication{NameID: "local-alice"}
			accepted, err := verified.Issue(ctx, mapped, fx.at)
			if tc.wantErr != nil {
				if accepted != nil || !errors.Is(err, tc.wantErr) {
					t.Fatalf("prohibited issuance = %v, %v", accepted, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if second, err := verified.Issue(ctx, mapped, fx.at); second != nil || !errors.Is(err, replay.ErrReplay) {
				t.Fatalf("downstream issue replay = %v, %v", second, err)
			}

			form.Reset()
			if _, err := accepted.WritePOST(ctx, &form); err != nil {
				t.Fatal(err)
			}

			if check != nil {
				check(t, fx, first, second, third, form.Bytes())
			}
			got, err := fx.consumer.ConsumePOST(ctx, form.Bytes(), consume)
			if err != nil || got.NameID() != "local-alice" || got.AuthnContext() != contextPassword || got.InResponseTo() != old.RequestID() ||
				!reflect.DeepEqual(got.AuthenticatingAuthorities(), []string{upstreamID}) || got.NotOnOrAfter().After(verified.Assertion().NotOnOrAfter()) {
				t.Fatalf("downstream assertion = %v, %v", got, err)
			}

			restriction := got.ProxyRestriction()
			if restriction == nil || restriction.Count == nil || *restriction.Count != tc.upstreamHops-1 || !reflect.DeepEqual(restriction.Audiences, tc.audiences) {
				t.Fatalf("downstream restriction = %+v", restriction)
			}
		})
	}
}

type proxyFixture struct {
	at                 time.Time
	consumer, service  *sp.ServiceProvider
	identity, upstream *idp.IdentityProvider
	proxyKey           crypto.Signer
	certificates       [][]byte
}

func newProxyFixture(t *testing.T) proxyFixture {
	t.Helper()
	at := testcert.Now()
	chain := testcert.New(t)
	consumerKey := protocol.SigningKey{Key: chain.LeafKey, CertificateDER: chain.Leaf.Raw}
	proxyKey := protocol.SigningKey{Key: chain.TSAKey, CertificateDER: chain.TSA.Raw}
	upstreamKey := protocol.SigningKey{Key: chain.ResponderKey, CertificateDER: chain.Responder.Raw}
	role := func(key protocol.SigningKey, kind, endpoint string) *metadata.RoleDescriptor {
		return &metadata.RoleDescriptor{
			Keys:      []metadata.KeyDescriptor{{Use: "signing", CertificateDER: key.CertificateDER}},
			Endpoints: map[string][]metadata.Endpoint{kind: {{Binding: metadata.HTTPPost, Location: endpoint, Indexed: kind == metadata.AssertionConsumerService}}},
		}
	}
	var input bytes.Buffer
	input.WriteString(`<md:EntitiesDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata">`)
	for _, spec := range []metadata.EntityDescriptor{
		{ID: "_consumer", EntityID: consumerID, ValidUntil: at.Add(time.Hour), SP: role(consumerKey, metadata.AssertionConsumerService, consumerACS)},
		{ID: "_proxy", EntityID: proxyID, ValidUntil: at.Add(time.Hour), SP: role(proxyKey, metadata.AssertionConsumerService, proxyACS), IDP: role(proxyKey, metadata.SingleSignOnService, proxySSO)},
		{ID: "_origin", EntityID: upstreamID, ValidUntil: at.Add(time.Hour), IDP: role(upstreamKey, metadata.SingleSignOnService, upstreamSSO)},
	} {
		doc, err := metadata.Build(t.Context(), spec, at, metadata.Options{})
		if err != nil {
			t.Fatal(err)
		}
		raw, err := doc.XML(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		input.Write(raw)
	}
	input.WriteString(`</md:EntitiesDescriptor>`)
	partners, err := metadata.ParseTrusted(t.Context(), input.Bytes(), at, metadata.Options{})
	if err != nil {
		t.Fatal(err)
	}
	newSP := func(id string, signing protocol.SigningKey) *sp.ServiceProvider {
		requests, _ := state.NewMemoryStore(state.Config{})
		store, _ := replay.NewMemoryStore(replay.Config{})
		service, err := sp.NewServiceProvider(sp.Config{EntityID: id, Metadata: partners, Signing: signing, Requests: requests, Replay: store, AllowProxyRestriction: true})
		if err != nil {
			t.Fatal(err)
		}
		return service
	}
	newIDP := func(id string, signing protocol.SigningKey, upstream []string) *idp.IdentityProvider {
		store, _ := replay.NewMemoryStore(replay.Config{})
		identity, err := idp.NewIdentityProvider(idp.Config{
			EntityID: id, Metadata: partners, Signing: signing, Replay: store,
			AllowScoping: true, ProxyIDPs: upstream, AssertionLifetime: time.Minute,
		})
		if err != nil {
			t.Fatal(err)
		}
		return identity
	}
	return proxyFixture{
		certificates: [][]byte{chain.Leaf.Raw, chain.TSA.Raw, chain.Responder.Raw},
		at:           at, consumer: newSP(consumerID, consumerKey), service: newSP(proxyID, proxyKey),
		identity: newIDP(proxyID, proxyKey, []string{upstreamID}), upstream: newIDP(upstreamID, upstreamKey, nil), proxyKey: proxyKey.Key,
	}
}
