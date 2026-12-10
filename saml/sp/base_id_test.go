package sp //nolint:testpackage // Reuses existing role fixtures without network listeners.

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/saml/idp"
	"github.com/skarm/xmlsec/saml/protocol"
	"github.com/skarm/xmlsec/saml/replay"
)

func TestWebSSOBaseIDBothRoles(t *testing.T) {
	t.Parallel()

	ctx, now := t.Context(), testcert.Now()
	const namespace = "urn:test:account"
	name := document.Name{Space: namespace, Local: "Account"}
	baseIDs, err := protocol.NewBaseIDPolicy([]protocol.BaseIDType{{Type: name, Validate: func(_ context.Context, element document.Element) error {
		if element.Text() != "account-one" || len(element.Children()) != 0 {
			return errors.New("invalid test account")
		}

		return nil
	}}})
	if err != nil {
		t.Fatal(err)
	}

	identifier, err := document.Parse(ctx, []byte(`<s:BaseID xmlns:s="`+protocol.AssertionNamespace+`" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:a="`+namespace+`" xsi:type="a:Account">account-one</s:BaseID>`), document.Limits{})
	if err != nil {
		t.Fatal(err)
	}

	config, resolver, _, _ := serviceProviderConfig(t)
	resolver.entities = trustedMetadataEntities(t, config, time.Hour, time.Hour, singleSignOnURL)

	defaultSP, err := NewServiceProvider(config)
	if err != nil {
		t.Fatal(err)
	}

	config.BaseIDs = baseIDs

	service, err := NewServiceProvider(config)
	if err != nil {
		t.Fatal(err)
	}

	idpReplay, err := replay.NewMemoryStore(replay.Config{})
	if err != nil {
		t.Fatal(err)
	}

	identity, err := idp.NewIdentityProvider(idp.Config{EntityID: idpEntityID, Metadata: resolver, Signing: config.Signing, Replay: idpReplay, BaseIDs: baseIDs})
	if err != nil {
		t.Fatal(err)
	}

	if err := baseIDRoleRoundTrip(t, service, defaultSP, identity, identifier.Root(), name, now); err != nil {
		t.Fatal(err)
	}
}

func baseIDRoleRoundTrip(t *testing.T, service, defaultSP *ServiceProvider, identity *idp.IdentityProvider, identifier document.Element, name document.Name, now time.Time) error {
	t.Helper()

	ctx := t.Context()
	browser := bytes.Repeat([]byte{7}, 32)
	begin := BeginOptions{IDP: idpEntityID, At: now, BrowserBinding: browser}
	principal := idp.Authentication{BaseID: identifier, AuthnInstant: now, AuthnContext: "urn:test:password"}

	outbound, err := service.Begin(ctx, begin)
	if err != nil {
		return err
	}

	request, err := identity.AcceptRedirect(ctx, outbound.RawQuery(), spEntityID, singleSignOnURL, now)
	if err != nil {
		return err
	}

	issued, err := identity.Issue(ctx, request, principal, now)
	if err != nil {
		return err
	}

	var form bytes.Buffer
	if _, err := issued.WritePOST(ctx, &form); err != nil {
		return err
	}

	consume := ConsumeOptions{At: now, BrowserBinding: browser}
	if got, err := defaultSP.ConsumePOST(ctx, form.Bytes(), consume); got != nil || !errors.Is(err, protocol.ErrProfile) {
		t.Fatalf("default policy admitted BaseID: %v, %v", got, err)
	}

	got, err := service.ConsumePOST(ctx, form.Bytes(), consume)
	if err != nil || got.BaseID().Type() != name || got.BaseID().Element().Text() != "account-one" {
		t.Fatalf("typed principal = %v, %v", got, err)
	}

	begin.NameIDFormat = protocol.NameIDPersistent
	outbound, err = service.Begin(ctx, begin)
	if err != nil {
		return err
	}

	request, err = identity.AcceptRedirect(ctx, outbound.RawQuery(), spEntityID, singleSignOnURL, now)
	if err != nil {
		return err
	}

	if issued, err := identity.Issue(ctx, request, principal, now); issued != nil || !errors.Is(err, idp.ErrPolicy) {
		t.Fatalf("IdP ignored exact NameID format: %v, %v", issued, err)
	}

	return nil
}
