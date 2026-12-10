package sp //nolint:testpackage // Checks that unsolicited processing never consults pending request adapters.

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/saml/idp"
	"github.com/skarm/xmlsec/saml/protocol"
	"github.com/skarm/xmlsec/saml/replay"
)

func TestUnsolicitedPOSTBothRoles(t *testing.T) {
	t.Parallel()

	at, ctx := testcert.Now(), t.Context()
	config, resolver, requests, _ := serviceProviderConfig(t)
	resolver.entities = trustedMetadataEntities(t, config, time.Hour, time.Hour, singleSignOnURL)
	store, err := replay.NewMemoryStore(replay.Config{})
	if err != nil {
		t.Fatal(err)
	}

	config.Replay = store
	idpConfig := idp.Config{EntityID: idpEntityID, Metadata: resolver, Signing: config.Signing, Replay: store}
	disabled, err := idp.NewIdentityProvider(idpConfig)
	if err != nil {
		t.Fatal(err)
	}

	principal := idp.Authentication{NameID: "alice", NameIDFormat: protocol.NameIDPersistent, AuthnInstant: at, AuthnContext: "urn:test:password"}
	issue := idp.UnsolicitedOptions{SP: spEntityID, At: at}
	if result, err := disabled.IssueUnsolicited(ctx, issue, principal); result != nil || !errors.Is(err, idp.ErrPolicy) {
		t.Fatalf("disabled IdP = %v, %v", result, err)
	}

	idpConfig.UnsolicitedSPs = []string{spEntityID}
	identity, err := idp.NewIdentityProvider(idpConfig)
	if err != nil {
		t.Fatal(err)
	}

	deactivated, err := NewServiceProvider(config)
	if err != nil {
		t.Fatal(err)
	}

	config.UnsolicitedIDPs = []string{idpEntityID}
	service, err := NewServiceProvider(config)
	if err != nil {
		t.Fatal(err)
	}
	config.UnsolicitedIDPs[0] = "urn:test:other"

	for _, relay := range []*string{nil, new("opaque-state")} {
		issue.RelayState = relay
		issued, err := identity.IssueUnsolicited(ctx, issue, principal)
		if err != nil || issued.Destination() != assertionConsumerURL {
			t.Fatalf("issue = %v, %v", issued, err)
		}

		var form bytes.Buffer
		if _, err := issued.WritePOST(ctx, &form); err != nil {
			t.Fatal(err)
		}

		consume := UnsolicitedOptions{Issuer: idpEntityID, Destination: assertionConsumerURL, At: at}
		if got, err := deactivated.ConsumeUnsolicitedPOST(ctx, form.Bytes(), consume); got != nil || !errors.Is(err, ErrPolicy) {
			t.Fatalf("disabled SP = %v, %v", got, err)
		}

		denied := errors.New("browser policy denied")
		consume.Authorize = func(_ context.Context, selected *protocol.VerifiedAssertion, value *string) error {
			if selected.NameID() != "alice" || (value == nil) != (relay == nil) || value != nil && *value != *relay {
				t.Fatalf("authenticated claim or relay missing: %v, %v", selected, value)
			}

			return denied
		}
		if got, err := service.ConsumeUnsolicitedPOST(ctx, form.Bytes(), consume); got != nil || !errors.Is(err, denied) {
			t.Fatalf("app denied SP = %v, %v", got, err)
		}

		consume.Authorize = nil
		got, err := service.ConsumeUnsolicitedPOST(ctx, form.Bytes(), consume)
		if err != nil || got.NameID() != "alice" || got.InResponseTo() != "" {
			t.Fatalf("valid SP = %v, %v", got, err)
		}

		if again, err := service.ConsumeUnsolicitedPOST(ctx, form.Bytes(), consume); again != nil || !errors.Is(err, replay.ErrReplay) {
			t.Fatalf("SP accepted repeat = %v, %v", again, err)
		}
	}

	if requests.gets != 0 || requests.puts != 0 {
		t.Fatal("unsolicited processing consulted pending request state")
	}
}
