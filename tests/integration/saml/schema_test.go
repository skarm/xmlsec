package saml_test

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/saml/metadata"
	"github.com/skarm/xmlsec/saml/protocol"
	"github.com/skarm/xmlsec/saml/schema"
	"github.com/skarm/xmlsec/saml/sp"
)

func TestConsentExchange(t *testing.T) {
	for _, c := range []protocol.Consent{protocol.ConsentUnspecified, protocol.ConsentObtained, protocol.ConsentPrior, protocol.ConsentImplicit, protocol.ConsentExplicit, protocol.ConsentUnavailable, protocol.ConsentInapplicable} {
		t.Run(string(c), func(t *testing.T) { checkConsentExchange(t, setup(t), c) })
	}
}

func checkConsentExchange(t *testing.T, s system, consent protocol.Consent) {
	t.Helper()
	at := testcert.Now()
	browser := bytes.Repeat([]byte{7}, 32)
	out, err := s.sp.Begin(t.Context(), sp.BeginOptions{IDP: idpID, Binding: metadata.HTTPPost, BrowserBinding: browser, At: at, Consent: consent, AllowCreateNameID: true})
	if err != nil {
		t.Fatal(err)
	}
	req, err := s.idp.AcceptPOST(t.Context(), postBody(t, out), spID, ssoPost, at)
	if err != nil || req.Consent() != consent {
		t.Fatalf("request consent %v: %v", consent, err)
	}
	a := auth()
	a.Consent = protocol.ConsentUnavailable
	a.OneTimeUse = true
	issued, err := s.idp.Issue(t.Context(), req, a, at.Add(2*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	result, err := s.sp.ConsumePOST(t.Context(), postBody(t, issued), sp.ConsumeOptions{At: at.Add(3 * time.Second), BrowserBinding: browser})
	if err != nil || result.Consent() != a.Consent || !result.OneTimeUse() {
		t.Fatalf("response consent: %v", err)
	}
	if replayed, err := s.sp.ConsumePOST(t.Context(), postBody(t, issued), sp.ConsumeOptions{At: at.Add(4 * time.Second), BrowserBinding: browser}); err == nil || replayed != nil {
		t.Fatal("replayed OneTimeUse assertion")
	}
}

func TestSchemaExchange(t *testing.T) {
	dir := os.Getenv("SAML_SCHEMA_DIR")
	if dir == "" {
		t.Skip("set SAML_SCHEMA_DIR for pinned OASIS schemas")
	}
	files := map[string][]byte{}
	for name := range schema.Digests() {
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		files[name] = raw
	}
	set, err := schema.Compile(t.Context(), files)
	if err != nil {
		t.Fatal(err)
	}
	checkConsentExchange(t, setupWithSchemas(t, set), protocol.ConsentPrior)
	invalid := new(schema.Set)
	if d, err := protocol.BuildAuthnRequest(t.Context(), protocol.AuthnRequest{Schemas: invalid, ID: "_id", Issuer: spID, Destination: ssoPost, ACS: acs, IssueInstant: testcert.Now()}); d != nil || !errors.Is(err, schema.ErrSource) {
		t.Fatalf("schema bypass: %v", err)
	}
}
