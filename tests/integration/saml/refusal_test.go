package saml_test

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/saml/binding"
	"github.com/skarm/xmlsec/saml/metadata"
	"github.com/skarm/xmlsec/saml/protocol"
	"github.com/skarm/xmlsec/saml/replay"
	"github.com/skarm/xmlsec/saml/sp"
)

func TestVerifiedRefusalReplay(t *testing.T) {
	system := setup(t)
	out, req, browser := begin(t, system, metadata.HTTPRedirect)
	at := testcert.Now().Add(time.Second)
	issued, err := system.idp.Reject(t.Context(), req, protocol.Status{Code: protocol.Responder, Message: "authentication failed"}, at)
	if err != nil {
		t.Fatal(err)
	}
	form := postBody(t, issued)
	relay := out.RelayState()
	bad, err := issued.Document().XML(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	bad = bytes.Replace(bad, []byte("authentication failed"), []byte("modified"), 1)
	parsed, err := document.Parse(t.Context(), bad, document.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	tampered, err := binding.EncodePOST(t.Context(), parsed, binding.Response, &relay, binding.POSTLimits{})
	if err != nil {
		t.Fatal(err)
	}
	consume := func(form, session []byte) error {
		assertion, err := system.sp.ConsumePOST(t.Context(), form, sp.ConsumeOptions{At: at, BrowserBinding: session})
		if assertion != nil || err == nil {
			t.Fatal("unexpected access")
		}
		return err
	}
	if err := consume(form, bytes.Repeat([]byte{1}, 32)); !errors.Is(err, sp.ErrCorrelation) {
		t.Fatal(err)
	}
	if err := consume(tampered, browser); !errors.Is(err, protocol.ErrSignature) {
		t.Fatal(err)
	}
	err = consume(form, browser)
	status, ok := errors.AsType[*protocol.StatusError](err)
	if !ok || status.Code != protocol.Responder || status.VerifiedResponseID(parsed) != "" {
		t.Fatal(err)
	}
	if err := consume(form, browser); !errors.Is(err, replay.ErrReplay) {
		t.Fatal(err)
	}
	// An independently signed second refusal has another response ID. It must
	// collide on the original request, even with a valid signature.
	second, err := protocol.SignStatusResponse(t.Context(), protocol.StatusResponse{MessageHeader: protocol.MessageHeader{Issuer: idpID, Destination: acs, IssueInstant: at}, Kind: "Response", InResponseTo: out.RequestID(), Status: protocol.Status{Code: protocol.Requester}}, protocol.SigningKey{Key: system.cert.TSAKey})
	if err != nil {
		t.Fatal(err)
	}
	changed, err := binding.EncodePOST(t.Context(), second, binding.Response, &relay, binding.POSTLimits{})
	if err != nil {
		t.Fatal(err)
	}
	if err := consume(changed, browser); !errors.Is(err, replay.ErrReplay) {
		t.Fatal(err)
	}
}
