package protocol_test

import (
	"crypto"
	"errors"
	"strings"
	"testing"

	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/saml/protocol"
)

func TestWebStatus(t *testing.T) {
	t.Parallel()
	c := testcert.New(t)
	key := protocol.SigningKey{Key: c.LeafKey, CertificateDER: c.Leaf.Raw}
	keys := []crypto.PublicKey{c.LeafKey.Public()}
	const prefix = `<p:StatusDetail xmlns:p="urn:oasis:names:tc:SAML:2.0:protocol"`
	detail := queryXML(t, prefix+`><a xmlns="urn:one"/><b>two</b></p:StatusDetail>`).Root()
	spec := responseSpec()
	spec.Status = protocol.Status{Detail: detail, MessagePresent: true, Subcodes: []string{"urn:test:more"}}
	doc, err := protocol.SignResponse(t.Context(), spec, key)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := protocol.VerifyResponse(t.Context(), doc, keys, options())
	if err != nil {
		t.Fatal(err)
	}
	status, ok := verified.ResponseStatus()
	if !ok || status.Code != protocol.Success || !status.MessagePresent || status.Message != "" || len(status.Detail.Children()) != 2 || status.Detail.Children()[1].Text() != "two" {
		t.Fatal(status)
	}
	status.Subcodes[0] = "changed"
	again, _ := verified.ResponseStatus()
	if again.Subcodes[0] != "urn:test:more" {
		t.Fatal("shared status")
	}
	o := options()
	o.AllowUnsignedResponse = true
	unsigned, err := protocol.VerifyResponse(t.Context(), removeSignatures(t, doc, false), keys, o)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := unsigned.ResponseStatus(); ok {
		t.Fatal("unsigned diagnostics")
	}
	failure := protocol.StatusResponse{MessageHeader: protocol.MessageHeader{ID: "_err", Issuer: idp, IssueInstant: testcert.Now(), Destination: acs, Consent: string(protocol.ConsentUnavailable)}, Kind: "Response", InResponseTo: nameRequest}
	for _, code := range []string{protocol.Requester, protocol.Responder, protocol.VersionMismatch} {
		failure.Status = protocol.Status{Code: code, Subcodes: []string{"urn:test:first", "urn:test:second"}, Message: " Ω & <text> ", Detail: detail}
		signed, err := protocol.SignStatusResponse(t.Context(), failure, key)
		if err != nil {
			t.Fatal(err)
		}
		got, err := protocol.VerifyResponse(t.Context(), signed, keys, options())
		var remote *protocol.StatusError
		if got != nil || !errors.As(err, &remote) || remote.Code != code || remote.Consent != protocol.ConsentUnavailable || remote.Message != failure.Status.Message || len(remote.Subcodes) != 2 || remote.Subcodes[1] != "urn:test:second" || len(remote.Detail.Children()) != 2 || strings.Contains(remote.Error(), "text") {
			t.Fatal(err)
		}
	}
	for _, bad := range []protocol.Status{{Code: "urn:unsupported"}, {Code: protocol.Requester}, {Message: strings.Repeat("x", 4097)}, {Subcodes: []string{"relative"}}, {Detail: queryXML(t, "<wrong/>").Root()}, {Detail: queryXML(t, prefix+` extra="x"/>`).Root()}, {Detail: queryXML(t, prefix+`>text</p:StatusDetail>`).Root()}} {
		spec.Status = bad
		if d, err := protocol.SignResponse(t.Context(), spec, key); d != nil || !errors.Is(err, protocol.ErrProfile) {
			t.Fatalf("bad status %+v: %v", bad, err)
		}
	}
}
