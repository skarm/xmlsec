package protocol_test

import (
	"crypto"
	"testing"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/saml/metadata"
	"github.com/skarm/xmlsec/saml/protocol"
)

func TestWebExtensions(t *testing.T) {
	t.Parallel()
	c := testcert.New(t)
	key := protocol.SigningKey{Key: c.LeafKey}
	keys := []crypto.PublicKey{key.Key.Public()}
	at := testcert.Now()
	req := protocol.AuthnRequest{ID: nameRequest, Issuer: sp, Destination: sso, ACS: acs, IssueInstant: at}
	ro := protocol.RequestOptions{Issuer: sp, Destination: sso, ACS: []metadata.Endpoint{{Binding: metadata.HTTPPost, Location: acs}}, At: at}
	spec := responseSpec()
	names := []document.Name{{Space: "urn:test:ext", Local: "Context"}}
	const child = "<x:Context>Ω</x:Context>"
	for _, body := range []string{child, "", child + child, "<Tag/>", "<p:Extensions/>", "<x:Context><x:Key/></x:Context>", `<x:Context attr="1"/>`, `<c:ChannelBindings xmlns:c="` + protocol.ChannelBindingNamespace + `"/>`} {
		ext := queryXML(t, `<p:Extensions xmlns:p="`+protocol.ProtocolNamespace+`" xmlns:x="urn:test:ext">`+body+`</p:Extensions>`)
		req.Extensions = ext
		spec.Extensions = ext
		q, qe := protocol.SignAuthnRequest(t.Context(), req, key)
		d, de := protocol.SignResponse(t.Context(), spec, key)
		if body != child {
			if qe == nil || de == nil {
				t.Errorf("accepted %q: %v %v", body, qe, de)
			}
			continue
		}
		if qe != nil || de != nil {
			t.Fatal(qe, de)
		}
		if _, err := protocol.VerifyAuthnRequest(t.Context(), q, keys, ro); err == nil {
			t.Fatal("unconfigured request extension")
		}
		o := options()
		if _, err := protocol.VerifyResponse(t.Context(), d, keys, o); err == nil {
			t.Fatal("unconfigured response extension")
		}
		o.AllowedExtensions = names
		ro.AllowedExtensions = names
		verified, err := protocol.VerifyAuthnRequest(t.Context(), q, keys, ro)
		if err != nil || verified.Extensions().Children()[0].Text() != "Ω" {
			t.Fatal("request extension", err)
		}
		result, err := protocol.VerifyResponse(t.Context(), d, keys, o)
		if err != nil || result.ResponseExtensions().Children()[0].Text() != "Ω" {
			t.Fatal("response extension", err)
		}
	}
}
