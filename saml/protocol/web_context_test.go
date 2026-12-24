package protocol_test

import (
	"crypto"
	"testing"

	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/saml/protocol"
)

func TestWebContext(t *testing.T) {
	t.Parallel()
	c := testcert.New(t)
	key := protocol.SigningKey{Key: c.LeafKey, CertificateDER: c.Leaf.Raw}
	keys := []crypto.PublicKey{key.Key.Public()}
	inline := queryXML(t, `<s:AuthnContextDecl xmlns:s="urn:oasis:names:tc:SAML:2.0:assertion"><x xmlns="urn:ext">description</x></s:AuthnContextDecl>`).Root()
	spec := responseSpec()
	local := protocol.SubjectLocality{Address: "2001:db8::1", DNSName: "work.test"}
	spec.Assertion.Locality = &local
	for _, class := range []string{"", password} {
		for _, decl := range []protocol.ContextDeclaration{{Inline: inline}, {Reference: "urn:test:declaration"}} {
			spec.Assertion.AuthnContext = class
			spec.Assertion.Declaration = decl
			d, err := protocol.SignResponse(t.Context(), spec, key)
			if err != nil {
				t.Fatal(err)
			}
			o := options()
			if a, err := protocol.VerifyResponse(t.Context(), d, keys, o); a != nil || err == nil {
				t.Fatal("declaration accepted by default")
			}
			o.AllowContextDeclaration = true
			if class == "" {
				if a, err := protocol.VerifyResponse(t.Context(), d, keys, o); a != nil || err == nil {
					t.Fatal("declaration replaced required class")
				}
				o.ExpectedAuthnContexts = nil
			}
			got, err := protocol.VerifyResponse(t.Context(), d, keys, o)
			if err != nil || got.AuthnContext() != class || got.SubjectLocality() == nil || *got.SubjectLocality() != local {
				t.Fatal(err)
			}
			got.SubjectLocality().Address = ""
			result := got.ContextDeclaration()
			if got.SubjectLocality().Address != local.Address || result.Reference != decl.Reference || result.Inline.Valid() != decl.Inline.Valid() || result.Inline.Valid() && result.Inline.Children()[0].Text() != "description" {
				t.Fatal("lost signed context")
			}
		}
	}
	for _, bad := range []protocol.ContextDeclaration{{Inline: inline, Reference: "urn:test:both"}, {Reference: "relative"}, {Inline: queryXML(t, "<wrong/>").Root()}} {
		spec.Assertion.Declaration = bad
		if d, err := protocol.SignResponse(t.Context(), spec, key); d != nil || err == nil {
			t.Fatal(bad)
		}
	}
}
