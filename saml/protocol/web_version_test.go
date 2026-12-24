package protocol_test

import (
	"bytes"
	"crypto"
	"testing"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/saml/internal/xmlsig"
	"github.com/skarm/xmlsec/saml/metadata"
	"github.com/skarm/xmlsec/saml/protocol"
	"github.com/skarm/xmlsec/xmldsig"
)

func TestWebVersions(t *testing.T) {
	t.Parallel()
	c := testcert.New(t)
	keys := []crypto.PublicKey{c.LeafKey.Public()}
	key := protocol.SigningKey{Key: c.LeafKey, CertificateDER: c.Leaf.Raw}
	doc, err := protocol.SignResponse(t.Context(), responseSpec(), key)
	if err != nil {
		t.Fatal(err)
	}
	o := protocol.RequestOptions{Issuer: sp, At: testcert.Now(), Destination: sso, ACS: []metadata.Endpoint{{Binding: metadata.HTTPPost, Location: acs}}}
	base := parseLexicalAuthnRequest(t, ` AssertionConsumerServiceURL="`+acs+`"`, "")
	raw, err := base.XML(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, version := range []string{"2.0", "1.1", "3.0", "2.1", "02.0", ""} {
		input := bytes.Replace(raw, []byte(`Version="2.0"`), []byte(`Version="`+version+`"`), 1)
		req, err := document.Parse(t.Context(), input, document.DefaultLimits())
		if err != nil {
			t.Fatal(err)
		}
		signed, err := xmlsig.Sign(t.Context(), req, req.Root(), xmlsig.SigningKey{Key: c.LeafKey, Method: xmldsig.ECDSASHA256}, true)
		if err != nil {
			t.Fatal(err)
		}
		got, err := protocol.VerifyAuthnRequest(t.Context(), signed, keys, o)
		if (got != nil) != (version == "2.0") || (err == nil) != (version == "2.0") {
			t.Fatalf("request version %q: %v", version, err)
		}
		for _, kind := range []string{"Response", "Assertion"} {
			candidate := resign(t, doc, c, func(root *tree.Node) { set(find(root, kind), "Version", version) })
			result, err := protocol.VerifyResponse(t.Context(), candidate, keys, options())
			if (result != nil) != (version == "2.0") || (err == nil) != (version == "2.0") {
				t.Fatalf("%s version %q: %v", kind, version, err)
			}
		}
	}
}
