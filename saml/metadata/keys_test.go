package metadata_test

import (
	"bytes"
	"testing"
	"time"

	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/saml/metadata"
)

func TestMetadataKeyRepresentations(t *testing.T) {
	c := testcert.New(t)
	at := testcert.Now()
	spec := metadata.EntityDescriptor{EntityID: "urn:test:keyvalue", ValidUntil: at.Add(time.Hour), IDP: &metadata.RoleDescriptor{Endpoints: map[string][]metadata.Endpoint{metadata.SingleSignOnService: {{Location: "https://idp.test/sso", Binding: metadata.HTTPRedirect}}}}}
	for _, tc := range []struct {
		name       string
		descriptor metadata.KeyDescriptor
		valid      bool
	}{
		{"public", metadata.KeyDescriptor{KeyValue: c.LeafKey.Public()}, true},
		{"dual", metadata.KeyDescriptor{KeyValue: c.LeafKey.Public(), CertificateDER: c.Leaf.Raw}, true},
		{"cert", metadata.KeyDescriptor{CertificateDER: c.Leaf.Raw}, true},
		{"empty", metadata.KeyDescriptor{}, false},
		{"typo sign", metadata.KeyDescriptor{Use: "sign", CertificateDER: c.Leaf.Raw}, false},
		{"typo encrypt", metadata.KeyDescriptor{Use: "encrypt", CertificateDER: c.Leaf.Raw}, false},
		{"conflict", metadata.KeyDescriptor{KeyValue: c.RootKey.Public(), CertificateDER: c.Leaf.Raw}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			role := *spec.IDP
			role.Keys = []metadata.KeyDescriptor{tc.descriptor}
			input := spec
			input.IDP = &role
			d, err := metadata.Build(t.Context(), input, at, metadata.Options{})
			if !tc.valid {
				if err == nil {
					t.Fatal("accepted invalid descriptor")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			wire, err := d.XML(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			hinted := bytes.Replace(wire, []byte("</ds:KeyInfo>"), []byte("<ds:KeyName>hint</ds:KeyName></ds:KeyInfo>"), 1)
			snapshot, err := metadata.ParseTrusted(t.Context(), hinted, at, metadata.Options{})
			if err != nil {
				t.Fatal(err)
			}
			r, err := snapshot.Entities()[0].Role(metadata.IdentityProvider, at)
			if err != nil {
				t.Fatal(err)
			}
			if !r.MatchesTLSKey(c.Leaf.Raw) || r.MatchesTLSKey(c.Root.Raw) || len(r.SigningKeys()) != 1 || !c.LeafKey.PublicKey.Equal(r.SigningKeys()[0]) || len(r.EncryptionKeys()) != 1 || len(r.TLSKeys()) != 1 || (len(r.Certificates(nameSigning)) == 1) != (tc.descriptor.CertificateDER != nil) {
				t.Fatal("inconsistent key representations")
			}
			if tc.name == "dual" {
				wrong := bytes.Replace(wire, []byte("</ds:KeyInfo>"), []byte("<ds:KeyValue/></ds:KeyInfo>"), 1)
				if _, err := metadata.ParseTrusted(t.Context(), wrong, at, metadata.Options{}); err == nil {
					t.Fatal("additional malformed KeyValue")
				}
			}
		})
	}
}
