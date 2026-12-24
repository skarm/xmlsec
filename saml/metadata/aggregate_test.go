package metadata_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/saml/metadata"
)

func TestMetadataAggregateBounds(t *testing.T) {
	const namespace = `xmlns="urn:oasis:names:tc:SAML:2.0:metadata"`
	const role = `<SPSSODescriptor cacheDuration="PT5M" protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><AssertionConsumerService index="65535" Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://sp.test/acs"/></SPSSODescriptor>`
	at := testcert.Now()
	id := "urn:" + strings.Repeat("x", 1019) + "é"
	entity := `<EntityDescriptor entityID="` + id + `" cacheDuration="PT20M">` + role + `</EntityDescriptor>`
	group := `<EntitiesDescriptor ` + namespace + ` cacheDuration="PT15M"><EntitiesDescriptor validUntil="` + at.Add(10*time.Minute).Format(time.RFC3339) + `">` + entity + `</EntitiesDescriptor></EntitiesDescriptor>`
	parse := func(input string) (*metadata.Snapshot, error) {
		return metadata.ParseTrusted(t.Context(), []byte(input), at, metadata.Options{})
	}
	snapshot, err := parse(group)
	if err != nil {
		t.Fatal(err)
	}
	e, err := snapshot.Find(id, at)
	if err != nil {
		t.Fatal(err)
	}
	r, err := e.Role(metadata.ServiceProvider, at)
	if err != nil {
		t.Fatal(err)
	}
	if !snapshot.ExpiresAt().Equal(at.Add(15*time.Minute)) || !e.ExpiresAt().Equal(at.Add(10*time.Minute)) || !r.ExpiresAt().Equal(at.Add(5*time.Minute)) {
		t.Fatal(snapshot.ExpiresAt(), e.ExpiresAt(), r.ExpiresAt())
	}
	if _, err := snapshot.Find(id, e.ExpiresAt()); !errors.Is(err, metadata.ErrExpired) {
		t.Fatal(err)
	}
	if _, err := e.Role(metadata.ServiceProvider, r.ExpiresAt()); !errors.Is(err, metadata.ErrExpired) {
		t.Fatal(err)
	}
	for _, bad := range []string{
		strings.Replace(group, id, id+"x", 1),
		strings.Replace(group, id, "relative", 1),
		strings.Replace(group, "metadata", "metadata-other", 1),
		strings.Replace(group, `index="65535"`, `index="65536"`, 1),
		strings.Replace(group, namespace, namespace+` ID=""`, 1),
		strings.Replace(group, entity, "", 1),
		strings.Replace(group, entity, entity+"<Extensions/>", 1),
		strings.Replace(group, entity, "<Extensions/><Extensions/>"+entity, 1),
		strings.Replace(group, entity, entity+`<Signature xmlns="http://www.w3.org/2000/09/xmldsig#"/>`, 1),
	} {
		if _, err := parse(bad); err == nil {
			t.Fatal("invalid group accepted")
		}
	}
}

func TestMetadataTLSKeys(t *testing.T) {
	at := testcert.Now()
	a, b, c := testcert.New(t), testcert.New(t), testcert.New(t)
	descriptors := []metadata.KeyDescriptor{{Use: "signing", CertificateDER: a.Leaf.Raw}, {Use: "encryption", CertificateDER: b.Leaf.Raw}, {CertificateDER: c.Leaf.Raw}}
	spec := metadata.EntityDescriptor{EntityID: "urn:test:sp", ValidUntil: at.Add(time.Hour), SP: &metadata.RoleDescriptor{Keys: descriptors, Endpoints: map[string][]metadata.Endpoint{metadata.AssertionConsumerService: {{Location: "https://sp.test/acs", Binding: metadata.HTTPPost}}}}}
	d, err := metadata.Build(t.Context(), spec, at, metadata.Options{})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := d.XML(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := metadata.ParseTrusted(t.Context(), raw, at, metadata.Options{})
	if err != nil {
		t.Fatal(err)
	}
	r, err := snapshot.Entities()[0].Role(metadata.ServiceProvider, at)
	if err != nil {
		t.Fatal(err)
	}
	if !r.MatchesTLSKey(a.Leaf.Raw) || r.MatchesTLSKey(b.Leaf.Raw) || !r.MatchesTLSKey(c.Leaf.Raw) || r.MatchesTLSKey(nil) || r.MatchesTLSKey([]byte("invalid")) {
		t.Fatal("incorrect peer pin")
	}
	tls := r.TLSKeys()
	if len(tls) != 2 || len(r.SigningKeys()) != 2 || len(r.EncryptionKeys()) != 2 || !a.LeafKey.PublicKey.Equal(tls[0]) || !c.LeafKey.PublicKey.Equal(tls[1]) {
		t.Fatal("wrong TLS key use")
	}
}

func TestAdditionalProtocols(t *testing.T) {
	t.Parallel()
	at := testcert.Now()
	spec := metadata.EntityDescriptor{EntityID: "urn:test:idp", ValidUntil: at.Add(time.Hour), IDP: &metadata.RoleDescriptor{AdditionalProtocols: []string{"urn:other"}, Endpoints: map[string][]metadata.Endpoint{metadata.SingleSignOnService: {{Binding: metadata.HTTPRedirect, Location: "https://idp.test/login"}}}}}
	doc, err := metadata.Build(t.Context(), spec, at, metadata.Options{})
	if err != nil {
		t.Fatal(err)
	}
	wire, err := doc.XML(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := metadata.ParseTrusted(t.Context(), wire, at, metadata.Options{})
	if err != nil {
		t.Fatal(err)
	}
	r, err := snapshot.Entities()[0].Role(metadata.IdentityProvider, at)
	if err != nil {
		t.Fatal(err)
	}
	values := r.Protocols()
	if len(values) != 2 || values[0] != metadata.Protocol || values[1] != "urn:other" {
		t.Fatal(values)
	}
	values[0] = "changed"
	if r.Protocols()[0] != metadata.Protocol {
		t.Fatal("mutable protocol list")
	}
	for _, bad := range []string{"", "urn:example urn:other", "relative"} {
		spec.IDP.AdditionalProtocols = []string{bad}
		if d, err := metadata.Build(t.Context(), spec, at, metadata.Options{}); d != nil || err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
}
