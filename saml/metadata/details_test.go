package metadata_test

import (
	"crypto"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/saml/metadata"
	"github.com/skarm/xmlsec/saml/schema"
	"github.com/skarm/xmlsec/xmldsig"
)

func descriptiveMetadata() metadata.EntityDescriptor {
	details := metadata.Details{Organization: &metadata.Organization{
		Names:        []metadata.LocalizedText{{Language: "en", Value: "Example & Co"}, {Language: "fr", Value: "Example"}},
		DisplayNames: []metadata.LocalizedText{{Language: "en", Value: "Example"}},
		URLs:         []metadata.LocalizedText{{Language: "en", Value: "https://example.test/"}},
	}, Contacts: []metadata.ContactPerson{{Type: "technical", Company: "Sample", GivenName: "A", Surname: "B", Emails: []string{"mailto:a@example.test", "mailto:b@example.test"}, Telephones: []string{"+1 555"}}}}
	return metadata.EntityDescriptor{
		EntityID: "urn:test:details", ValidUntil: testcert.Now().Add(time.Hour), Details: details,
		AdditionalLocations: []metadata.AdditionalMetadataLocation{{Namespace: metadata.Namespace, URI: "https://extra.example.test/metadata"}},
		IDP:                 &metadata.RoleDescriptor{Details: details, Endpoints: map[string][]metadata.Endpoint{metadata.SingleSignOnService: {{Binding: metadata.HTTPRedirect, Location: "https://example.test/sso"}}}},
		SP:                  &metadata.RoleDescriptor{Details: details, Endpoints: map[string][]metadata.Endpoint{metadata.AssertionConsumerService: {{Binding: metadata.HTTPPost, Location: "https://example.test/acs", Indexed: true}}}},
	}
}

func TestSignedMetadataDetails(t *testing.T) {
	t.Parallel()
	c := testcert.New(t)
	spec := descriptiveMetadata()
	at := testcert.Now()
	doc, err := metadata.Build(t.Context(), spec, at, metadata.Options{})
	if err != nil {
		t.Fatal(err)
	}
	signed, err := metadata.Sign(t.Context(), doc, c.RootKey, c.Root.Raw, xmldsig.ECDSASHA256, at, metadata.Options{})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := signed.XML(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	v, err := metadata.NewVerifier(metadata.Config{TrustedKeys: []crypto.PublicKey{&c.RootKey.PublicKey}})
	if err != nil {
		t.Fatal(err)
	}
	s, err := v.Verify(t.Context(), raw, at)
	if err != nil {
		t.Fatal(err)
	}
	e, err := s.Find(spec.EntityID, at)
	if err != nil {
		t.Fatal(err)
	}
	verify := func(snapshot func() metadata.Details) {
		d := snapshot()
		if len(d.Organization.Names) != 2 || d.Organization.Names[1].Language != "fr" || d.Organization.Names[0].Value != "Example & Co" || d.Contacts[0].Emails[1] != "mailto:b@example.test" {
			t.Fatalf("details: %+v", d)
		}
		d.Organization.Names[1].Language = "other"
		d.Contacts[0].Emails[1] = "changed"
		if snapshot().Organization.Names[1].Language != "fr" || snapshot().Contacts[0].Emails[1] != "mailto:b@example.test" {
			t.Fatal("mutable metadata")
		}
	}
	verify(e.Details)
	for _, kind := range []metadata.RoleType{metadata.ServiceProvider, metadata.IdentityProvider} {
		r, err := e.Role(kind, at)
		if err != nil {
			t.Fatal(err)
		}
		verify(r.Details)
	}
	loc := e.AdditionalLocations()
	if len(loc) != 1 || !loc[0].Matches(doc) || loc[0].Matches(nil) {
		t.Fatal("missing location")
	}
	loc[0].Namespace = "urn:other"
	if loc[0].Matches(doc) || !e.AdditionalLocations()[0].Matches(doc) {
		t.Fatal("wrong namespace or mutable hint")
	}
}

func TestMetadataDetailsConstraints(t *testing.T) {
	t.Parallel()
	spec := descriptiveMetadata()
	doc, err := metadata.Build(t.Context(), spec, testcert.Now(), metadata.Options{})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := doc.XML(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, change := range [][2]string{
		{`xml:lang="en"`, ""},
		{`xml:lang="en"`, `xml:lang="en_XX"`},
		{"https://example.test/</md:OrganizationURL>", "relative</md:OrganizationURL>"},
		{`contactType="technical"`, `contactType="unknown"`},
		{"mailto:a@example.test", "https://example.test"},
		{"<md:Company>", "<md:Company>extra</md:Company><md:Company>"},
		{`namespace="` + metadata.Namespace + `"`, ""},
		{"https://extra.example.test/metadata", "relative"},
	} {
		bad := strings.Replace(string(raw), change[0], change[1], 1)
		if bad == string(raw) {
			t.Fatalf("missing %q", change[0])
		}
		if got, err := metadata.ParseTrusted(t.Context(), []byte(bad), testcert.Now(), metadata.Options{}); got != nil || !errors.Is(err, metadata.ErrMetadata) {
			t.Fatalf("accepted %q: %v", change[0], err)
		}
	}
	spec.Details.Contacts = []metadata.ContactPerson{{Type: "other"}}
	if d, err := metadata.Build(t.Context(), spec, testcert.Now(), metadata.Options{}); d != nil || !errors.Is(err, metadata.ErrMetadata) {
		t.Fatal("emitted empty contact")
	}
}

func TestMetadataDetailsSchema(t *testing.T) {
	t.Parallel()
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
	schemas, err := schema.Compile(t.Context(), files)
	if err != nil {
		t.Fatal(err)
	}
	group := metadata.EntityDescriptor{EntityID: "urn:group", ValidUntil: testcert.Now().Add(time.Hour), Affiliation: &metadata.AffiliationDescriptor{OwnerID: "urn:owner", Members: []string{"urn:member:one", "urn:member:two"}}}
	if _, err := metadata.Build(t.Context(), group, testcert.Now(), metadata.Options{Schemas: schemas}); err != nil {
		t.Fatal(err)
	}
	spec := descriptiveMetadata()
	spec.SP.AttributeServices = []metadata.AttributeConsumingService{{Index: 1, Default: true, Names: []metadata.LocalizedText{{Language: "en", Value: "Example"}}, Descriptions: []metadata.LocalizedText{{Language: "fr", Value: "Société"}}, Attributes: []metadata.RequestedAttribute{{Name: "department", Required: true, Values: []string{"HR"}}}}}
	addAttributeDeclarations(t, &spec)
	if _, err := metadata.Build(t.Context(), spec, testcert.Now(), metadata.Options{Schemas: schemas}); err != nil {
		t.Fatal(err)
	}
}
