//go:build interop

package interop_test

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/saml/metadata"
)

func TestMetadataDetailsJava(t *testing.T) {
	selected(t, "portable")
	f := newInteropFixture(t)
	at := time.Now().UTC()
	en := []metadata.LocalizedText{{Language: "en", Value: "Example"}}
	spec := metadata.EntityDescriptor{
		EntityID: "urn:test:metadata", ValidUntil: at.Add(time.Hour),
		Details:             metadata.Details{Organization: &metadata.Organization{Names: en, DisplayNames: en, URLs: []metadata.LocalizedText{{Language: "en", Value: "https://example.test/"}}}, Contacts: []metadata.ContactPerson{{Type: "technical", Emails: []string{"mailto:ops@example.test"}}}},
		AdditionalLocations: []metadata.AdditionalMetadataLocation{{Namespace: "urn:extra", URI: "https://example.test/more"}},
		IDP:                 &metadata.RoleDescriptor{Endpoints: map[string][]metadata.Endpoint{metadata.SingleSignOnService: {{Binding: metadata.HTTPRedirect, Location: "https://example.test/sso"}}}},
		SP:                  &metadata.RoleDescriptor{Endpoints: map[string][]metadata.Endpoint{metadata.AssertionConsumerService: {{Binding: metadata.HTTPPost, Location: "https://example.test/acs", Indexed: true}}}},
	}
	spec.SP.AttributeServices = []metadata.AttributeConsumingService{
		{Index: 1, DefaultSet: true, Names: []metadata.LocalizedText{{Language: "en", Value: "General"}}, Attributes: []metadata.RequestedAttribute{{Name: "name"}}},
		{Index: 2, Names: []metadata.LocalizedText{{Language: "en", Value: "Payroll"}}, Attributes: []metadata.RequestedAttribute{{Name: "department", Required: true, Values: []string{"HR"}}}},
	}
	attribute := xmlDoc(t, []byte(`<a:Attribute xmlns:a="urn:oasis:names:tc:SAML:2.0:assertion" Name="office"><a:AttributeValue><city xmlns="urn:example">Lyon</city></a:AttributeValue></a:Attribute>`))
	spec.IDP.ErrorURL = "https://example.test/help"
	spec.IDP.AttributeProfiles = []string{"urn:example:office"}
	spec.IDP.AdvertisedAttributes = []document.Element{attribute.Root()}
	spec.IDP.Endpoints[metadata.SingleLogoutService] = []metadata.Endpoint{{Binding: metadata.HTTPRedirect, Location: "https://example.test/logout", ResponseLocation: "https://example.test/result"}}
	spec.SP.AttributeServices[0].Attributes[0] = metadata.RequestedAttribute{Name: "office", Extensions: []document.Attribute{{Name: document.Name{Space: "urn:example", Local: "kind"}, Value: "regional"}}, XMLValues: attribute.Root().Children()}
	doc, err := metadata.Build(t.Context(), spec, at, metadata.Options{})
	if err != nil {
		t.Fatal(err)
	}
	in := write(t, filepath.Join(f.work, "published.xml"), xmlBytes(t, doc))
	out := filepath.Join(f.work, "imported.xml")
	compileJava(t, f)
	command(t, f, true, nil, "javac", "-cp", f.work, "-d", f.work, filepath.Join(f.root, "tests", "interop", "testdata", "MetadataDetailsOracle.java"))
	java(t, f, "MetadataDetailsOracle", in, out)
	snapshot, err := metadata.ParseTrusted(t.Context(), read(t, out), at, metadata.Options{})
	if err != nil {
		t.Fatal(err)
	}
	e, err := snapshot.Find(spec.EntityID, at)
	if err != nil {
		t.Fatal(err)
	}
	r, err := e.Role(metadata.ServiceProvider, at)
	if err != nil {
		t.Fatal(err)
	}
	service, err := r.AttributeService(nil)
	if err != nil || service.Index != 2 || service.Names[0].Language != "fr" || service.Names[0].Value != "Paie" || service.Attributes[0].NameFormat != "urn:oasis:names:tc:SAML:2.0:attrname-format:unspecified" || !service.Attributes[0].Required {
		t.Fatalf("imported service %+v, %v", service, err)
	}
	idp, err := e.Role(metadata.IdentityProvider, at)
	if err != nil || idp.ErrorURL() != "https://example.test/docs" || idp.AttributeProfiles()[0] != "urn:partner:office" || idp.AdvertisedAttributes()[0].Children()[0].Children()[0].Text() != "Nice" || idp.Endpoints(metadata.SingleLogoutService)[0].ResponseLocation != "https://example.test/alternate" {
		t.Fatalf("IdP declarations: %v", err)
	}
	first, err := r.AttributeService(new(uint16(1)))
	if err != nil || first.Attributes[0].XMLValues[0].Children()[0].Text() != "Paris" || first.Attributes[0].Extensions[0].Value != "national" {
		t.Fatalf("requested XML value: %v", err)
	}
	d := e.Details()
	if len(d.Organization.Names) != 2 || d.Organization.Names[1].Language != "fr" || d.Organization.Names[1].Value != "Société" || d.Contacts[0].Type != "support" || e.AdditionalLocations()[0].Namespace != "urn:alternate" {
		t.Fatalf("imported metadata: %+v", d)
	}
}
