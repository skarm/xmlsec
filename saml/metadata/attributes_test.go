package metadata_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/saml/metadata"
)

func TestAttributeServiceSelection(t *testing.T) {
	t.Parallel()
	at := testcert.Now()
	for _, tc := range []struct {
		name                              string
		firstSet, secondSet, thirdDefault bool
		want                              uint16
	}{
		{"all omitted", false, false, false, 0}, {"first omitted after false", true, false, false, 1}, {"all false", true, true, false, 0}, {"explicit true", false, false, true, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			spec := descriptiveMetadata()
			for i, defined := range []bool{tc.firstSet, tc.secondSet, true} {
				spec.SP.AttributeServices = append(spec.SP.AttributeServices, metadata.AttributeConsumingService{Index: uint16(i), DefaultSet: defined, Default: i == 2 && tc.thirdDefault, Names: []metadata.LocalizedText{{Language: "en", Value: "Payroll"}}, Descriptions: []metadata.LocalizedText{{Language: "en", Value: "Read salary"}}, Attributes: []metadata.RequestedAttribute{{Name: "department", Required: true, Values: []string{"HR", "IT"}}}})
			}
			doc, err := metadata.Build(t.Context(), spec, at, metadata.Options{})
			if err != nil {
				t.Fatal(err)
			}
			raw, err := doc.XML(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			snapshot, err := metadata.ParseTrusted(t.Context(), raw, at, metadata.Options{})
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
			if err != nil || service.Index != tc.want || !service.Attributes[0].Required || service.Attributes[0].NameFormat != "urn:oasis:names:tc:SAML:2.0:attrname-format:unspecified" {
				t.Fatalf("default: %+v, %v", service, err)
			}
			service.Attributes[0].Values[0] = "changed"
			exact, err := r.AttributeService(&tc.want)
			if err != nil || exact.Attributes[0].Values[0] != "HR" {
				t.Fatal("mutable values")
			}
			if _, err := r.AttributeService(new(uint16(99))); !errors.Is(err, metadata.ErrMetadata) {
				t.Fatal("unknown index")
			}
		})
	}
}

func TestAttributeServiceConstraints(t *testing.T) {
	t.Parallel()
	for _, edit := range []func(*metadata.EntityDescriptor){
		func(s *metadata.EntityDescriptor) { s.IDP.AttributeServices = s.SP.AttributeServices },
		func(s *metadata.EntityDescriptor) { s.SP.AttributeServices[1].Index = 0 },
		func(s *metadata.EntityDescriptor) { s.SP.AttributeServices[1].Default = true },
		func(s *metadata.EntityDescriptor) { s.SP.AttributeServices[1].Names = nil },
		func(s *metadata.EntityDescriptor) { s.SP.AttributeServices[1].Names[0].Value = "   " },
		func(s *metadata.EntityDescriptor) { s.SP.AttributeServices[1].Names[0].Language = "en_US" },
		func(s *metadata.EntityDescriptor) { s.SP.AttributeServices[1].Attributes = nil },
		func(s *metadata.EntityDescriptor) { s.SP.AttributeServices[1].Attributes[0].Name = "" },
		func(s *metadata.EntityDescriptor) { s.SP.AttributeServices[1].Attributes[0].NameFormat = "relative" },
	} {
		spec := descriptiveMetadata()
		for i := range uint16(2) {
			spec.SP.AttributeServices = append(spec.SP.AttributeServices, metadata.AttributeConsumingService{Index: i, Default: i == 0, Names: []metadata.LocalizedText{{Language: "en", Value: "Payroll"}}, Attributes: []metadata.RequestedAttribute{{Name: "department"}}})
		}
		edit(&spec)
		if doc, err := metadata.Build(t.Context(), spec, testcert.Now(), metadata.Options{}); doc != nil || !errors.Is(err, metadata.ErrMetadata) {
			t.Fatalf("invalid service: %+v, %v", spec.SP.AttributeServices, err)
		}
	}
}

func addAttributeDeclarations(t *testing.T, spec *metadata.EntityDescriptor) {
	t.Helper()
	attr, err := document.Parse(t.Context(), []byte(`<a:Attribute xmlns:a="urn:oasis:names:tc:SAML:2.0:assertion" Name="office"><a:AttributeValue><city xmlns="urn:example">Lyon</city></a:AttributeValue></a:Attribute>`), document.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	spec.IDP.ID = "_idp"
	spec.IDP.CacheDuration = time.Minute
	spec.IDP.ErrorURL = "https://example.test/help"
	spec.IDP.AttributeProfiles = []string{"urn:example:office"}
	spec.IDP.AdvertisedAttributes = []document.Element{attr.Root()}
	service := &spec.SP.AttributeServices[0]
	service.Attributes = append(service.Attributes, metadata.RequestedAttribute{Name: "office", Extensions: []document.Attribute{{Name: document.Name{Space: "urn:example", Local: "kind"}, Value: "regional"}}, XMLValues: attr.Root().Children()})
}

func TestMetadataAttributeDeclarations(t *testing.T) {
	at := testcert.Now()
	spec := descriptiveMetadata()
	spec.SP.AttributeServices = []metadata.AttributeConsumingService{{Index: 1, Names: []metadata.LocalizedText{{Language: "en", Value: "Example"}}}}
	addAttributeDeclarations(t, &spec)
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
	entity := snapshot.Entities()[0]
	idp, err := entity.Role(metadata.IdentityProvider, at)
	if err != nil {
		t.Fatal(err)
	}
	sp, err := entity.Role(metadata.ServiceProvider, at)
	if err != nil {
		t.Fatal(err)
	}
	if !idp.ExpiresAt().Equal(at.Add(time.Minute)) || idp.ErrorURL() != spec.IDP.ErrorURL {
		t.Fatal("role metadata")
	}
	idp.AttributeProfiles()[0] = "changed"
	idp.AdvertisedAttributes()[0] = document.Element{}
	if idp.AttributeProfiles()[0] != "urn:example:office" || !idp.AdvertisedAttributes()[0].Valid() {
		t.Fatal("mutable declarations")
	}
	service, err := sp.AttributeService(nil)
	if err != nil || len(service.Attributes[0].Values) != 0 || service.Attributes[0].XMLValues[0].Children()[0].Text() != "Lyon" {
		t.Fatal("missing structured value", err)
	}
	service.Attributes[0].Extensions[0].Value = "changed"
	service.Attributes[0].XMLValues[0] = document.Element{}
	service, err = sp.AttributeService(nil)
	if err != nil || !service.Attributes[0].XMLValues[0].Valid() || service.Attributes[0].Extensions[0].Value != "regional" {
		t.Fatal("mutable values")
	}
	for _, edit := range []func(*metadata.EntityDescriptor){
		func(s *metadata.EntityDescriptor) { s.SP.AttributeProfiles = []string{"urn:example:profile"} },
		func(s *metadata.EntityDescriptor) { s.IDP.AttributeProfiles = []string{"bad"} },
		func(s *metadata.EntityDescriptor) { s.IDP.ErrorURL = "bad" },
		func(s *metadata.EntityDescriptor) { s.IDP.ID = "1bad" },
		func(s *metadata.EntityDescriptor) { s.IDP.WantAssertionsSigned = true },
		func(s *metadata.EntityDescriptor) { s.SP.WantAuthnRequestsSigned = true },
		func(s *metadata.EntityDescriptor) { s.SP.AttributeServices[0].Attributes[0].Values = []string{"mixed"} },
		func(s *metadata.EntityDescriptor) {
			s.IDP.AdvertisedAttributes = s.SP.AttributeServices[0].Attributes[0].XMLValues
		},
	} {
		other := descriptiveMetadata()
		other.SP.AttributeServices = []metadata.AttributeConsumingService{{Index: 1, Names: []metadata.LocalizedText{{Language: "en", Value: "Example"}}}}
		addAttributeDeclarations(t, &other)
		edit(&other)
		if _, err := metadata.Build(t.Context(), other, at, metadata.Options{}); err == nil {
			t.Fatal("invalid attribute metadata")
		}
	}
}

func TestMetadataAttributeValueTypes(t *testing.T) {
	const base = `<a:Attribute xmlns:a="urn:oasis:names:tc:SAML:2.0:assertion" Name="office" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:x="urn:example" xmlns:y="urn:example"><a:AttributeValue xsi:type="x:City">Paris</a:AttributeValue><a:AttributeValue xsi:type="y:City">Lyon</a:AttributeValue></a:Attribute>`
	for _, raw := range []string{base, strings.Replace(base, "y:City", "y:Town", 1), strings.Replace(base, "y:City", "z:City", 1), strings.Replace(base, "y:City", "y:x:City", 1), strings.Replace(base, ` xsi:type="y:City"`, "", 1), strings.Replace(base, ` xsi:type="x:City"`, "", 1), strings.Replace(base, `xmlns:y="urn:example"`, `xmlns:y="urn:other"`, 1)} {
		attr, err := document.Parse(t.Context(), []byte(raw), document.DefaultLimits())
		if err != nil {
			t.Fatal(err)
		}
		for _, idp := range []bool{false, true} {
			spec := descriptiveMetadata()
			if idp {
				spec.IDP.AdvertisedAttributes = []document.Element{attr.Root()}
			} else {
				spec.SP.AttributeServices = []metadata.AttributeConsumingService{{Index: 1, Names: []metadata.LocalizedText{{Language: "en", Value: "Example"}}, Attributes: []metadata.RequestedAttribute{{Name: "office", XMLValues: attr.Root().Children()}}}}
			}
			if _, err := metadata.Build(t.Context(), spec, testcert.Now(), metadata.Options{}); (err == nil) != (raw == base) {
				t.Errorf("IdP=%t, %s: %v", idp, raw, err)
			}
		}
	}
}
