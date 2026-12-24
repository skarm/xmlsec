package schema_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/xsd"
)

type schemaCase struct {
	raw   string
	valid bool
}

func cases() []schemaCase {
	const opening = `<a:AttributeValue xmlns:a="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:xs="http://www.w3.org/2001/XMLSchema" xsi:type="xs:`
	var out []schemaCase
	// E39 and E48 describe a superseded encoding. E53 moves Encoding to
	// Attribute because an xsi-typed simple value disallows extension attributes.
	const ldap = `<s:Attribute xmlns:s="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:xs="http://www.w3.org/2001/XMLSchema" xmlns:x="urn:oasis:names:tc:SAML:2.0:profiles:attribute:X500" Name="urn:oid:2.5.4.42" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:uri"`
	const encoding = ` x:Encoding="LDAP"`
	for _, value := range []string{` xsi:type="xs:string">By-Tor`, ` xsi:type="xs:base64Binary">AAH/`} {
		const start = `><s:AttributeValue`
		const end = `</s:AttributeValue></s:Attribute>`
		out = append(out, schemaCase{ldap + encoding + start + value + end, true}, schemaCase{ldap + start + encoding + value + end, false})
	}

	for _, c := range []struct {
		name      string
		good, bad []string
	}{
		{"string", []string{"", " A &#x9; Ω ", "&#xD;&#xA;"}, []string{"<nested/>"}},
		{"boolean", []string{"true", "false", " 1 ", "&#x9;0"}, []string{"", "yes", "True", "1.0"}},
		{"duration", []string{"P1Y2M", "-P2DT1S", "PT0.0000000001S", "PT0S"}, []string{"P", "PT", "PT3Y", "1D", "P1DT"}},
		{"dateTime", []string{"2024-02-29T24:00:00Z", "2024-01-01T10:00:00.123456789012+14:00", "-0001-01-01T00:00:00", "12000-01-01T00:00:00Z"}, []string{"2023-02-29T00:00:00Z", "2024-01-01T24:01:00Z", "0000-01-01T00:00:00Z", "2020-01-01T00:00:00+14:01"}},
		{"base64Binary", []string{"", "AA==", "Y W J j", "AAE="}, []string{"A", "AB==", "AAB=", "!@#$"}},
		{"anyURI", []string{"", "../path", "urn:test:Ω", "https://example.test/a b"}, []string{"%zz", "1:bad"}},
		{"QName", []string{"a:example", "local", "xs:string"}, []string{"a:", "unbound:local", "a:a:a", "1local"}},
		{"NCName", []string{"π", "_name", " a.b-2 "}, []string{"a:b", "1id", "", "a b"}},
		{"ID", []string{"_id", "π", " id "}, []string{"1", "id:bad", "a b", ""}},
		{"unsignedShort", []string{"0", " 065535 ", "65535"}, []string{"-1", "65536", "1.1", ""}},
	} {
		for _, v := range c.good {
			out = append(out, schemaCase{opening + c.name + `">` + v + "</a:AttributeValue>", true})
		}
		for _, v := range c.bad {
			out = append(out, schemaCase{opening + c.name + `">` + v + "</a:AttributeValue>", false})
		}
	}
	const req = `<p:AuthnRequest xmlns:p="urn:oasis:names:tc:SAML:2.0:protocol" ID="_id" Version="2.0" IssueInstant="2024-02-29T23:59:59Z" IsPassive="1" AssertionConsumerServiceIndex="65535"/>`
	const ns = ` xmlns:a="urn:oasis:names:tc:SAML:2.0:assertion"`
	const action = `<a:Action Namespace="urn:test:operations">read</a:Action>`
	const evidence = `<a:Evidence><a:AssertionIDRef>_other</a:AssertionIDRef><a:AssertionURIRef>urn:test:ref</a:AssertionURIRef></a:Evidence>`
	const decision = `<a:AuthzDecisionStatement` + ns + ` Resource="urn:test:item" Decision="Permit">` + action + evidence + `</a:AuthzDecisionStatement>`
	for _, value := range []string{"Permit", "Deny", "Indeterminate", "permit", "Allow", ""} {
		out = append(out, schemaCase{strings.Replace(decision, "Permit", value, 1), value == "Permit" || value == "Deny" || value == "Indeterminate"})
	}
	for _, bad := range []string{
		strings.Replace(decision, action, "", 1),
		strings.Replace(decision, ` Namespace="urn:test:operations"`, "", 1),
		strings.Replace(decision, action+evidence, evidence+action, 1),
		strings.Replace(decision, "read", "<a:NameID>x</a:NameID>", 1),
		strings.Replace(decision, evidence, "<a:Evidence/>", 1),
		strings.Replace(decision, evidence, "<a:Evidence><a:NameID>x</a:NameID></a:Evidence>", 1),
		strings.Replace(decision, "_other", "1bad", 1),
	} {
		out = append(out, schemaCase{bad, false})
	}
	const xtype = ` xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="a:`
	const abstract = `<a:Statement` + ns
	const body = ` Resource="urn:test:item" Decision="Permit">` + action + `</a:Statement>`
	out = append(out, schemaCase{abstract + xtype + `AuthzDecisionStatementType"` + body, true}, schemaCase{abstract + body, false}, schemaCase{abstract + xtype + `NameIDType"` + body, false},
		schemaCase{`<a:Condition` + ns + xtype + `OneTimeUseType"/>`, true}, schemaCase{`<a:Condition` + ns + `/>`, false},
		schemaCase{`<a:BaseID` + ns + `/>`, false}, schemaCase{`<a:BaseID` + ns + xtype + `NameIDType"/>`, false},
		schemaCase{strings.Replace(req, "2.0:protocol", "2.1:protocol", 1), false}, schemaCase{strings.Replace(decision, "2.0:assertion", "2.1:assertion", 1), false})
	const md = `<m:EntitiesDescriptor xmlns:m="urn:oasis:names:tc:SAML:2.0:metadata" ID="_group" cacheDuration="P1M"><m:EntityDescriptor ID="_entity" entityID="urn:sp"><m:SPSSODescriptor protocolSupportEnumeration="urn:test" AuthnRequestsSigned="0"><m:AssertionConsumerService Binding="urn:post" Location="urn:acs" index="0"/></m:SPSSODescriptor></m:EntityDescriptor></m:EntitiesDescriptor>`
	return append(out, schemaCase{req, true}, schemaCase{md, true}, schemaCase{strings.Replace(md, "_entity", "_group", 1), false}, schemaCase{strings.Replace(req, "65535", "65536", 1), false}, schemaCase{strings.Replace(md, "P1M", "PT", 1), false}, schemaCase{strings.Replace(req, "2024", "2023", 1), false})
}

func TestSchemaValues(t *testing.T) {
	set := load(t)
	for _, tc := range cases() {
		doc, err := document.Parse(t.Context(), []byte(tc.raw), document.DefaultLimits())
		if err != nil {
			t.Fatal(err)
		}
		result, err := set.Validate(t.Context(), doc)
		if tc.valid {
			if err != nil || result.Document() != doc {
				t.Errorf("%s: %v", tc.raw, err)
				continue
			}
			if doc.Root().Name().Local == "AuthnRequest" {
				a, ok := result.Attribute(doc.Root(), document.Name{Local: "AssertionConsumerServiceIndex"})
				if !ok || a.Type.Local != "unsignedShort" || !a.HasTypedValue {
					t.Fatal("missing index type", a)
				}
			}
		} else if !errors.Is(err, xsd.ErrValidation) || result != nil {
			t.Errorf("want validation failure %s: %v", tc.raw, err)
		}
	}
}
