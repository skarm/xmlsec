package protocol_test

import (
	"crypto"
	"errors"
	"testing"

	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/saml/protocol"
)

func TestDirectoryAndXACMLAttributes(t *testing.T) {
	t.Parallel()
	const schema = "http://www.w3.org/2001/XMLSchema#"
	directory := func(name, typ, value string) protocol.Attribute {
		return protocol.Attribute{Name: name, NameFormat: protocol.AttributeURI, LDAPType: typ, Values: []string{value}}
	}
	decision := func(name, typ, value string) protocol.Attribute {
		return protocol.Attribute{Name: name, NameFormat: protocol.AttributeURI, XACMLDataType: schema + typ, Values: []string{value}}
	}
	given := directory("urn:oid:2.5.4.42", protocol.LDAPString, "  Zoë  ")
	given.FriendlyName = "givenName"
	mixed := given
	mixed.XACMLDataType = schema + "string"
	photo := directory("urn:oid:2.5.4.35", protocol.LDAPBinary, "AAH/")
	chain := testcert.New(t)
	key := protocol.SigningKey{Key: chain.LeafKey}
	spec := responseSpec()
	spec.Assertion.Attributes = []protocol.Attribute{mixed, photo, decision("urn:test:age", "integer", "42"), decision("urn:test:Age", "boolean", "true")}
	d, err := protocol.SignResponse(t.Context(), spec, key)
	if err != nil {
		t.Fatal(err)
	}
	got, err := protocol.VerifyResponse(t.Context(), d, []crypto.PublicKey{chain.LeafKey.Public()}, options())
	if err != nil {
		t.Fatal(err)
	}
	attrs := got.Attributes()
	if len(attrs) != 4 || attrs[0].Values[0] != "  Zoë  " || attrs[0].LDAPType != protocol.LDAPString || attrs[1].LDAPType != protocol.LDAPBinary || attrs[1].Values[0] != "AAH/" || attrs[2].XACMLDataType != schema+"integer" || attrs[3].Name != "urn:test:Age" {
		t.Fatalf("typed attributes: %+v", attrs)
	}
	if given.EffectiveXACMLDataType() != schema+"string" || attrs[2].EffectiveXACMLDataType() != schema+"integer" {
		t.Fatal("incorrect XACML type")
	}
	conflict := given
	conflict.XACMLDataType = schema + "boolean"
	unqualified := photo
	unqualified.NameFormat = ""
	for _, bad := range [][]protocol.Attribute{
		{unqualified},
		{conflict},
		{given, directory("URN:OID:2.5.4.42", protocol.LDAPString, "new")},
		{directory("urn:oid:2.05.4", protocol.LDAPString, "a")},
		{directory("urn:oid:2..4", protocol.LDAPString, "a")},
		{directory("urn:test", protocol.LDAPString, "a")},
		{directory(photo.Name, protocol.LDAPBinary, "TR==")},
		{directory(photo.Name, "unknown", "abc")},
		{decision("urn:test", "boolean", "yes")},
		{decision("urn:test", "integer", "1.5")},
		{decision("urn:test", "unknown", "0")},
		{decision("relative", "integer", "0")},
		{decision("urn:test", "integer", "1"), decision("urn:test", "boolean", "true")},
	} {
		spec.Assertion.Attributes = bad
		if doc, err := protocol.SignResponse(t.Context(), spec, key); doc != nil || !errors.Is(err, protocol.ErrProfile) {
			t.Fatalf("attributes %+v: %v, %v", bad, doc, err)
		}
	}
}

func TestXACMLPrimitiveValues(t *testing.T) {
	t.Parallel()
	c := testcert.New(t)
	spec := responseSpec()
	key := protocol.SigningKey{Key: c.LeafKey}
	for _, tc := range []struct {
		typ     string
		ok, bad []string
	}{
		{protocol.XACMLDayTimeDuration, []string{"-P1DT2.5S", "PT1M"}, []string{"P1Y", "P", "PT"}},
		{protocol.XACMLYearMonthDuration, []string{"P1Y3M", "-P2M"}, []string{"P1D", "P", "PT1M"}},
		{protocol.XACMLX500Name, []string{"CN=Smith\\, Alice+UID=42,O=Org,C=US", "2.5.4.3=#0c0141", "CN=Zoë"}, []string{"CN", "CN=Alice,", "CN=\\x", "CN=#2"}},
		{protocol.XACMLRFC822Name, []string{"alice+test@example.test", "\"a b\"@example.test", "a@[IPv6:2001:db8::1]", "a@[192.0.2.1]"}, []string{"bad", "a@", "a..b@example.test", "Display <user@example.test>", "a@[::1]"}},
		{protocol.XACMLIP, []string{"192.0.2.1/255.255.255.0:80-443", "[2001:db8::1]/[ffff:ffff::]:-1024", "[::1]:80-", "192.0.2.1:"}, []string{"192.0.2.1/24", "[::1]/255.255.255.0", "::1", "[::1]:8-7", "[::1]:65536", "1.2.3.4:-"}},
		{protocol.XACMLDNS, []string{"*.example.test:443", "example.test.", "host.test:-80"}, []string{"a.*.test", "foo:", "a..test", "-a.example", "example.123", "*.example.test:1-0"}},
	} {
		a := protocol.Attribute{NameFormat: protocol.AttributeURI, Name: "urn:example:value", XACMLDataType: tc.typ, Values: tc.ok}
		spec.Assertion.Attributes = []protocol.Attribute{a}
		d, err := protocol.SignResponse(t.Context(), spec, key)
		if err != nil {
			t.Fatalf("sign %s: %v", tc.typ, err)
		}
		v, err := protocol.VerifyResponse(t.Context(), d, []crypto.PublicKey{key.Key.Public()}, options())
		if err != nil || v.Attributes()[0].XACMLDataType != tc.typ || v.Attributes()[0].Values[0] != tc.ok[0] {
			t.Fatalf("verify %s: %v", tc.typ, err)
		}
		for _, bad := range tc.bad {
			spec.Assertion.Attributes[0].Values = []string{bad}
			if d, err := protocol.SignResponse(t.Context(), spec, key); d != nil || !errors.Is(err, protocol.ErrProfile) {
				t.Fatalf("accepted %s %q: %v", tc.typ, bad, err)
			}
		}
	}
}
