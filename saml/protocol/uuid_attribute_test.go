package protocol_test

import (
	"crypto"
	"errors"
	"strings"
	"testing"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/saml/protocol"
)

func TestUUIDAndDCEAttributes(t *testing.T) {
	t.Parallel()
	const home = "urn:uuid:003c6cc1-9ff8-10f9-990f-004005b13a2b"
	const other = "urn:uuid:f81d4fae-7dec-11d0-a765-00a0c91e6bf6"
	const member = "urn:uuid:6c9d0ec8-dd2d-11cc-abdd-080009353559"
	const malformed = "urn:uuid:6c9d0ec8-dd2d-11cc-abdd-08000935355z"
	chain := testcert.New(t)
	key := protocol.SigningKey{Key: chain.LeafKey}
	spec := responseSpec()
	attr := func(name string, values ...string) protocol.Attribute {
		return protocol.Attribute{Name: name, NameFormat: protocol.AttributeURI, Values: values}
	}
	realm := attr(protocol.DCERealm, home)
	principal := attr(protocol.DCEPrincipal, member)
	principal.DCE = []protocol.DCEQualifier{{Realm: strings.ToUpper(home), FriendlyName: "jdoe"}}
	foreign := attr(protocol.DCEForeignGroups, member)
	foreign.DCE = []protocol.DCEQualifier{{Realm: other}}
	spec.Assertion.Attributes = []protocol.Attribute{attr(member, other), principal, realm, attr(protocol.DCEPrimaryGroup, member), attr(protocol.DCEGroups, member, other), foreign}
	d, err := protocol.SignResponse(t.Context(), spec, key)
	if err != nil {
		t.Fatal(err)
	}
	got, err := protocol.VerifyResponse(t.Context(), d, []crypto.PublicKey{chain.LeafKey.Public()}, options())
	if err != nil {
		t.Fatal(err)
	}
	attrs := got.Attributes()
	if len(attrs) != len(spec.Assertion.Attributes) || len(attrs[1].DCE) != 1 || attrs[1].DCE[0] != principal.DCE[0] || len(attrs[4].Values) != 2 || attrs[5].DCE[0].Realm != other {
		t.Fatalf("attributes: %+v", attrs)
	}
	attrs[1].DCE[0].Realm = other
	if got.Attributes()[1].DCE[0].Realm != strings.ToUpper(home) {
		t.Fatal("mutable DCE metadata")
	}
	for _, bad := range [][]protocol.Attribute{
		{attr(member, home), attr(strings.ToUpper(member), other)},
		{principal, principal},
		{attr(malformed, home)},
		{attr(member, malformed)},
		{attr(protocol.DCERealm, home, other)},
		{attr(protocol.DCEPrincipal, home, other)},
		{attr(protocol.DCEPrimaryGroup, home, other)},
		{attr(protocol.DCEGroups, malformed)},
		{attr(protocol.DCEForeignGroups, member)},
		{principal, attr(protocol.DCERealm, other)},
		{foreign, attr(protocol.DCERealm, other)},
		{{Name: protocol.DCERealm, Values: []string{home}}},
		{{Name: protocol.DCEGroups, NameFormat: protocol.AttributeURI, Values: []string{home, other}, DCE: []protocol.DCEQualifier{{Realm: home}}}},
	} {
		spec.Assertion.Attributes = bad
		if doc, err := protocol.SignResponse(t.Context(), spec, key); doc != nil || !errors.Is(err, protocol.ErrProfile) {
			t.Fatalf("attributes %+v: %v, %v", bad, doc, err)
		}
	}
}

func TestStructuredUUIDValues(t *testing.T) {
	t.Parallel()
	c := testcert.New(t)
	key := protocol.SigningKey{Key: c.LeafKey}
	keys := []crypto.PublicKey{key.Key.Public()}
	spec := responseSpec()
	const raw = `<s:AttributeValue xmlns:s="urn:oasis:names:tc:SAML:2.0:assertion"><x:Level xmlns:x="urn:ext">12</x:Level></s:AttributeValue>`
	value := queryXML(t, raw).Root()
	a := protocol.Attribute{NameFormat: protocol.AttributeURI, Name: "urn:uuid:003c6cc1-9ff8-10f9-990f-004005b13a2b", XMLValues: []document.Element{value}}
	spec.Assertion.Attributes = []protocol.Attribute{a}
	d, err := protocol.SignResponse(t.Context(), spec, key)
	if err != nil {
		t.Fatal(err)
	}
	o := options()
	if got, err := protocol.VerifyResponse(t.Context(), d, keys, o); err == nil || got != nil {
		t.Fatal("accepted without policy")
	}
	o.AllowUUIDXML = true
	got, err := protocol.VerifyResponse(t.Context(), d, keys, o)
	if err != nil {
		t.Fatal(err)
	}
	v := got.Attributes()[0]
	if len(v.Values) != 0 || len(v.XMLValues) != 1 || v.XMLValues[0].Children()[0].Text() != "12" {
		t.Fatalf("bad xml %+v", v)
	}
	v.XMLValues[0] = document.Element{}
	if !got.Attributes()[0].XMLValues[0].Valid() {
		t.Fatal("mutated signed snapshot")
	}
	o.Limits.MaxValueBytes = 20
	if got, err := protocol.VerifyResponse(t.Context(), d, keys, o); err == nil || got != nil {
		t.Fatal("accepted above budget")
	}
	for _, bad := range []string{strings.Replace(raw, "<s:AttributeValue", `<s:AttributeValue xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:xs="http://www.w3.org/2001/XMLSchema" xsi:type="xs:anyURI"`, 1), strings.ReplaceAll(raw, "s:AttributeValue", "s:Attribute"), strings.Replace(raw, `<x:Level xmlns:x="urn:ext">12</x:Level>`, "text", 1)} {
		spec.Assertion.Attributes[0].XMLValues = []document.Element{queryXML(t, bad).Root()}
		if doc, err := protocol.SignResponse(t.Context(), spec, key); err == nil || doc != nil {
			t.Fatalf("accepted %s", bad)
		}
	}
}
