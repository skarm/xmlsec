package metadata_test

import (
	"context"
	"errors"
	"testing"

	"github.com/skarm/xmlsec/saml/metadata"
)

func TestNAPTRDomain(t *testing.T) {
	for id, want := range map[string]string{
		"https://Login.Example.test:443/entity?q=abc": "login.example.test.",
		"urn:example:saml": "example.urn.arpa.",
		"urn:example:":     "", "urn::a": "", "urn:invalid.name:id": "", "https://127.0.0.1/": "", "https://[::1]/": "", "http://localhost/": "", "https://-test.example/": "", "https://test..example/": "", "https://role_.example/": "",
	} {
		got, err := metadata.NAPTRDomain(id)
		if (err == nil) != (want != "") || got != want {
			t.Errorf("%s => %q, %v", id, got, err)
		}
	}
}

func TestNAPTRResolution(t *testing.T) {
	const id = "https://login.example.test/group/Reader"
	const start = "login.example.test."
	const zone = "records.example.test."
	const target = "https://metadata.example.test/Reader"
	records := []metadata.NAPTR{
		{Order: 30, Flags: "U", Service: "PID2U+https:entity", Regexp: "!^.*$!https://other.example.test/!"},
		{Order: 10, Flags: "U", Service: "PID2U+https:entity:spsso", Regexp: "!^.*$!https://sp.example.test/!"},
		{Order: 20, Preference: 30, Flags: "U", Service: "PID2U+https:entity:idpsso", Regexp: "!^.*$!https://other.example.test/!"},
		{Order: 20, Preference: 10, Flags: "u", Service: "PID2U+https:entitygroup:idpsso", Regexp: `!^https://[^/]+/GROUP/(.*)$!https://metadata.example.test/\1!i`, Replacement: "."},
	}
	resolver := metadata.NAPTRResolver{EntityID: id, Role: metadata.IdentityProvider, Locations: []string{target}}
	calls := 0
	resolver.Source = func(_ context.Context, name string) ([]metadata.NAPTR, bool, error) {
		calls++
		switch name {
		case start:
			return []metadata.NAPTR{{Replacement: zone}}, true, nil
		case zone:
			return records, true, nil
		default:
			return nil, false, metadata.ErrMetadata
		}
	}
	for range 2 {
		got, group, err := resolver.Location(t.Context())
		if err != nil || !group || got != target {
			t.Fatal(got, group, err)
		}
	}
	if calls != 4 || records[0].Order != 30 {
		t.Fatal("cached location or mutated answer")
	}
	for _, bad := range []metadata.NAPTR{
		{Replacement: start},
		{Flags: "S", Service: "PID2U+https", Regexp: "!^.*$!bad!"},
		{Flags: "U", Service: "NID2U+https", Regexp: "!^.*$!bad!"},
		{Flags: "U", Service: "PID2U+https", Regexp: "!^.*$!bad!", Replacement: start},
		{Flags: "U", Service: "PID2U+https", Regexp: `!^.*$!https://bad.example.test/\1!`},
		{Flags: "U", Service: "PID2U+https", Regexp: "!^.*$!bad!g"},
		{Flags: "U", Service: "PID2U+https", Regexp: "!([!bad!"},
		{Flags: "U", Service: "PID2U+https", Regexp: "!^no-match$!bad!"},
	} {
		resolver.Source = func(context.Context, string) ([]metadata.NAPTR, bool, error) { return []metadata.NAPTR{bad}, true, nil }
		if _, _, err := resolver.Location(t.Context()); err == nil {
			t.Fatal(bad)
		}
	}
	resolver.Source = func(context.Context, string) ([]metadata.NAPTR, bool, error) { return records, false, nil }
	if _, _, err := resolver.Location(t.Context()); err == nil {
		t.Fatal("unauthenticated DNS")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, _, err := resolver.Location(ctx); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestNAPTRServices(t *testing.T) {
	t.Parallel()
	const target = "https://publisher.test/idp"
	const instance = "https://publisher.test/service.wsdl"
	const endpoint = "https://publisher.test/soap"
	source := func(_ context.Context, name string) ([]metadata.NAPTR, bool, error) {
		if name != "example.test." {
			t.Fatal(name)
		}
		return []metadata.NAPTR{
			{Flags: "U", Service: "PID2U+https:entity:si:foo:endpoint", Regexp: "!^.*$!" + endpoint + "!"},
			{Flags: "U", Service: "PID2U+uddi:entity:si:foo", Regexp: "!^.*$!" + instance + "!"},
			{Flags: "U", Service: "NID2U+https:entitygroup:authn:idp", Regexp: "!^alice@.*$!" + target + "!"},
			{Flags: "U", Service: "PID2U+https:entity:custom", Regexp: "!^.*$!" + target + "!"},
		}, true, nil
	}
	r := metadata.NAPTRResolver{EntityID: "https://example.test/issuer", Role: metadata.IdentityProvider, Locations: []string{target, instance, endpoint}, Source: source}
	for _, tc := range []struct {
		name, service string
		uddi          bool
		want          string
		group         bool
	}{
		{"alice@example.test", "", false, target, true},
		{"alice@example.test", "authn", false, target, true},
		{"bob@example.test", "authn", false, "", false},
		{"", "si:foo", true, instance, false},
		{"", "si:foo:endpoint", false, endpoint, false},
		{"", "custom", false, target, false},
		{"", "si:foo", false, "", false},
		{"", "si:foo:endpoint", true, "", false},
		{"", "si:unknown", true, "", false},
		{"a@@example.test", "idp", false, "", false},
		{"a@127.0.0.1", "", false, "", false},
		{"", "si:", true, "", false},
		{"", "si::endpoint", false, "", false},
		{"", "a-b", false, "", false},
	} {
		r.NameID = tc.name
		got, group, err := r.ServiceLocation(t.Context(), tc.service, tc.uddi)
		if got != tc.want || group != tc.group || (err == nil) != (tc.want != "") {
			t.Fatalf("%+v => %q, %t, %v", tc, got, group, err)
		}
	}
}
