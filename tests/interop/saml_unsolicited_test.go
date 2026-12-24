//go:build interop

package interop_test

import (
	"bytes"
	"context"
	"crypto"
	"encoding/xml"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/saml/idp"
	"github.com/skarm/xmlsec/saml/metadata"
	"github.com/skarm/xmlsec/saml/protocol"
	"github.com/skarm/xmlsec/saml/replay"
	"github.com/skarm/xmlsec/saml/sp"
	"github.com/skarm/xmlsec/saml/state"
)

func TestUnsolicitedSAMLNativeSignatures(t *testing.T) {
	selected(t, "portable")
	fixture := newInteropFixture(t)
	dir := t.TempDir()
	key := generateKey(t, dir, nameRSASHA256)
	at := time.Date(2026, 9, 1, 21, 20, 0, 0, time.UTC)
	expires := at.Add(time.Minute)

	const (
		issuer      = "https://idp.example.test/entity"
		audience    = "https://sp.example.test/entity"
		destination = "https://sp.example.test/acs"
		authnClass  = "urn:test:password"
	)
	options := protocol.ResponseOptions{Issuer: issuer, Audience: audience, Destination: destination, At: at}
	const wire = `<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_javaResponse" Version="2.0" IssueInstant="%s" Destination="` + destination + `"%s>` +
		`<saml:Issuer>` + issuer + `</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>` +
		`<saml:Assertion ID="_javaAssertion" Version="2.0" IssueInstant="%s"><saml:Issuer>` + issuer + `</saml:Issuer>` +
		`<saml:Subject><saml:NameID>external-user</saml:NameID><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">` +
		`<saml:SubjectConfirmationData Recipient="` + destination + `" NotOnOrAfter="%s"%s/></saml:SubjectConfirmation></saml:Subject>` +
		`<saml:Conditions NotBefore="%s" NotOnOrAfter="%s"><saml:AudienceRestriction><saml:Audience>` + audience + `</saml:Audience></saml:AudienceRestriction></saml:Conditions>` +
		`<saml:AuthnStatement AuthnInstant="%s"><saml:AuthnContext><saml:AuthnContextClassRef>` + authnClass + `</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement></saml:Assertion></samlp:Response>`
	t.Run("SolicitedSet", func(t *testing.T) {
		instant, end := at.Format(time.RFC3339), expires.Format(time.RFC3339)
		const link = ` InResponseTo="_pair"`
		original := fmt.Sprintf(wire, instant, link, instant, end, link, instant, end, instant)
		start := strings.Index(original, "<saml:Assertion ")
		if start < 0 {
			t.Fatal("missing assertion")
		}
		first := strings.TrimSuffix(original[start:], "</samlp:Response>")
		second := strings.Replace(first, "_javaAssertion", "_other", 1)
		o := options
		o.ExpectedRequestID = "_pair"
		for _, extra := range []string{second, strings.Replace(second, "external-user", "second-user", 1), strings.Replace(second, audience, "https://other.invalid", 1)} {
			path := write(t, filepath.Join(dir, "pair.xml"), []byte(strings.TrimSuffix(original, "</samlp:Response>")+extra+"</samlp:Response>"))
			signed := filepath.Join(dir, "pair-signed.xml")
			java(t, fixture, "CoreOracle", "sign-saml-set", key.private, path, signed, key.method)
			doc := xmlDoc(t, read(t, signed))
			set, err := protocol.VerifyResponseSet(t.Context(), doc, []crypto.PublicKey{key.cert.PublicKey}, o)
			if extra == second {
				if err != nil || len(set) != 2 || set[0].NameID() != "external-user" || set[1].NameID() != "external-user" || set[0].AssertionID() == set[1].AssertionID() {
					t.Fatal("independent payloads", err)
				}
			} else if err == nil || set != nil {
				t.Fatal("accepted invalid second assertion")
			}
		}
	})
	t.Run("BaseID", func(t *testing.T) {
		instant, end := at.Format(time.RFC3339), expires.Format(time.RFC3339)
		original := fmt.Sprintf(wire, instant, "", instant, end, "", instant, end, instant)
		typ := document.Name{Space: "urn:test:accounts", Local: "Account"}
		policy, err := protocol.NewBaseIDPolicy([]protocol.BaseIDType{{Type: typ, Validate: func(_ context.Context, e document.Element) error {
			children := e.Children()
			if len(children) != 1 || children[0].Name() != (document.Name{Space: "urn:test:accounts", Local: "Key"}) || children[0].Text() != "alice" {
				return protocol.ErrProfile
			}
			return nil
		}}})
		if err != nil {
			t.Fatal(err)
		}
		const base = `<base:BaseID xmlns:base="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:c="urn:test:accounts" xsi:type="c:Account"><c:Key>alice</c:Key></base:BaseID>`
		for _, tc := range []struct {
			value, mode string
			valid       bool
		}{
			{base, "sign-saml-inclusive", true},
			{base, "sign-saml", false},
			{strings.Replace(base, "c:Account", "c:Unknown", 1), "sign-saml-inclusive", false},
			{strings.Replace(base, "alice", "bob", 1), "sign-saml-inclusive", false},
		} {
			from := write(t, filepath.Join(dir, "base.xml"), []byte(strings.Replace(original, "<saml:NameID>external-user</saml:NameID>", tc.value, 1)))
			to := filepath.Join(dir, "base-signed.xml")
			java(t, fixture, "CoreOracle", tc.mode, key.private, from, to, key.method)
			checkSAMLProfileSignatures(t, fixture, to, "response", key.public)
			doc := xmlDoc(t, read(t, to))
			keys := []crypto.PublicKey{key.cert.PublicKey}
			if _, err := protocol.VerifyUnsolicitedResponse(t.Context(), doc, keys, options); err == nil {
				t.Fatal("unconfigured BaseID")
			}
			o := options
			o.BaseIDs = policy
			got, err := protocol.VerifyUnsolicitedResponse(t.Context(), doc, keys, o)
			if (err == nil) != tc.valid || (got != nil) != tc.valid || got != nil && (got.BaseID() == nil || got.BaseID().Type() != typ || got.NameID() != "") {
				t.Errorf("%+v: %v", tc, err)
			}
		}
	})
	t.Run("AttributeNames", func(t *testing.T) {
		instant, end := at.Format(time.RFC3339), expires.Format(time.RFC3339)
		original := fmt.Sprintf(wire, instant, "", instant, end, "", instant, end, instant)
		for _, tc := range []struct {
			format, name string
			valid        bool
		}{
			{protocol.AttributeUnspecified, "display name", true},
			{protocol.AttributeURI, "urn:test:role", true},
			{protocol.AttributeURI, "bad uri", false},
			{protocol.AttributeBasic, "role", true},
			{protocol.AttributeBasic, "1bad", false},
			{"urn:test:custom", "local", true},
		} {
			attr := `<saml:AttributeStatement><saml:Attribute NameFormat="` + tc.format + `" Name="` + tc.name + `"><saml:AttributeValue xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:xs="http://www.w3.org/2001/XMLSchema" xsi:type="xs:string">reader</saml:AttributeValue></saml:Attribute></saml:AttributeStatement>`
			from := write(t, filepath.Join(dir, "attrs.xml"), []byte(strings.Replace(original, "</saml:Assertion>", attr+"</saml:Assertion>", 1)))
			to := filepath.Join(dir, "attrs-signed.xml")
			java(t, fixture, "CoreOracle", "sign-saml", key.private, from, to, key.method)
			checkSAMLProfileSignatures(t, fixture, to, "response", key.public)
			got, err := protocol.VerifyUnsolicitedResponse(t.Context(), xmlDoc(t, read(t, to)), []crypto.PublicKey{key.cert.PublicKey}, options)
			if (err == nil) != tc.valid || (got != nil) != tc.valid || got != nil && (len(got.Attributes()) != 1 || got.Attributes()[0].NameFormat != tc.format || got.Attributes()[0].Name != tc.name) {
				t.Errorf("%+v: %v", tc, err)
			}
		}
	})
	t.Run("Attester", func(t *testing.T) {
		instant, end := at.Format(time.RFC3339), expires.Format(time.RFC3339)
		original := fmt.Sprintf(wire, instant, "", instant, end, "", instant, end, instant)
		const delegate = `<saml:NameID>delegate</saml:NameID>`
		const data = "<saml:SubjectConfirmationData"
		const statement = "<saml:AuthnStatement "
		for _, tc := range []struct {
			id       string
			expected string
			session  string
			skew     time.Duration
			valid    bool
		}{
			{delegate, "delegate", "", 0, true},
			{delegate, "other", "", 0, false},
			{delegate, "", "", 0, false},
			{delegate + delegate, "delegate", "", 0, false},
			{"", "delegate", "", 0, false},
			{"", "", end, 0, true},
			{"", "", at.Add(time.Hour).Format(time.RFC3339), 0, true},
			{"", "", instant, 0, false},
			{"", "", end, time.Minute, true},
		} {
			unsigned := strings.Replace(original, data, tc.id+data, 1)
			o := options
			if tc.expected != "" {
				o.ExpectedAttester = &protocol.NameIdentifier{Value: tc.expected}
			}
			if tc.session != "" {
				unsigned = strings.Replace(unsigned, statement, statement+`SessionNotOnOrAfter="`+tc.session+`" `, 1)
			}
			o.Limits.ClockSkew = tc.skew
			if tc.skew > 0 {
				o.At = expires
			}
			from := write(t, filepath.Join(dir, "delegate.xml"), []byte(unsigned))
			to := filepath.Join(dir, "delegate-signed.xml")
			java(t, fixture, "CoreOracle", "sign-saml", key.private, from, to, key.method)
			checkSAMLProfileSignatures(t, fixture, to, "response", key.public)
			doc := xmlDoc(t, read(t, to))
			keys := []crypto.PublicKey{key.cert.PublicKey}
			v, err := protocol.VerifyUnsolicitedResponse(t.Context(), doc, keys, o)
			if (v != nil) != tc.valid || (err == nil) != tc.valid || v != nil && (v.NameID() != "external-user" || v.Attester().Value != tc.expected) {
				t.Errorf("%+v: %v", tc, err)
			}
			if tc.skew > 0 {
				o.At = expires.Add(tc.skew)
				if _, err := protocol.VerifyUnsolicitedResponse(t.Context(), doc, keys, o); err == nil {
					t.Fatal("accepted at exclusive skew boundary")
				}
			}
		}
	})
	t.Run("Identifiers", func(t *testing.T) {
		instant, end := at.Format(time.RFC3339), expires.Format(time.RFC3339)
		original := fmt.Sprintf(wire, instant, "", instant, end, "", instant, end, instant)
		for _, tc := range []struct {
			format, value string
			valid         bool
		}{
			{protocol.NameIDUnspecified, "user Ω", true},
			{protocol.NameIDEmail, "alice@example.test", true},
			{protocol.NameIDX509, "CN=Alice,O=Example", true},
			{protocol.NameIDWindows, `DOMAIN\alice`, true},
			{protocol.NameIDKerberos, "alice@EXAMPLE.TEST", true},
			{protocol.NameIDEntity, "https://sp.test/entity", true},
			{protocol.NameIDPersistent, "_opaque", true},
			{protocol.NameIDTransient, "_id", true},
			{"urn:test:custom", "local-id", true},
			{protocol.NameIDTransient, "a:b", false},
			{protocol.NameIDPersistent, strings.Repeat("x", 257), false},
			{protocol.NameIDEncrypted, "plain", false},
		} {
			unsigned := strings.Replace(original, "<saml:NameID>external-user", `<saml:NameID Format="`+tc.format+`">`+tc.value, 1)
			from := write(t, filepath.Join(dir, "ids.xml"), []byte(unsigned))
			to := filepath.Join(dir, "ids-signed.xml")
			java(t, fixture, "CoreOracle", "sign-saml", key.private, from, to, key.method)
			checkSAMLProfileSignatures(t, fixture, to, "response", key.public)
			doc := xmlDoc(t, read(t, to))
			keys := []crypto.PublicKey{key.cert.PublicKey}
			o := options
			o.AllowedNameIDFormats = []string{tc.format}
			got, err := protocol.VerifyUnsolicitedResponse(t.Context(), doc, keys, o)
			if (err == nil) != tc.valid || (got != nil) != tc.valid || got != nil && (got.NameIDFormat() != tc.format || got.NameID() != tc.value) {
				t.Errorf("%+v: %v", tc, err)
			}
			o.AllowedNameIDFormats = []string{"urn:test:other"}
			if _, err := protocol.VerifyUnsolicitedResponse(t.Context(), doc, keys, o); err == nil {
				t.Error("wrong identifier policy", tc.format)
			}
		}
	})
	t.Run("Versions and conditions", func(t *testing.T) {
		instant, end := at.Format(time.RFC3339), expires.Format(time.RFC3339)
		original := fmt.Sprintf(wire, instant, "", instant, end, "", instant, end, instant)
		const group = `<saml:AudienceRestriction><saml:Audience>` + audience + `</saml:Audience></saml:AudienceRestriction>`
		const wrong = `<saml:AudienceRestriction><saml:Audience>urn:test:other</saml:Audience></saml:AudienceRestriction>`
		const either = `<saml:AudienceRestriction><saml:Audience>urn:test:other</saml:Audience><saml:Audience>` + audience + `</saml:Audience></saml:AudienceRestriction>`
		for _, tc := range []struct {
			old, new string
			valid    bool
		}{
			{group, group, true},
			{group, either + group, true},
			{group, group + wrong, false},
			{group, "", false},
			{group, group + "<saml:Unknown/>", false},
			{`Version="2.0"`, `Version="1.1"`, false},
			{`Version="2.0"`, `Version="2.1"`, false},
			{`_javaAssertion" Version="2.0"`, `_javaAssertion" Version="1.0"`, false},
			{`_javaAssertion" Version="2.0"`, `_javaAssertion" Version="3.0"`, false},
			{`NotBefore="` + instant, `NotBefore="` + end, false},
			{`NotBefore="` + instant, `NotBefore="2026-09-01T21:20:00.001Z`, false},
			{`<saml:Issuer>` + issuer, `<saml:Issuer Format="urn:oasis:names:tc:SAML:2.0:nameid-format:entity">` + issuer, true},
			{`<saml:Issuer>` + issuer, `<saml:Issuer Format="urn:other">` + issuer, false},
			{`<saml:Issuer>` + issuer, `<saml:Issuer>urn:other`, false},
			{` NotOnOrAfter="` + end + `"`, "", false},
			{` NotOnOrAfter="` + end + `"`, ` NotOnOrAfter="` + instant + `"`, false},
			{`Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"`, `ConfirmationMethod="urn:oasis:names:tc:SAML:2.0:cm:bearer"`, false},
			{`<saml:Issuer>` + issuer + `</saml:Issuer><saml:Subject>`, `<saml:Issuer>urn:another</saml:Issuer><saml:Subject>`, false},
			{"external-user", "user Ω", true},
			{`<saml:NameID>external-user`, `<saml:NameID Format="urn:oasis:names:tc:SAML:2.0:nameid-format:entity">urn:test:entity`, true},
			{`<saml:NameID>external-user`, `<saml:NameID Format="urn:oasis:names:tc:SAML:2.0:nameid-format:entity" SPProvidedID="x">urn:test:entity`, false},
		} {
			if !strings.Contains(original, tc.old) {
				t.Fatal(tc.old)
			}
			unsigned := strings.Replace(original, tc.old, tc.new, 1)
			from := write(t, filepath.Join(dir, "conditions.xml"), []byte(unsigned))
			to := filepath.Join(dir, "conditions-signed.xml")
			java(t, fixture, "CoreOracle", "sign-saml", key.private, from, to, key.method)
			checkSAMLProfileSignatures(t, fixture, to, "response", key.public)
			got, err := protocol.VerifyUnsolicitedResponse(t.Context(), xmlDoc(t, read(t, to)), []crypto.PublicKey{key.cert.PublicKey}, options)
			if (got != nil) != tc.valid || (err == nil) != tc.valid {
				t.Errorf("%+v: %v", tc, err)
			}
		}
	})
	t.Run("Locality and context", func(t *testing.T) {
		instant, end := at.Format(time.RFC3339), expires.Format(time.RFC3339)
		original := fmt.Sprintf(wire, instant, "", instant, end, "", instant, end, instant)
		const locality = `<saml:SubjectLocality Address="192.0.2.1" DNSName="host.example"/>`
		const class = `<saml:AuthnContextClassRef>` + authnClass + `</saml:AuthnContextClassRef>`
		const inline = `<saml:AuthnContextDecl><x xmlns="urn:test"/></saml:AuthnContextDecl>`
		const ref = `<saml:AuthnContextDeclRef>urn:test:decl</saml:AuthnContextDeclRef>`
		o := options
		o.AllowContextDeclaration = true
		for _, tc := range []struct {
			local, context string
			valid          bool
		}{
			{locality, class, true}, {locality, class + inline, true}, {locality, ref, true}, {locality + locality, class, false}, {`<saml:SubjectLocality extra="1"/>`, class, false}, {locality, ref + inline, false}, {locality, inline + class, false}, {locality, "", false},
		} {
			unsigned := strings.Replace(original, "<saml:AuthnContext>"+class, tc.local+"<saml:AuthnContext>"+tc.context, 1)
			from := write(t, filepath.Join(dir, "context.xml"), []byte(unsigned))
			to := filepath.Join(dir, "context-signed.xml")
			java(t, fixture, "CoreOracle", "sign-saml", key.private, from, to, key.method)
			checkSAMLProfileSignatures(t, fixture, to, "response", key.public)
			got, err := protocol.VerifyUnsolicitedResponse(t.Context(), xmlDoc(t, read(t, to)), []crypto.PublicKey{key.cert.PublicKey}, o)
			if !tc.valid {
				if err == nil || got != nil {
					t.Fatal(tc)
				}
				continue
			}
			if err != nil || got.SubjectLocality() == nil || got.SubjectLocality().Address != "192.0.2.1" || got.SubjectLocality().DNSName != "host.example" || got.ContextDeclaration().Inline.Valid() != strings.Contains(tc.context, inline) {
				t.Fatal(tc, err)
			}
		}
	})
	t.Run("Advice and conditions", func(t *testing.T) {
		instant, end := at.Format(time.RFC3339), expires.Format(time.RFC3339)
		original := fmt.Sprintf(wire, instant, "", instant, end, "", instant, end, instant)
		const once = `<saml:OneTimeUse/>`
		const valid = `<saml:AssertionIDRef>_old</saml:AssertionIDRef><saml:AssertionURIRef>urn:test:reference</saml:AssertionURIRef><x xmlns="urn:test:extension"/>`
		for _, tc := range []struct {
			conditions, advice string
			accept             bool
		}{
			{once, valid, true},
			{"", "", true},
			{once + once, "", false},
			{`<saml:OneTimeUse extra="1"/>`, "", false},
			{"", `<saml:AssertionIDRef>a:b</saml:AssertionIDRef>`, false},
			{"", `<saml:AssertionURIRef>%zz</saml:AssertionURIRef>`, false},
			{"", `<saml:Other/>`, false},
		} {
			unsigned := strings.Replace(original, "</saml:Conditions>", tc.conditions+"</saml:Conditions><saml:Advice>"+tc.advice+"</saml:Advice>", 1)
			from := write(t, filepath.Join(dir, "advice.xml"), []byte(unsigned))
			to := filepath.Join(dir, "advice-signed.xml")
			java(t, fixture, "CoreOracle", "sign-saml", key.private, from, to, key.method)
			checkSAMLProfileSignatures(t, fixture, to, "response", key.public)
			got, err := protocol.VerifyUnsolicitedResponse(t.Context(), xmlDoc(t, read(t, to)), []crypto.PublicKey{key.cert.PublicKey}, options)
			if !tc.accept {
				if err == nil || got != nil {
					t.Fatal(tc)
				}
				continue
			}
			if err != nil || !got.Advice().Valid() || got.OneTimeUse() != (tc.conditions == once) {
				t.Fatal(tc, err)
			}
			if tc.advice != "" {
				children := got.Advice().Children()
				if len(children) != 3 || children[0].Text() != "_old" || children[1].Text() != "urn:test:reference" {
					t.Fatal("advice changed")
				}
			}
		}
	})
	const (
		home   = "urn:uuid:003c6cc1-9ff8-10f9-990f-004005b13a2b"
		other  = "urn:uuid:f81d4fae-7dec-11d0-a765-00a0c91e6bf6"
		member = "urn:uuid:6c9d0ec8-dd2d-11cc-abdd-080009353559"
		uri    = `<saml:Attribute NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:uri" Name="`
		uuid   = uri + member + `"><saml:AttributeValue xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:s="http://www.w3.org/2001/XMLSchema" xsi:type="s:anyURI">` + other + `</saml:AttributeValue></saml:Attribute>`
		dce    = "urn:oasis:names:tc:SAML:2.0:profiles:attribute:DCE"
	)
	pac := func(name, realm, id string) string {
		if realm != "" {
			realm = ` d:Realm="` + realm + `"`
		}
		return uri + dce + ":" + name + `" xmlns:d="` + dce + `"><saml:AttributeValue xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="d:DCEValueType" d:FriendlyName="label"` + realm + `> ` + id + ` </saml:AttributeValue></saml:Attribute>`
	}
	realm := pac("realm", "", home)
	foreign := pac("foreign-groups", other, member)
	all := uuid + realm + pac("principal", home, member) + pac("primary-group", home, member) + pac("groups", home, member) + foreign
	const (
		ext        = `" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:s="http://www.w3.org/2001/XMLSchema" xmlns:x="urn:oasis:names:tc:SAML:2.0:profiles:attribute:X500" xmlns:a="urn:oasis:names:tc:SAML:2.0:profiles:attribute:XACML"`
		ldap       = uri + "urn:oid:2.5.4.42" + ext + ` x:Encoding="LDAP" a:DataType="http://www.w3.org/2001/XMLSchema#string"><saml:AttributeValue xsi:type="s:string">Zoë</saml:AttributeValue></saml:Attribute>`
		binaryLDAP = uri + "urn:oid:2.5.4.35" + ext + ` x:Encoding="LDAP"><saml:AttributeValue xsi:type="s:base64Binary">AAH/</saml:AttributeValue></saml:Attribute>`
		xacml      = uri + "urn:test:age" + ext + ` a:DataType="http://www.w3.org/2001/XMLSchema#integer"><saml:AttributeValue>42</saml:AttributeValue></saml:Attribute>`
		directory  = ldap + binaryLDAP + xacml
	)
	const xname = "urn:oasis:names:tc:xacml:2.0:data-type:dnsName"
	dns := strings.Replace(strings.Replace(xacml, "http://www.w3.org/2001/XMLSchema#integer", xname, 1), ">42<", ">*.example.test:443<", 1)
	oldLDAP := strings.Replace(strings.Replace(ldap, ` x:Encoding="LDAP"`, "", 1), ` xsi:type=`, ` x:Encoding="LDAP" xsi:type=`, 1)
	const multi = `<saml:Attribute Name="role" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:x="urn:test:types" xmlns:y="urn:test:types"><saml:AttributeValue xsi:type="x:Role">a</saml:AttributeValue><saml:AttributeValue xsi:type="y:Role">b</saml:AttributeValue></saml:Attribute>`
	const basic = `<saml:Attribute NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:basic" Name="FirstName"><saml:AttributeValue xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:s="http://www.w3.org/2001/XMLSchema" xsi:type="s:string">By-Tor</saml:AttributeValue></saml:Attribute>`
	for _, tc := range []struct {
		name                         string
		envelope, bearer, attributes string
		wantErr                      error
	}{
		{"uncorrelated", "", "", "", nil},
		{"UUID and DCE", "", "", all, nil},
		{"UUID duplicate", "", "", uuid + strings.Replace(uuid, member, strings.ToUpper(member), 1), protocol.ErrProfile},
		{"UUID type", "", "", strings.Replace(uuid, "s:anyURI", "s:string", 1), protocol.ErrProfile},
		{"DCE duplicate", "", "", realm + strings.Replace(realm, "label", "alias", 1), protocol.ErrProfile},
		{"DCE realm mismatch", "", "", realm + pac("principal", other, member), protocol.ErrProfile},
		{"DCE foreign missing realm", "", "", pac("foreign-groups", "", member), protocol.ErrProfile},
		{"DCE invalid type", "", "", strings.Replace(foreign, "d:DCEValueType", "d:Other", 1), protocol.ErrProfile},
		{"DCE extension", "", "", strings.Replace(foreign, " d:FriendlyName", " d:Other", 1), protocol.ErrProfile},
		{"DCE optional type", "", "", strings.Replace(realm, ` xsi:type="d:DCEValueType"`, "", 1), nil},
		{"directory and XACML", "", "", directory, nil},
		{"old LDAP encoding", "", "", oldLDAP, protocol.ErrProfile},
		{"LDAP duplicate", "", "", ldap + strings.Replace(ldap, "urn:oid:", "URN:OID:", 1), protocol.ErrProfile},
		{"LDAP missing type", "", "", strings.Replace(binaryLDAP, ` xsi:type="s:base64Binary"`, "", 1), protocol.ErrProfile},
		{"LDAP malformed binary", "", "", strings.Replace(binaryLDAP, "AAH/", "TR==", 1), protocol.ErrProfile},
		{"XACML type mismatch", "", "", strings.Replace(ldap, "#string", "#integer", 1), protocol.ErrProfile},
		{"XACML unqualified", "", "", strings.Replace(xacml, "a:DataType", "DataType", 1), protocol.ErrProfile},
		{"XACML DNS", "", "", dns, nil},
		{"XACML DNS invalid", "", "", strings.Replace(dns, "*.example.test:443", "example.*:70000", 1), protocol.ErrProfile},
		{"XACML DNS invalid type", "", "", strings.Replace(dns, "<saml:AttributeValue>", `<saml:AttributeValue xsi:type="s:integer">`, 1), protocol.ErrProfile},
		{"XACML bad integer", "", "", strings.Replace(xacml, ">42<", ">not-integer<", 1), protocol.ErrProfile},
		{"XACML duplicate", "", "", xacml + xacml, protocol.ErrProfile},
		{"Multi alias", "", "", multi, nil},
		{"Multi conflicting", "", "", strings.Replace(multi, "y:Role", "y:Other", 1), protocol.ErrProfile},
		{"Multi untyped", "", "", strings.Replace(multi, ` xsi:type="x:Role"`, "", 1), protocol.ErrProfile},
		{"Multi unbound", "", "", strings.Replace(multi, "y:Role", "z:Role", 1), protocol.ErrProfile},
		{"Basic string", "", "", basic, nil},
		{"Basic integer", "", "", strings.Replace(basic, `s:string">By-Tor`, `s:integer">42`, 1), nil},
		{"UUID structured", "", "", uri + member + `"><saml:AttributeValue><x:Level xmlns:x="urn:ext">12</x:Level></saml:AttributeValue></saml:Attribute>`, nil},
		{"UUID structured anyURI", "", "", strings.Replace(uuid, other, `<x:Level xmlns:x="urn:ext">12</x:Level>`, 1), protocol.ErrProfile},
		{"UUID integer", "", "", strings.Replace(uuid, `s:anyURI">`+other, `s:integer">42`, 1), nil},
		{"Basic bad integer", "", "", strings.Replace(basic, "s:string", "s:integer", 1), protocol.ErrProfile},
		{"UUID bad integer", "", "", strings.Replace(uuid, `s:anyURI">`+other, `s:integer">1.2`, 1), protocol.ErrProfile},
		{"Basic unsupported type", "", "", strings.Replace(basic, "s:string", "s:Custom", 1), protocol.ErrProfile},
		{"Basic invalid name", "", "", strings.Replace(basic, "FirstName", "1name", 1), protocol.ErrProfile},
		{"Basic duplicate", "", "", basic + basic, protocol.ErrProfile},
		{"Basic extension", "", "", strings.Replace(basic, " Name=", ` Extra="true" Name=`, 1), protocol.ErrProfile},
		{"Basic untyped", "", "", strings.Replace(basic, ` xsi:type="s:string"`, "", 1), protocol.ErrProfile},
		{"Basic foreign type", "", "", strings.Replace(basic, `http://www.w3.org/2001/XMLSchema"`, `urn:other"`, 1), protocol.ErrProfile},
		{"correlated envelope", ` InResponseTo="_signed"`, "", "", protocol.ErrCorrelation},
		{"correlated bearer", "", ` InResponseTo=""`, "", protocol.ErrCorrelation},
	} {
		t.Run(tc.name, func(t *testing.T) {
			instant, end := at.Format(time.RFC3339), expires.Format(time.RFC3339)
			unsigned := fmt.Sprintf(wire, instant, tc.envelope, instant, end, tc.bearer, instant, end, instant)
			if tc.attributes != "" {
				unsigned = strings.Replace(unsigned, "</saml:Assertion>", "<saml:AttributeStatement>"+tc.attributes+"</saml:AttributeStatement></saml:Assertion>", 1)
			}
			from := write(t, filepath.Join(dir, "unsigned.xml"), []byte(unsigned))
			to := filepath.Join(dir, "signed.xml")
			java(t, fixture, "CoreOracle", "sign-saml", key.private, from, to, key.method)
			checkSAMLProfileSignatures(t, fixture, to, "response", key.public)

			opt := options
			opt.AllowUUIDXML = strings.HasPrefix(tc.name, "UUID structured")
			got, err := protocol.VerifyUnsolicitedResponse(t.Context(), xmlDoc(t, read(t, to)), []crypto.PublicKey{key.cert.PublicKey}, opt)
			if got != nil && opt.AllowUUIDXML && got.Attributes()[0].XMLValues[0].Children()[0].Text() != "12" {
				t.Fatal("structured value lost")
			}
			if !errors.Is(err, tc.wantErr) || (got != nil) != (tc.wantErr == nil) {
				t.Fatalf("verification = %v, %v; want %v", got, err, tc.wantErr)
			}

			if got != nil && tc.attributes == directory {
				attrs := got.Attributes()
				if len(attrs) != 3 || attrs[0].LDAPType != "string" || attrs[0].Values[0] != "Zoë" || attrs[1].LDAPType != "base64Binary" || attrs[1].Values[0] != "AAH/" || attrs[2].XACMLDataType != "http://www.w3.org/2001/XMLSchema#integer" || attrs[2].Values[0] != "42" {
					t.Fatalf("directory attributes: %+v", attrs)
				}
			}
			if got != nil && tc.attributes == all {
				attrs := got.Attributes()
				if len(attrs) != 6 || attrs[0].Name != member || attrs[0].Values[0] != other || attrs[1].Values[0] != home || attrs[2].DCE[0].Realm != home || attrs[3].Name != protocol.DCEPrimaryGroup || attrs[4].Name != protocol.DCEGroups || attrs[5].DCE[0].Realm != other || attrs[5].DCE[0].FriendlyName != "label" {
					t.Fatalf("UUID and DCE: %+v", attrs)
				}
			}
			if got != nil && (tc.name == "Basic integer" || tc.name == "UUID integer") {
				attrs := got.Attributes()
				if len(attrs) != 1 || attrs[0].ValueType != "integer" || attrs[0].Values[0] != "42" {
					t.Fatalf("typed attributes: %+v", attrs)
				}
			}
			if got != nil && tc.attributes == basic {
				attrs := got.Attributes()
				if len(attrs) != 1 || attrs[0].Name != "FirstName" || attrs[0].NameFormat != protocol.AttributeBasic || len(attrs[0].Values) != 1 || attrs[0].Values[0] != "By-Tor" {
					t.Fatalf("Basic attributes: %+v", attrs)
				}
			}
			if got != nil && (got.NameID() != "external-user" || got.InResponseTo() != "") {
				t.Fatalf("unexpected assertion = %v", got)
			}
		})
	}
}

// Exercise the public IdP and SP entry points. Inspect issuance independently
// of the protocol decoder, including absent versus empty correlation fields.
func TestUnsolicitedPartnerExchange(t *testing.T) {
	selected(t, "portable")
	f := newInteropFixture(t)
	at := time.Now().UTC()
	const issuer, audience = "https://idp.test/entity", "https://sp.test/entity"
	const post, artifact = "https://sp.test/post", "https://sp.test/artifact"
	ik, sk := generateKey(t, t.TempDir(), nameRSASHA256), generateKey(t, t.TempDir(), nameRSASHA256)
	var aggregate bytes.Buffer
	aggregate.WriteString(`<md:EntitiesDescriptor xmlns:md="` + metadata.Namespace + `">`)
	for _, spec := range []metadata.EntityDescriptor{
		{EntityID: issuer, ValidUntil: at.Add(time.Hour), IDP: &metadata.RoleDescriptor{
			Keys:      []metadata.KeyDescriptor{{Use: "signing", CertificateDER: ik.cert.Raw}},
			Endpoints: map[string][]metadata.Endpoint{metadata.SingleSignOnService: {{Binding: metadata.HTTPPost, Location: "https://idp.test/sso"}}},
		}},
		{EntityID: audience, ValidUntil: at.Add(time.Hour), SP: &metadata.RoleDescriptor{
			Keys: []metadata.KeyDescriptor{{Use: "signing", CertificateDER: sk.cert.Raw}},
			Endpoints: map[string][]metadata.Endpoint{metadata.AssertionConsumerService: {
				{Binding: metadata.HTTPPost, Location: post, Indexed: true},
				{Binding: metadata.HTTPArtifact, Location: artifact, Indexed: true, Index: 1, DefaultSet: true, Default: true},
			}},
		}},
	} {
		d, err := metadata.Build(t.Context(), spec, at, metadata.Options{})
		if err != nil {
			t.Fatal(err)
		}
		aggregate.Write(xmlBytes(t, d))
	}
	aggregate.WriteString(`</md:EntitiesDescriptor>`)
	partners, err := metadata.ParseTrusted(t.Context(), aggregate.Bytes(), at, metadata.Options{})
	if err != nil {
		t.Fatal(err)
	}
	requests, err := state.NewMemoryStore(state.Config{})
	if err != nil {
		t.Fatal(err)
	}
	replays, err := replay.NewMemoryStore(replay.Config{})
	if err != nil {
		t.Fatal(err)
	}
	identity, err := idp.NewIdentityProvider(idp.Config{EntityID: issuer, Metadata: partners, Signing: protocol.SigningKey{Key: ik.signer}, Replay: replays, UnsolicitedSPs: []string{audience}})
	if err != nil {
		t.Fatal(err)
	}
	service, err := sp.NewServiceProvider(sp.Config{EntityID: audience, Metadata: partners, Signing: protocol.SigningKey{Key: sk.signer}, Requests: requests, Replay: replays, UnsolicitedIDPs: []string{issuer}})
	if err != nil {
		t.Fatal(err)
	}
	t.Run("Typed issuance", func(t *testing.T) {
		profile := protocol.Attribute{NameFormat: protocol.AttributeBasic, Name: "FirstName", Values: []string{"By-Tor"}}
		issued, err := identity.IssueUnsolicited(t.Context(), idp.UnsolicitedOptions{SP: audience, Binding: metadata.HTTPPost, At: at}, idp.Authentication{NameID: "alice", AuthnInstant: at, AuthnContext: "urn:test:password", Attributes: typedAttributes(t, profile)})
		if err != nil {
			t.Fatal(err)
		}
		raw := xmlBytes(t, issued.Document())
		path := write(t, filepath.Join(t.TempDir(), "basic.xml"), raw)
		for _, index := range []string{"0", "1"} {
			report := java(t, f, "CoreOracle", "verify", ik.public, path, index)
			if !bytes.Contains(report, []byte(`"core":true`)) {
				t.Fatalf("signature %s: %s", index, report)
			}
		}
		var result struct {
			Attributes []struct {
				Name     string `xml:"Name,attr"`
				Encoding string `xml:"urn:oasis:names:tc:SAML:2.0:profiles:attribute:X500 Encoding,attr"`
				DataType string `xml:"urn:oasis:names:tc:SAML:2.0:profiles:attribute:XACML DataType,attr"`
				Format   string `xml:"NameFormat,attr"`
				Value    struct {
					Level string `xml:"urn:ext Level"`
					Type  string `xml:"http://www.w3.org/2001/XMLSchema-instance type,attr"`
					Text  string `xml:",chardata"`
					Realm string `xml:"urn:oasis:names:tc:SAML:2.0:profiles:attribute:DCE Realm,attr"`
					Label string `xml:"urn:oasis:names:tc:SAML:2.0:profiles:attribute:DCE FriendlyName,attr"`
				} `xml:"AttributeValue"`
			} `xml:"Assertion>AttributeStatement>Attribute"`
		}
		if err := xml.Unmarshal(raw, &result); err != nil {
			t.Fatal(err)
		}
		command(t, f, true, nil, "javac", "-cp", f.work, "-d", f.work, filepath.Join(f.root, "tests", "interop", "testdata", "AttributeOracle.java"))
		java(t, f, "AttributeOracle", path)
		if len(result.Attributes) != 19 || result.Attributes[12].Value.Level != "12" {
			t.Fatal("expected five Basic/UUID, five DCE and nine directory or XACML attributes")
		}
		if dec, count := result.Attributes[10], result.Attributes[11]; dec.Value.Type != "xs:decimal" || dec.Value.Text != "1.50" || count.Value.Type != "xs:integer" || count.Value.Text != "42" {
			t.Fatal("incorrect Basic or UUID typed output")
		}
		if u := result.Attributes[1]; u.Value.Type != "xs:anyURI" || u.Value.Text != "urn:uuid:f81d4fae-7dec-11d0-a765-00a0c91e6bf6" {
			t.Fatalf("UUID output: %+v", u)
		}
		for i, name := range []string{"realm", "principal", "primary-group", "groups", "foreign-groups"} {
			d := result.Attributes[i+2]
			if d.Name != "urn:oasis:names:tc:SAML:2.0:profiles:attribute:DCE:"+name || d.Format != "urn:oasis:names:tc:SAML:2.0:attrname-format:uri" || d.Value.Type != "dce:DCEValueType" || d.Value.Label != "label" {
				t.Fatalf("DCE output: %+v", d)
			}
			if name == "foreign-groups" && d.Value.Realm != "urn:uuid:f81d4fae-7dec-11d0-a765-00a0c91e6bf6" {
				t.Fatalf("foreign realm: %+v", d)
			}
		}
		given, binary, age := result.Attributes[7], result.Attributes[8], result.Attributes[9]
		if given.Encoding != "LDAP" || given.Value.Type != "xs:string" || given.Value.Text != "Zoë" || given.DataType != "http://www.w3.org/2001/XMLSchema#string" || binary.Encoding != "LDAP" || binary.Value.Type != "xs:base64Binary" || binary.Value.Text != "AAH/" || age.DataType != "http://www.w3.org/2001/XMLSchema#integer" || age.Value.Text != "42" {
			t.Fatal("incorrect directory or XACML encoding")
		}
		a := result.Attributes[0]
		if a.Format != "urn:oasis:names:tc:SAML:2.0:attrname-format:basic" || a.Name != "FirstName" || a.Value.Type != "xs:string" || a.Value.Text != "By-Tor" {
			t.Fatalf("unexpected Basic attribute: %+v", a)
		}
	})
	for _, tc := range []struct{ binding, destination string }{{"", artifact}, {metadata.HTTPPost, post}} {
		t.Run(tc.destination, func(t *testing.T) {
			relay := `"><input name="foreign" value="&+/%`
			issued, err := identity.IssueUnsolicited(t.Context(), idp.UnsolicitedOptions{SP: audience, Binding: tc.binding, At: at, RelayState: &relay}, idp.Authentication{NameID: "alice", AuthnInstant: at, AuthnContext: "urn:test:password"})
			if err != nil {
				t.Fatal(err)
			}
			raw := xmlBytes(t, issued.Document())
			checkSAMLProfileSignatures(t, f, write(t, filepath.Join(t.TempDir(), "issued.xml"), raw), "response", ik.public)
			var wire struct {
				XMLName     xml.Name `xml:"urn:oasis:names:tc:SAML:2.0:protocol Response"`
				Correlation *string  `xml:"InResponseTo,attr"`
				Destination string   `xml:"Destination,attr"`
				Data        []struct {
					Correlation *string `xml:"InResponseTo,attr"`
					Recipient   string  `xml:"Recipient,attr"`
				} `xml:"Assertion>Subject>SubjectConfirmation>SubjectConfirmationData"`
			}
			if err := xml.Unmarshal(raw, &wire); err != nil {
				t.Fatal(err)
			}
			if wire.Destination != tc.destination || wire.Correlation != nil || len(wire.Data) != 1 || wire.Data[0].Correlation != nil || wire.Data[0].Recipient != tc.destination {
				t.Fatalf("incorrect unsolicited wire data: %+v", wire)
			}
			opt := sp.UnsolicitedOptions{Issuer: issuer, Destination: tc.destination, At: at}
			denied := errors.New("untrusted state")
			opt.Authorize = func(_ context.Context, a *protocol.VerifiedAssertion, value *string) error {
				if a.NameID() != "alice" || value == nil || *value != relay {
					t.Fatalf("incorrect RelayState: %v", value)
				}
				return denied
			}
			var form bytes.Buffer
			if tc.destination == post {
				checkUnsolicitedForm(t, issued, post, relay)
				if _, err := issued.WritePOST(t.Context(), &form); err != nil {
					t.Fatal(err)
				}
			}
			consume := func() (*protocol.VerifiedAssertion, error) {
				if tc.destination == post {
					return service.ConsumeUnsolicitedPOST(t.Context(), form.Bytes(), opt)
				}
				return service.ConsumeUnsolicitedArtifact(t.Context(), issued.Document(), &relay, opt)
			}
			if got, err := consume(); got != nil || !errors.Is(err, denied) {
				t.Fatalf("authorization: %v, %v", got, err)
			}
			opt.Authorize = nil
			got, err := consume()
			if err != nil || got.NameID() != "alice" {
				t.Fatalf("consume: %v, %v", got, err)
			}
			if again, err := consume(); again != nil || !errors.Is(err, replay.ErrReplay) {
				t.Fatalf("repeat: %v, %v", again, err)
			}
		})
	}
}

// Use a separate HTML-compatible decoder to inspect the submitted controls.
func checkUnsolicitedForm(t *testing.T, issued *idp.Issued, destination, relay string) {
	t.Helper()
	var page bytes.Buffer
	if _, err := issued.WritePOSTForm(t.Context(), &page); err != nil {
		t.Fatal(err)
	}
	var parsed struct {
		Forms []struct {
			Action string `xml:"action,attr"`
			Inputs []struct {
				Name  string `xml:"name,attr"`
				Value string `xml:"value,attr"`
			} `xml:"input"`
		} `xml:"body>form"`
	}
	d := xml.NewDecoder(&page)
	d.Strict = false
	d.AutoClose = xml.HTMLAutoClose
	d.Entity = xml.HTMLEntity
	if err := d.Decode(&parsed); err != nil {
		t.Fatal(err)
	}
	if len(parsed.Forms) != 1 || parsed.Forms[0].Action != destination {
		t.Fatal("unexpected POST target")
	}
	inputs := parsed.Forms[0].Inputs
	if len(inputs) != 2 || inputs[0].Name != "SAMLResponse" || inputs[1].Name != "RelayState" || inputs[1].Value != relay {
		t.Fatal("unexpected HTML form controls")
	}
}

func typedAttributes(t *testing.T, basic protocol.Attribute) []protocol.Attribute {
	const home = "urn:uuid:003c6cc1-9ff8-10f9-990f-004005b13a2b"
	const other = "urn:uuid:f81d4fae-7dec-11d0-a765-00a0c91e6bf6"
	const member = "urn:uuid:6c9d0ec8-dd2d-11cc-abdd-080009353559"
	pac := func(name, id, realm string) protocol.Attribute {
		return protocol.Attribute{Name: name, NameFormat: protocol.AttributeURI, Values: []string{id}, DCE: []protocol.DCEQualifier{{Realm: realm, FriendlyName: "label"}}}
	}
	return []protocol.Attribute{
		basic,
		{Name: member, NameFormat: protocol.AttributeURI, Values: []string{other}},
		pac(protocol.DCERealm, home, ""), pac(protocol.DCEPrincipal, member, home), pac(protocol.DCEPrimaryGroup, member, home), pac(protocol.DCEGroups, member, home), pac(protocol.DCEForeignGroups, member, other),
		{Name: "urn:oid:2.5.4.42", NameFormat: protocol.AttributeURI, LDAPType: protocol.LDAPString, XACMLDataType: "http://www.w3.org/2001/XMLSchema#string", Values: []string{"Zoë"}},
		{Name: "urn:oid:2.5.4.35", NameFormat: protocol.AttributeURI, LDAPType: protocol.LDAPBinary, Values: []string{"AAH/"}},
		{Name: "urn:test:age", NameFormat: protocol.AttributeURI, XACMLDataType: "http://www.w3.org/2001/XMLSchema#integer", Values: []string{"42"}},
		{Name: "Weight", NameFormat: protocol.AttributeBasic, ValueType: "decimal", Values: []string{"1.50"}},
		{Name: home, NameFormat: protocol.AttributeURI, ValueType: "integer", Values: []string{"42"}},
		{Name: other, NameFormat: protocol.AttributeURI, XMLValues: []document.Element{xmlDoc(t, []byte(`<s:AttributeValue xmlns:s="urn:oasis:names:tc:SAML:2.0:assertion"><x:Level xmlns:x="urn:ext">12</x:Level></s:AttributeValue>`)).Root()}},
		{Name: "urn:test:dn", NameFormat: protocol.AttributeURI, XACMLDataType: protocol.XACMLX500Name, Values: []string{"CN=Alice,O=Test"}},
		{Name: "urn:test:email", NameFormat: protocol.AttributeURI, XACMLDataType: protocol.XACMLRFC822Name, Values: []string{"alice@example.test"}},
		{Name: "urn:test:dns", NameFormat: protocol.AttributeURI, XACMLDataType: protocol.XACMLDNS, Values: []string{"*.example.test:443"}},
		{Name: "urn:test:ip", NameFormat: protocol.AttributeURI, XACMLDataType: protocol.XACMLIP, Values: []string{"[2001:db8::1]:443"}},
		{Name: "urn:test:age-days", NameFormat: protocol.AttributeURI, XACMLDataType: protocol.XACMLDayTimeDuration, Values: []string{"P2DT1H"}},
		{Name: "urn:test:age-years", NameFormat: protocol.AttributeURI, XACMLDataType: protocol.XACMLYearMonthDuration, Values: []string{"P2Y1M"}},
	}
}
