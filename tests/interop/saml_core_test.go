//go:build interop

package interop_test

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/saml/metadata"
	"github.com/skarm/xmlsec/saml/protocol"
	"github.com/skarm/xmlsec/xmldsig"
)

func TestWebCoreEnvelopes(t *testing.T) {
	selected(t, "portable")
	fixture := newInteropFixture(t)
	dir := t.TempDir()
	key := generateKey(t, dir, nameRSASHA256)
	keys := []crypto.PublicKey{key.cert.PublicKey}
	signing := protocol.SigningKey{Key: key.signer, CertificateDER: key.cert.Raw}
	const sp = "https://sp.test"
	const idp = "https://idp.test"
	const acs = sp + "/acs"
	const sso = idp + "/sso"
	at := time.Now().UTC().Truncate(time.Second)
	ro := protocol.RequestOptions{Issuer: sp, At: at, Destination: sso, ACS: []metadata.Endpoint{{Location: acs, Binding: metadata.HTTPPost}}}
	so := protocol.ResponseOptions{Issuer: idp, At: at, Destination: acs, Audience: sp, ExpectedRequestID: "_req"}
	const ns = ` xmlns:p="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:a="urn:oasis:names:tc:SAML:2.0:assertion"`
	common := ns + ` Version="2.0" IssueInstant="` + at.Format(time.RFC3339) + `"`
	request := `<p:AuthnRequest` + common + ` ID="_req" Destination="` + sso + `" AssertionConsumerServiceURL="` + acs + `" ProtocolBinding="` + metadata.HTTPPost + `"`
	response := `<p:Response` + common + ` ID="_err" Destination="` + acs + `" InResponseTo="_req"`
	const code = `<p:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Responder"><p:StatusCode Value="urn:test:sub"/></p:StatusCode>`
	const message = `<p:StatusMessage> Ω &amp; text </p:StatusMessage>`
	const detail = `<p:StatusDetail><hint xmlns="urn:one"/><extra/></p:StatusDetail>`
	t.Run("legacy DSA verification", func(t *testing.T) {
		for _, raw := range []string{request + `><a:Issuer>` + sp + `</a:Issuer></p:AuthnRequest>`, response + `><a:Issuer>` + idp + `</a:Issuer><p:Status>` + code + `</p:Status></p:Response>`} {
			path := write(t, filepath.Join(dir, "legacy-input.xml"), []byte(raw))
			signed, public := filepath.Join(dir, "legacy-output.xml"), filepath.Join(dir, "legacy.pem")
			java(t, fixture, "CoreOracle", "legacy-fixture", xmldsig.DSASHA1, public, signed, path)
			block, _ := pem.Decode(read(t, public))
			if block == nil {
				t.Fatal("missing peer public key")
			}
			pk, err := x509.ParsePKIXPublicKey(block.Bytes)
			if err != nil {
				t.Fatal(err)
			}
			wire := xmlDoc(t, read(t, signed))
			peer := []crypto.PublicKey{pk}
			if strings.HasPrefix(raw, request) {
				o := ro
				if _, err := protocol.VerifyAuthnRequest(t.Context(), wire, peer, o); err == nil {
					t.Fatal("legacy default")
				}
				o.Policy = xmldsig.LegacyVerificationPolicy()
				if _, err := protocol.VerifyAuthnRequest(t.Context(), wire, peer, o); err != nil {
					t.Fatal(err)
				}
			} else {
				o := so
				var status *protocol.StatusError
				if _, err := protocol.VerifyResponse(t.Context(), wire, peer, o); err == nil || errors.As(err, &status) {
					t.Fatal("legacy default")
				}
				o.Policy = xmldsig.LegacyVerificationPolicy()
				if _, err := protocol.VerifyResponse(t.Context(), wire, peer, o); !errors.As(err, &status) || status.Code != protocol.Responder {
					t.Fatal(err)
				}
			}
		}
	})
	sign := func(input string) *document.Document {
		t.Helper()
		path := write(t, filepath.Join(dir, "unsigned.xml"), []byte(input))
		signed := filepath.Join(dir, "signed.xml")
		java(t, fixture, "CoreOracle", "sign-saml-envelope", key.private, path, signed, key.method)
		checkSAMLProfileSignatures(t, fixture, signed, "envelope", key.public)
		return xmlDoc(t, read(t, signed))
	}
	check := func(doc *document.Document, want string) {
		t.Helper()
		raw := xmlBytes(t, doc)
		var wire struct {
			Consent string `xml:"Consent,attr"`
		}
		if err := xml.Unmarshal(raw, &wire); err != nil || wire.Consent != want {
			t.Fatalf("consent %q: %v", wire.Consent, err)
		}
		path := write(t, filepath.Join(dir, "go.xml"), raw)
		if !bytes.Contains(java(t, fixture, "CoreOracle", "verify", key.public, path, "0"), []byte(`"core":true`)) {
			t.Fatal("JSR 105 rejected envelope")
		}
	}
	t.Run("Subject", func(t *testing.T) {
		r := ro
		r.AllowSubject = true
		const id = `<a:NameID>alice</a:NameID>`
		const confirmation = `<a:SubjectConfirmation Method="` + protocol.Bearer + `"/>`
		for _, body := range []string{id, id + confirmation, confirmation, id + id, ""} {
			q := sign(request + "><a:Issuer>" + sp + "</a:Issuer><a:Subject>" + body + "</a:Subject></p:AuthnRequest>")
			if _, err := protocol.VerifyAuthnRequest(t.Context(), q, keys, ro); err == nil {
				t.Fatal("unconfigured subject")
			}
			outcome, err := protocol.VerifyAuthnRequest(t.Context(), q, keys, r)
			if body == "" || body == id+id {
				if err == nil {
					t.Fatal("invalid Subject", body)
				}
				continue
			}
			if err != nil || outcome.MatchesSubject(protocol.NameIdentifier{Value: "alice"}) != (body == id) || outcome.MatchesSubject(protocol.NameIdentifier{Value: "bob"}) {
				t.Fatal("subject match", body, err)
			}
			if body != id {
				failure, err := protocol.SignStatusResponse(t.Context(), protocol.StatusResponse{Issuer: idp, Destination: acs, IssueInstant: at, Kind: "Response", InResponseTo: outcome.ID(), Status: protocol.Status{Code: protocol.Responder}}, signing)
				if err != nil {
					t.Fatal(err)
				}
				check(failure, "")
			}
		}
	})
	t.Run("Extensions", func(t *testing.T) {
		const supported = `<x:Hint xmlns:x="urn:test:ext">ok</x:Hint>`
		r, s := ro, so
		r.AllowedExtensions = []document.Name{{Space: "urn:test:ext", Local: "Hint"}}
		s.AllowedExtensions = r.AllowedExtensions
		for _, body := range []string{supported, supported + supported, "<p:Unknown/>", "<a:Issuer>x</a:Issuer>", `<x:Hint xmlns:x="urn:other"/>`, ""} {
			ext := "<p:Extensions>" + body + "</p:Extensions>"
			q := sign(request + "><a:Issuer>" + sp + "</a:Issuer>" + ext + "</p:AuthnRequest>")
			outcome, err := protocol.VerifyAuthnRequest(t.Context(), q, keys, r)
			if (outcome != nil) != (body == supported) || (err == nil) != (body == supported) {
				t.Errorf("request %q %v", body, err)
			}
			d := sign(response + "><a:Issuer>" + idp + "</a:Issuer>" + ext + "<p:Status>" + code + "</p:Status></p:Response>")
			_, err = protocol.VerifyResponse(t.Context(), d, keys, s)
			var failure *protocol.StatusError
			if errors.As(err, &failure) != (body == supported) || failure != nil && failure.Extensions.Children()[0].Text() != "ok" {
				t.Errorf("response %q %v", body, err)
			}
		}
	})
	t.Run("NameIDPolicy", func(t *testing.T) {
		for _, tc := range []struct {
			format, attrs string
			valid, allow  bool
		}{
			{protocol.NameIDPersistent, "", true, false},
			{protocol.NameIDPersistent, ` AllowCreate="true"`, true, true},
			{protocol.NameIDTransient, ` AllowCreate="1"`, true, false},
			{protocol.NameIDTransient, ` AllowCreate="bogus"`, false, false},
			{protocol.NameIDEncrypted, ` AllowCreate="0"`, true, false},
			{protocol.NameIDEmail, ` SPNameQualifier="` + sp + `"`, true, false},
			{protocol.NameIDEmail, ` SPNameQualifier="urn:test:other"`, false, false},
			{"relative", "", false, false},
		} {
			doc := sign(request + `><a:Issuer>` + sp + `</a:Issuer><p:NameIDPolicy Format="` + tc.format + `"` + tc.attrs + `/></p:AuthnRequest>`)
			got, err := protocol.VerifyAuthnRequest(t.Context(), doc, keys, ro)
			if (got != nil) != tc.valid || (err == nil) != tc.valid || got != nil && (got.NameIDFormat() != tc.format || got.AllowCreateNameID() != tc.allow) {
				t.Errorf("%+v: %v", tc, err)
			}
		}
		out, err := protocol.SignAuthnRequest(t.Context(), protocol.AuthnRequest{ID: "_req", Issuer: sp, Destination: sso, ACS: acs, IssueInstant: at, NameIDFormat: protocol.NameIDTransient, AllowCreateNameID: true}, signing)
		if err != nil || bytes.Contains(xmlBytes(t, out), []byte("AllowCreate")) {
			t.Fatal("transient AllowCreate", err)
		}
		check(out, "")
	})
	t.Run("Versions", func(t *testing.T) {
		for _, version := range []string{"2.0", "2.1", "3.0", "1.1"} {
			input := strings.Replace(request, `Version="2.0"`, `Version="`+version+`"`, 1)
			doc := sign(input + `><a:Issuer>` + sp + `</a:Issuer><p:NameIDPolicy/></p:AuthnRequest>`)
			got, err := protocol.VerifyAuthnRequest(t.Context(), doc, keys, ro)
			if (got != nil) != (version == "2.0") || (err == nil) != (version == "2.0") {
				t.Fatal(version, err)
			}
		}
	})
	t.Run("Scoping", func(t *testing.T) {
		const entry = `<p:IDPEntry ProviderID="urn:test:peer" Name="Example" Loc="../md"/>`
		const more = `<p:GetComplete>urn:test:more</p:GetComplete>`
		ro := ro
		ro.AllowScoping = true
		for _, tc := range []struct {
			list  string
			valid bool
		}{
			{entry + more, true}, {entry, true}, {entry + entry, false}, {more, false}, {more + entry, false}, {`<p:IDPEntry Name="no ProviderID"/>`, false}, {strings.Replace(entry, "../md", "%zz", 1), false},
		} {
			doc := sign(request + `><a:Issuer>` + sp + `</a:Issuer><p:Scoping ProxyCount="2"><p:IDPList>` + tc.list + `</p:IDPList><p:RequesterID>urn:test:origin</p:RequesterID></p:Scoping></p:AuthnRequest>`)
			got, err := protocol.VerifyAuthnRequest(t.Context(), doc, keys, ro)
			if !tc.valid {
				if err == nil || got != nil {
					t.Fatal(tc.list)
				}
				continue
			}
			if err != nil {
				t.Fatal(err)
			}
			sc := got.Scoping()
			if sc == nil || *sc.ProxyCount != 2 || sc.IDPList[0].Name != "Example" || sc.IDPList[0].Location != "../md" || sc.RequesterIDs[0] != "urn:test:origin" {
				t.Fatal(sc)
			}
			out, err := protocol.SignAuthnRequest(t.Context(), protocol.AuthnRequest{ID: "_req", Issuer: sp, Destination: sso, ACS: acs, IssueInstant: at, Scoping: sc}, signing)
			if err != nil {
				t.Fatal(err)
			}
			check(out, "")
		}
	})
	for _, suffix := range []string{"unspecified", "obtained", "prior", "current-implicit", "current-explicit", "unavailable", "inapplicable"} {
		consent := "urn:oasis:names:tc:SAML:2.0:consent:" + suffix
		attr := ` Consent="` + consent + `"`
		incoming := sign(request + attr + `><a:Issuer>` + sp + `</a:Issuer><p:NameIDPolicy AllowCreate=" 1 "/></p:AuthnRequest>`)
		verified, err := protocol.VerifyAuthnRequest(t.Context(), incoming, keys, ro)
		if err != nil || !verified.AllowCreateNameID() || string(verified.Consent()) != consent {
			t.Fatalf("signed request %s: %v", suffix, err)
		}
		outgoing, err := protocol.SignAuthnRequest(t.Context(), protocol.AuthnRequest{ID: "_req", Issuer: sp, Destination: sso, ACS: acs, IssueInstant: at, Consent: protocol.Consent(consent)}, signing)
		if err != nil {
			t.Fatal(err)
		}
		check(outgoing, consent)
		failure := sign(response + attr + `><a:Issuer>` + idp + `</a:Issuer><p:Status>` + code + message + detail + `</p:Status></p:Response>`)
		result, err := protocol.VerifyResponse(t.Context(), failure, keys, so)
		var remote *protocol.StatusError
		if result != nil || !errors.As(err, &remote) || string(remote.Consent) != consent || remote.Code != protocol.Responder || len(remote.Subcodes) != 1 || remote.Subcodes[0] != "urn:test:sub" || remote.Message != " Ω & text " || len(remote.Detail.Children()) != 2 {
			t.Fatalf("signed error %s: %v", suffix, err)
		}
		reply, err := protocol.SignStatusResponse(t.Context(), protocol.StatusResponse{MessageHeader: protocol.MessageHeader{ID: "_err", Issuer: idp, Destination: acs, IssueInstant: at, Consent: consent}, Kind: "Response", InResponseTo: "_req", Status: protocol.Status{Code: remote.Code, Subcodes: remote.Subcodes, Message: remote.Message, Detail: remote.Detail}}, signing)
		if err != nil {
			t.Fatal(err)
		}
		check(reply, consent)
	}
	for _, sub := range []string{"", protocol.NoAuthnContext, "urn:oasis:names:tc:SAML:2.0:status:ProxyCountExceeded"} {
		status := strings.Replace(code, "urn:test:sub", sub, 1)
		if sub == "" {
			status = strings.Replace(status, `<p:StatusCode Value=""/>`, "", 1)
		}
		verify := func(value string) error {
			doc := sign(response + `><a:Issuer>` + idp + `</a:Issuer><p:Status>` + value + `</p:Status></p:Response>`)
			_, err := protocol.VerifyResponse(t.Context(), doc, keys, so)
			return err
		}
		var remote *protocol.StatusError
		if err := verify(status); !errors.As(err, &remote) || remote.Code != protocol.Responder || (sub == "" && len(remote.Subcodes) != 0) || (sub != "" && (len(remote.Subcodes) != 1 || remote.Subcodes[0] != sub)) {
			t.Fatal(sub, err)
		}
		if sub != "" && !errors.Is(verify(strings.Replace(status, "Responder", "Requester", 1)), protocol.ErrProfile) {
			t.Fatal("wrong top-level status", sub)
		}
	}
	for _, bad := range []string{message, code + code, strings.Replace(code, "Responder", "Other", 1), strings.Replace(code, "urn:test:sub", "relative", 1), code + detail + message, code + message + message, code + detail + detail, code + `<p:StatusDetail>bad</p:StatusDetail>`, code + `<p:StatusMessage><x/></p:StatusMessage>`} {
		doc := sign(response + `><a:Issuer>` + idp + `</a:Issuer><p:Status>` + bad + `</p:Status></p:Response>`)
		if result, err := protocol.VerifyResponse(t.Context(), doc, keys, so); result != nil || !errors.Is(err, protocol.ErrProfile) {
			t.Fatalf("invalid status %s: %v", bad, err)
		}
	}
	for _, bad := range []string{` Consent=""`, ` Consent="relative"`, ` ForceAuthn="True"`, ` IsPassive="2"`} {
		doc := sign(request + bad + `><a:Issuer>` + sp + `</a:Issuer><p:NameIDPolicy/></p:AuthnRequest>`)
		if result, err := protocol.VerifyAuthnRequest(t.Context(), doc, keys, ro); result != nil || err == nil {
			t.Fatalf("invalid request %s: %v", bad, err)
		}
	}
}

func TestSAMLSignatureProfileJDK(t *testing.T) {
	selected(t, "portable")
	fixture := newInteropFixture(t)
	dir := t.TempDir()
	key := generateKey(t, dir, nameRSASHA256)
	keys := []crypto.PublicKey{key.cert.PublicKey}
	at := time.Now().UTC().Truncate(time.Second)
	const entity = "https://sp.test"
	const acs = entity + "/acs"
	const sso = "https://idp.test/login"
	meta, err := metadata.Build(t.Context(), metadata.EntityDescriptor{ID: "_meta", EntityID: entity, ValidUntil: at.Add(time.Hour), SP: &metadata.RoleDescriptor{Keys: []metadata.KeyDescriptor{{Use: "signing", CertificateDER: key.cert.Raw}}, Endpoints: map[string][]metadata.Endpoint{metadata.AssertionConsumerService: {{Binding: metadata.HTTPPost, Location: acs, Indexed: true}}}}}, at, metadata.Options{})
	if err != nil {
		t.Fatal(err)
	}
	signed, err := metadata.Sign(t.Context(), meta, key.signer, key.cert.Raw, key.method, at, metadata.Options{})
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := metadata.NewVerifier(metadata.Config{TrustedKeys: keys})
	if err != nil {
		t.Fatal(err)
	}
	req, err := protocol.SignAuthnRequest(t.Context(), protocol.AuthnRequest{ID: "_request", Issuer: entity, ACS: acs, Destination: sso, IssueInstant: at}, protocol.SigningKey{Key: key.signer, CertificateDER: key.cert.Raw})
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []*document.Document{signed, req} {
		raw := xmlBytes(t, d)
		for _, object := range []bool{false, true} {
			candidate := raw
			if object {
				candidate = bytes.Replace(raw, []byte("</ds:Signature>"), []byte(`<ds:Object/></ds:Signature>`), 1)
			}
			path := write(t, filepath.Join(dir, "envelope.xml"), candidate)
			if !bytes.Contains(java(t, fixture, "CoreOracle", "verify", key.public, path, "0"), []byte(`"core":true`)) {
				t.Fatal("ordinary XMLDSig validity")
			}
			if d == signed {
				_, err = verifier.Verify(t.Context(), candidate, at)
			} else {
				_, err = protocol.VerifyAuthnRequest(t.Context(), xmlDoc(t, candidate), keys, protocol.RequestOptions{Issuer: entity, Destination: sso, At: at, ACS: []metadata.Endpoint{{Binding: metadata.HTTPPost, Location: acs}}})
			}
			if (err != nil) != object {
				t.Fatal(d.Root().Name(), object, err)
			}
		}
	}
}
