//go:build interop

package interop_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rsa"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/skarm/xmlsec/c14n"
	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/saml/metadata"
	"github.com/skarm/xmlsec/saml/protocol"
	"github.com/skarm/xmlsec/xmldsig"
	"github.com/skarm/xmlsec/xmlenc"
)

// xmlsec1 computes both signatures, session keys and ciphertext independently.
// Generated templates specify algorithms, never expected digest/cipher values.
func TestXMLSecEncryptedSAML(t *testing.T) {
	fixture := newInteropFixture(t)
	selected(t, "xmlsec")
	signer := generateKey(t, t.TempDir(), nameRSASHA256)
	recipient := generateKey(t, fixture.work, nameRSASHA256)
	at := time.Date(2026, 10, 8, 12, 0, 0, 0, time.UTC)
	spec := protocol.Response{
		ID: "_response", Issuer: "https://idp.example/entity", Audience: "https://sp.example/entity", Destination: "https://sp.example/acs", InResponseTo: "_request", IssueInstant: at,
		Assertion: protocol.AssertionData{ID: "_assertion", NameID: "alice", NotBefore: at.Add(-time.Minute), NotOnOrAfter: at.Add(time.Minute), AuthnInstant: at.Add(-time.Minute), AuthnContext: "urn:test:password", Attributes: []protocol.Attribute{{Name: "role", Values: []string{"reader"}}}},
	}
	key := protocol.SigningKey{Key: signer.signer}
	cases := make([]xmlenc.RSAOptions, 1, 7)
	cases[0].DataAlgorithm = xmlenc.AES128GCM
	for _, alg := range []string{xmlenc.AES128CBC, xmlenc.AES256CBC, xmlenc.TripleDESCBC} {
		cases = append(cases, xmlenc.RSAOptions{DataAlgorithm: alg, AllowLegacy: true, KeyTransportAlgorithm: xmlenc.RSA15}, xmlenc.RSAOptions{DataAlgorithm: alg, AllowLegacy: true, OAEP: &xmlenc.OAEPParameters{Algorithm: xmlenc.RSAOAEP10, Hash: crypto.SHA1, AllowLegacy: true}})
	}
	for _, data := range cases {
		verification := xmldsig.Policy{}
		if data.AllowLegacy {
			verification = xmldsig.LegacyVerificationPolicy()
			key.Policy = verification
			key.Policy.AllowLegacySigning = true
			key.SignatureMethod, key.DigestMethod, key.Canonicalization = xmldsig.RSASHA1, xmldsig.SHA1, c14n.Canonical10
		}
		for targets := protocol.EncryptionTargets(1); targets < 8; targets++ {
			transport := data.KeyTransportAlgorithm
			if data.OAEP != nil {
				transport = data.OAEP.Algorithm
			}
			t.Run(fmt.Sprintf("%s/%s/%d", data.DataAlgorithm, transport, targets), func(t *testing.T) {
				spec.Encryption = &protocol.EncryptionOptions{Targets: targets, Recipient: recipient.signer.Public().(*rsa.PublicKey), Data: data}
				ours, err := protocol.SignResponse(t.Context(), spec, key)
				if err != nil {
					t.Fatal(err)
				}
				// Native verification authenticates the original ciphertext.
				ourPath := write(t, filepath.Join(fixture.work, "saml-go.xml"), xmlBytes(t, ours))
				native(t, fixture, true, nameVerify, flagPublicKeyPEM, signer.public, flagIDAttrID, "Response", "--node-xpath", "(/*/*[local-name()='Signature'])[1]", ourPath)
				for i, encrypted := range nodes(tree.Root(ours), enc, nameEncryptedData) {
					output := filepath.Join(t.TempDir(), "saml-decrypted.xml")
					selection := fmt.Sprintf("(//*[local-name()='EncryptedData'])[%d]", i+1)
					native(t, fixture, true, "decrypt", "--privkey-pem", recipient.private, "--node-xpath", selection, flagNativeOutput, output, ourPath)
					plain := xmlDoc(t, read(t, output))
					if encrypted.Parent.Name.Local == "EncryptedAssertion" {
						native(t, fixture, true, nameVerify, flagPublicKeyPEM, signer.public, flagIDAttrID, "Assertion", "--node-xpath", "(//*[local-name()='Assertion']/*[local-name()='Signature'])[1]", output)
					} else {
						checkNativeSAMLField(t, ours, plain, encrypted.Parent, spec.Assertion)
					}
				}
				spec.Encryption = nil
				base, err := protocol.SignResponse(t.Context(), spec, key)
				if err != nil {
					t.Fatal(err)
				}
				// Native encryption of inner fields precedes native assertion
				// signing. Assertion encryption follows it; the envelope is last.
				for _, target := range []struct {
					flag          protocol.EncryptionTargets
					name, wrapper string
				}{{protocol.EncryptNameID, "NameID", "EncryptedID"}, {protocol.EncryptAttributes, "Attribute", "EncryptedAttribute"}} {
					if targets&target.flag != 0 {
						base = encryptNativeSAML(t, fixture, base, target.name, target.wrapper, recipient, data)
					}
				}
				path := write(t, filepath.Join(fixture.work, "saml-native-inner-template.xml"), xmlBytes(t, base))
				signed := filepath.Join(fixture.work, "saml-native-inner.xml")
				native(t, fixture, true, nameSign, "--privkey-pem", signer.private, flagIDAttrID, "Assertion", "--node-xpath", "(//*[local-name()='Assertion']/*[local-name()='Signature'])[1]", flagNativeOutput, signed, path)
				base = xmlDoc(t, read(t, signed))
				if targets&protocol.EncryptAssertion != 0 {
					base = encryptNativeSAML(t, fixture, base, "Assertion", "EncryptedAssertion", recipient, data)
				}
				if targets == protocol.EncryptAssertion && !data.AllowLegacy {
					base = moveSAMLKey(t, base)
				}
				path = write(t, filepath.Join(fixture.work, "saml-native-outer-template.xml"), xmlBytes(t, base))
				native(t, fixture, true, nameSign, "--privkey-pem", signer.private, flagIDAttrID, "Response", "--node-xpath", "(/*/*[local-name()='Signature'])[1]", flagNativeOutput, signed, path)
				base = xmlDoc(t, read(t, signed))
				result, err := protocol.VerifyResponse(t.Context(), base, []crypto.PublicKey{signer.signer.Public()}, protocol.ResponseOptions{Issuer: spec.Issuer, Audience: spec.Audience, Destination: spec.Destination, ExpectedRequestID: spec.InResponseTo, At: at, Policy: verification, Decryption: &protocol.DecryptionOptions{Keys: []crypto.Decrypter{recipient.signer.(*rsa.PrivateKey)}, Data: data}, RequireEncryption: targets})
				if err != nil || result == nil || result.NameID() != "alice" || result.Attributes()[0].Values[0] != "reader" || result.Encryption() != targets {
					t.Fatalf("independent encrypted SAML: %v", err)
				}
			})
		}
	}
}

func checkNativeSAMLField(t *testing.T, encrypted, plain *document.Document, wrapper *tree.Node, expected protocol.AssertionData) {
	t.Helper()

	// xmlsec1 replaces the selected EncryptedData in place, retaining its
	// SAML wrapper and any other independently encrypted or clear fields.
	children := tree.Children(plain)
	var restoredWrapper *tree.Node
	for _, position := range nodePath(wrapper, encrypted) {
		if position < 1 || position > len(children) {
			t.Fatalf("native decryption lost the selected %v wrapper", wrapper.Name)
		}
		restoredWrapper = children[position-1]
		children = restoredWrapper.Children
	}
	if restoredWrapper == nil || restoredWrapper.Name != wrapper.Name || wrapper.Name.Space != protocol.AssertionNamespace {
		t.Fatalf("native decryption changed the selected %v wrapper", wrapper.Name)
	}
	fields := tree.Wrap(plain, restoredWrapper).Children()
	if len(fields) != 1 {
		t.Fatalf("native decryption returned %d field elements inside %v, want one", len(fields), wrapper.Name)
	}

	field := fields[0]
	switch wrapper.Name.Local {
	case "EncryptedID":
		if field.Name() != (document.Name{Space: protocol.AssertionNamespace, Local: "NameID"}) || field.Text() != expected.NameID {
			t.Fatalf("native decryption restored %v with text %q, want NameID %q", field.Name(), field.Text(), expected.NameID)
		}
	case "EncryptedAttribute":
		want := expected.Attributes[0]
		name, _ := field.Attribute(document.Name{Local: "Name"})
		values := field.Children()
		if field.Name() != (document.Name{Space: protocol.AssertionNamespace, Local: "Attribute"}) || name != want.Name || len(values) != len(want.Values) {
			t.Fatalf("native decryption restored %v with Name %q and %d values, want Attribute %q with %d values", field.Name(), name, len(values), want.Name, len(want.Values))
		}
		for i, value := range values {
			if value.Name() != (document.Name{Space: protocol.AssertionNamespace, Local: "AttributeValue"}) || value.Text() != want.Values[i] {
				t.Fatalf("native decryption restored value %d as %v with text %q, want AttributeValue %q", i, value.Name(), value.Text(), want.Values[i])
			}
		}
	default:
		t.Fatalf("unexpected encrypted SAML field wrapper %v", wrapper.Name)
	}
}

func encryptNativeSAML(t *testing.T, fixture *interopFixture, d *document.Document, local, wrapper string, recipient testKey, options xmlenc.RSAOptions) *document.Document {
	t.Helper()
	for {
		candidates := nodes(tree.Root(d), protocol.AssertionNamespace, local)
		if len(candidates) == 0 {
			break
		}
		selected := candidates[0]
		plain := tree.FromNodes([]*tree.Node{tree.ExtractSubtree(selected)}, document.DefaultLimits())
		pattern, err := xmlenc.EncryptDocument(t.Context(), plain, recipient.signer.Public().(*rsa.PublicKey), options)
		if err != nil {
			t.Fatal(err)
		}
		input := write(t, filepath.Join(fixture.work, "saml-native-plaintext.xml"), xmlBytes(t, plain))
		raw := clearCipherValues(t, xmlBytes(t, pattern))
		// xmlsec1 1.3.13 requires explicit key selection for nested key
		// transport. Remove only the test key locator before signing the
		// strict SAML ciphertext. Neither CipherValue is changed.
		hint := []byte(`<ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:KeyName>recipient</ds:KeyName></ds:KeyInfo>`)
		pos := bytes.Index(raw, []byte("<xenc:CipherData"))
		if pos < 0 {
			t.Fatal("missing transport CipherData")
		}
		template := write(t, filepath.Join(fixture.work, "saml-native-encryption-template.xml"), bytes.Join([][]byte{raw[:pos], hint, raw[pos:]}, nil))
		output := filepath.Join(fixture.work, "saml-native-encrypted.xml")
		sessionKey := "aes-128"
		switch options.DataAlgorithm {
		case xmlenc.TripleDESCBC:
			sessionKey = "des-192"
		case xmlenc.AES256CBC:
			sessionKey = "aes-256"
		}
		native(t, fixture, true, "encrypt", flagPublicKeyPEM+":recipient", recipient.public, "--session-key", sessionKey, "--xml-data", input, flagNativeOutput, output, template)
		result := read(t, output)
		if bytes.Count(result, hint) != 1 {
			t.Fatal("unexpected recipient locator")
		}
		encrypted := xmlDoc(t, bytes.Replace(result, hint, nil, 1))
		container := *selected
		container.Name.Local = wrapper
		container.Attrs, container.Children = nil, nil
		container.Children = []*tree.Node{tree.ImportSubtree(tree.Root(encrypted))}
		draft, err := tree.ReplaceDraft(t.Context(), d, selected, &container)
		if err != nil {
			t.Fatal(err)
		}
		d = xmlDoc(t, xmlBytes(t, draft))
	}
	return d
}

func TestXMLSecSAMLSharedSecret(t *testing.T) {
	selected(t, "xmlsec")
	f := newInteropFixture(t)
	raw := bytes.Repeat([]byte{0x47}, 32)
	secret, err := protocol.NewSharedSecret(raw)
	if err != nil {
		t.Fatal(err)
	}
	path := write(t, filepath.Join(f.work, "shared.key"), raw)
	at := time.Now().UTC().Truncate(time.Second)
	req := protocol.AuthnRequest{ID: "_mac", Issuer: "https://sp.test/entity", Destination: "https://idp.test/sso", ACS: "https://sp.test/acs", IssueInstant: at}
	k := protocol.SigningKey{Secret: &secret, SignatureMethod: xmldsig.HMACSHA1, DigestMethod: xmldsig.SHA1, Canonicalization: c14n.Canonical10, Policy: xmldsig.LegacyHMACPolicy()}
	doc, err := protocol.SignAuthnRequest(t.Context(), req, k)
	if err != nil {
		t.Fatal(err)
	}
	in := write(t, filepath.Join(f.work, "mac.xml"), xmlBytes(t, doc))
	out := filepath.Join(f.work, "signed.xml")
	native(t, f, true, nameVerify, "--hmac-key", path, flagIDAttrID, "AuthnRequest", in)
	native(t, f, true, nameSign, "--hmac-key", path, flagIDAttrID, "AuthnRequest", flagNativeOutput, out, in)
	opts := protocol.RequestOptions{Issuer: req.Issuer, At: at, Destination: req.Destination, ACS: []metadata.Endpoint{{Location: req.ACS, Binding: metadata.HTTPPost}}}
	peer := xmlDoc(t, read(t, out))
	keys := []crypto.PublicKey{secret}
	if _, err := protocol.VerifyAuthnRequest(t.Context(), peer, keys, opts); err == nil {
		t.Fatal("default policy allowed HMAC-SHA1")
	}
	opts.Policy = k.Policy
	if _, err := protocol.VerifyAuthnRequest(t.Context(), peer, keys, opts); err != nil {
		t.Fatal(err)
	}
}

// A limited-use mapped identifier and an informational assertion may carry
// identical signed content. Neither one establishes the Web SSO principal.
func TestXMLSecSAMLNestedAssertions(t *testing.T) {
	selected(t, "xmlsec")
	f := newInteropFixture(t)
	issuer := generateKey(t, t.TempDir(), nameRSASHA256)
	peer := generateKey(t, t.TempDir(), nameRSASHA256)
	recipient := generateKey(t, t.TempDir(), nameRSASHA256)
	const idp = "https://authority.test/entity"
	const sp = "https://target.test/entity"
	const destination = "https://target.test/acs"
	at := time.Now().UTC().Truncate(time.Second)
	end := at.Add(time.Minute)
	subject, err := protocol.NewSubject(t.Context(), protocol.NameIdentifier{Value: "mapped-only", Format: protocol.NameIDPersistent})
	if err != nil {
		t.Fatal(err)
	}
	conditions := xmlDoc(t, []byte(`<a:Conditions xmlns:a="`+protocol.AssertionNamespace+`" NotOnOrAfter="`+end.Format(time.RFC3339)+`"><a:AudienceRestriction><a:Audience>`+sp+`</a:Audience></a:AudienceRestriction></a:Conditions>`))
	signed, err := protocol.SignAuthorityAssertion(t.Context(), protocol.AuthorityAssertion{ID: "_limited", Issuer: idp, IssueInstant: at, Subject: subject, Conditions: conditions}, protocol.SigningKey{Key: issuer.signer})
	if err != nil {
		t.Fatal(err)
	}
	keys := []crypto.PublicKey{issuer.cert.PublicKey}
	opts := protocol.AssertionOptions{Issuer: idp, Audience: sp, At: at, Decryption: &protocol.DecryptionOptions{Keys: []crypto.Decrypter{recipient.signer.(*rsa.PrivateKey)}}}
	a, err := protocol.VerifyAuthorityAssertion(t.Context(), signed, keys, opts)
	if err != nil {
		t.Fatal(err)
	}
	encOpts := &protocol.EncryptionOptions{Targets: protocol.EncryptNameID, Recipient: recipient.cert.PublicKey.(*rsa.PublicKey)}
	mapped, err := protocol.EncryptMappedAssertion(t.Context(), a, encOpts)
	if err != nil {
		t.Fatal(err)
	}
	verifyInner := func(d *document.Document) {
		path := write(t, filepath.Join(f.work, "limited.xml"), xmlBytes(t, d))
		out := filepath.Join(f.work, "unwrapped.xml")
		native(t, f, true, "decrypt", "--privkey-pem", recipient.private, flagNativeOutput, out, path)
		native(t, f, true, nameVerify, flagPublicKeyPEM, issuer.public, flagIDAttrID, "Assertion", out)
		plain := xmlDoc(t, read(t, out))
		ids := nodes(tree.Root(plain), protocol.AssertionNamespace, "NameID")
		if len(ids) != 1 || !bytes.Contains(read(t, out), []byte(">mapped-only<")) {
			t.Fatal("unexpected nested subject")
		}
	}
	verifyInner(mapped)
	if _, err := protocol.DecryptMappedAssertion(t.Context(), mapped, keys, opts); err != nil {
		t.Fatal(err)
	}
	wrong := opts
	wrong.Audience = "https://other.test/entity"
	if _, err := protocol.DecryptMappedAssertion(t.Context(), mapped, keys, wrong); err == nil {
		t.Fatal("wrong mapping audience")
	}
	encOpts.Targets = protocol.EncryptAssertion
	encrypted, err := protocol.EncryptAuthorityAssertion(t.Context(), a, encOpts)
	if err != nil {
		t.Fatal(err)
	}
	verifyInner(encrypted)
	for _, inner := range []*document.Document{signed, encrypted} {
		advice := xmlDoc(t, []byte(`<saml:Advice xmlns:saml="`+protocol.AssertionNamespace+`">`+string(xmlBytes(t, inner))+`</saml:Advice>`))
		spec := protocol.Response{ID: "_response", Issuer: "https://web.test/entity", Destination: destination, Audience: sp, InResponseTo: "_req", IssueInstant: at, Assertion: protocol.AssertionData{ID: "_login", NameID: "login", AuthnInstant: at, AuthnContext: "urn:test:password", NotBefore: at, NotOnOrAfter: end, Advice: advice}}
		signing := protocol.SigningKey{Key: peer.signer}
		if inner == signed {
			if _, err := protocol.SignResponse(t.Context(), spec, signing); err == nil {
				t.Fatal("unconfigured secondary signature")
			}
		}
		signing.PreserveKeys = func(_ context.Context, e document.Element) ([]crypto.PublicKey, error) {
			if id, _ := e.Attribute(document.Name{Local: "ID"}); id == "_limited" {
				return keys, nil
			}
			return []crypto.PublicKey{peer.cert.PublicKey}, nil
		}
		d, err := protocol.SignResponse(t.Context(), spec, signing)
		if err != nil {
			t.Fatal(err)
		}
		path := write(t, filepath.Join(f.work, "advice.xml"), xmlBytes(t, d))
		native(t, f, true, nameVerify, flagPublicKeyPEM, peer.public, flagIDAttrID, "Response", "--node-xpath", "/*/*[local-name()='Signature']", path)
		webOpts := protocol.ResponseOptions{Issuer: spec.Issuer, Audience: sp, Destination: destination, ExpectedRequestID: "_req", At: at}
		webKeys := []crypto.PublicKey{peer.cert.PublicKey}
		if inner == signed {
			if _, err := protocol.VerifyResponse(t.Context(), d, webKeys, webOpts); err == nil {
				t.Fatal("unconfigured advice signature")
			}
			webOpts.AdviceKeys = func(context.Context, document.Element) ([]crypto.PublicKey, error) { return webKeys, nil }
			if _, err := protocol.VerifyResponse(t.Context(), d, webKeys, webOpts); err == nil {
				t.Fatal("wrong advice key")
			}
		}
		webOpts.AdviceKeys = signing.PreserveKeys
		v, err := protocol.VerifyResponse(t.Context(), d, webKeys, webOpts)
		if err != nil || v.NameID() != "login" || len(v.Advice().Children()) != 1 || v.Advice().Children()[0].Name() != inner.Root().Name() {
			t.Fatal("advice changed login", err)
		}
	}
}

// Exercise E43's alternative placement before xmlsec1 signs the envelope.
// The encrypted data and wrapped key bytes both come from xmlsec1.
func moveSAMLKey(t *testing.T, d *document.Document) *document.Document {
	t.Helper()
	draft, err := tree.Clone(t.Context(), d)
	if err != nil {
		t.Fatal(err)
	}
	keys := nodes(tree.Root(draft), enc, "EncryptedKey")
	if len(keys) != 1 {
		t.Fatal("expected one transported key")
	}
	key := keys[0]
	info := key.Parent
	data := info.Parent
	wrapper := data.Parent
	if info.Name.Local != "KeyInfo" || data.Name.Local != "EncryptedData" || wrapper.Name.Local != "EncryptedAssertion" {
		t.Fatal("unexpected wrapped key location")
	}
	sibling := tree.ExtractSubtree(key)
	for i, c := range data.Children {
		if c == info {
			data.Children = append(data.Children[:i], data.Children[i+1:]...)
			sibling.Parent = wrapper
			wrapper.Children = append(wrapper.Children, sibling)
			return xmlDoc(t, xmlBytes(t, draft))
		}
	}
	t.Fatal("missing KeyInfo")
	return nil
}

func TestXMLSecRequestedName(t *testing.T) {
	selected(t, "xmlsec")
	f := newInteropFixture(t)
	signer, recipient := generateKey(t, t.TempDir(), nameRSASHA256), generateKey(t, f.work, nameRSASHA256)
	name := protocol.NameIdentifier{Value: "secret-requested-name", Format: protocol.NameIDPersistent}
	subject, err := protocol.NewSubject(t.Context(), name)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC().Truncate(time.Second)
	data := xmlenc.RSAOptions{DataAlgorithm: xmlenc.AES128GCM}
	key := protocol.SigningKey{Key: signer.signer}
	spec := protocol.AuthnRequest{ID: "_authn", Issuer: "https://sp.test", Destination: "https://idp.test/sso", ACS: "https://sp.test/acs", IssueInstant: at, Subject: subject}
	plain, err := protocol.SignAuthnRequest(t.Context(), spec, key)
	if err != nil {
		t.Fatal(err)
	}
	encrypted := encryptNativeSAML(t, f, plain, "NameID", "EncryptedID", recipient, data)
	input := write(t, filepath.Join(f.work, "request.xml"), xmlBytes(t, encrypted))
	output := filepath.Join(f.work, "result.xml")
	native(t, f, true, nameSign, "--privkey-pem", signer.private, flagIDAttrID, "AuthnRequest", flagNativeOutput, output, input)
	options := protocol.RequestOptions{Issuer: spec.Issuer, Destination: spec.Destination, At: at, AllowSubject: true, ACS: []metadata.Endpoint{{Binding: metadata.HTTPPost, Location: spec.ACS}}, SubjectDecryption: &protocol.DecryptionOptions{Keys: []crypto.Decrypter{recipient.signer.(crypto.Decrypter)}, Data: data}}
	got, err := protocol.VerifyAuthnRequest(t.Context(), xmlDoc(t, read(t, output)), []crypto.PublicKey{signer.signer.Public()}, options)
	if err != nil || !got.MatchesSubject(name) {
		t.Fatal("native subject", err)
	}
	spec.SubjectEncryption = &protocol.EncryptionOptions{Targets: protocol.EncryptNameID, Recipient: recipient.signer.Public().(*rsa.PublicKey), Data: data}
	ours, err := protocol.SignAuthnRequest(t.Context(), spec, key)
	if err != nil {
		t.Fatal(err)
	}
	input = write(t, filepath.Join(f.work, "ours.xml"), xmlBytes(t, ours))
	native(t, f, true, nameVerify, flagPublicKeyPEM, signer.public, flagIDAttrID, "AuthnRequest", input)
	native(t, f, true, "decrypt", "--privkey-pem", recipient.private, flagNativeOutput, output, input)
	if !bytes.Contains(read(t, output), []byte(">"+name.Value+"<")) {
		t.Fatal("unexpected decrypted subject")
	}
}
