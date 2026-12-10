package protocol_test

import (
	"bytes"
	"context"
	"crypto"
	"errors"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/skarm/xmlsec/c14n"
	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/saml/protocol"
)

const (
	baseIDTypeNamespace  = "urn:test:account-schema"
	baseIDValueNamespace = "urn:test:account-values"
	baseIDConcrete       = "AccountKeyType"
	baseIDPrefix         = ` xmlns:account="` + baseIDTypeNamespace + `"`
	baseIDTypeAttribute  = ` xsi:type="account:` + baseIDConcrete + `"`
	baseIDValue          = `<value:Key>opaque-user-key</value:Key>`
	baseIDWire           = `<saml:BaseID xmlns:saml="` + protocol.AssertionNamespace + `" xmlns:xsi="` + lexicon.NamespaceXSI + `"` +
		baseIDPrefix + ` xmlns:value="` + baseIDValueNamespace + `"` + baseIDTypeAttribute +
		` NameQualifier="` + idp + `" SPNameQualifier="` + sp + `">` + baseIDValue + `</saml:BaseID>`
)

func parseBaseIDTest(t *testing.T, raw string) *document.Document {
	t.Helper()

	doc, err := document.Parse(t.Context(), []byte(raw), document.Limits{})
	if err != nil {
		t.Fatal(err)
	}

	return doc
}

func newBaseIDTestPolicy(t *testing.T, calls *atomic.Int32) *protocol.BaseIDPolicy {
	t.Helper()

	p, err := protocol.NewBaseIDPolicy([]protocol.BaseIDType{{
		Type: document.Name{Space: baseIDTypeNamespace, Local: baseIDConcrete}, AllowNameQualifier: true, AllowSPNameQualifier: true,
		Validate: func(_ context.Context, element document.Element) error {
			calls.Add(1)

			children := element.Children()
			if len(children) != 1 || children[0].Name() != (document.Name{Space: baseIDValueNamespace, Local: "Key"}) || len(children[0].Children()) != 0 || children[0].Text() != "opaque-user-key" {
				return errors.New("invalid account schema content")
			}

			return nil
		},
	}})
	if err != nil {
		t.Fatal(err)
	}

	return p
}

func baseIDSpec(t *testing.T, policy *protocol.BaseIDPolicy, raw string) protocol.Response {
	t.Helper()

	spec := responseSpec()
	spec.Assertion.NameID, spec.Assertion.NameIDFormat = "", ""
	spec.BaseIDs = policy
	spec.Assertion.BaseID = parseBaseIDTest(t, raw).Root()

	return spec
}

func TestWebSSOCustomBaseID(t *testing.T) {
	t.Parallel()

	var calls atomic.Int32

	policy := newBaseIDTestPolicy(t, &calls)
	chain := testcert.New(t)
	keys := []crypto.PublicKey{chain.LeafKey.Public()}
	config := options()
	config.BaseIDs = policy

	for _, algorithm := range []string{c14n.Exclusive, c14n.Canonical10} {
		t.Run(algorithm, func(t *testing.T) {
			t.Parallel()

			key := protocol.SigningKey{Key: chain.LeafKey, CertificateDER: chain.Leaf.Raw, Canonicalization: algorithm}
			doc, err := protocol.SignResponse(t.Context(), baseIDSpec(t, policy, baseIDWire), key)
			if err != nil {
				t.Fatal(err)
			}

			got, err := protocol.VerifyResponse(t.Context(), doc, keys, config)
			if err != nil {
				t.Fatal(err)
			}

			assertBaseIDResult(t, got)
			disabled := config
			disabled.BaseIDs = nil
			if got, err := protocol.VerifyResponse(t.Context(), doc, keys, disabled); got != nil || !errors.Is(err, protocol.ErrProfile) {
				t.Fatalf("default verify = %v, %v", got, err)
			}
		})
	}
}

func assertBaseIDResult(t *testing.T, got *protocol.VerifiedAssertion) {
	t.Helper()

	base := got.BaseID()
	if base == nil || base.Type() != (document.Name{Space: baseIDTypeNamespace, Local: baseIDConcrete}) || base.Element().Name() != (document.Name{Space: protocol.AssertionNamespace, Local: "BaseID"}) || got.NameID() != "" || got.NameIDFormat() != "" || got.Identifier() != (protocol.NameIdentifier{}) {
		t.Fatalf("typed identifier or NameID isolation lost: %v", got)
	}

	qualifier, present := base.Element().Attribute(document.Name{Local: "SPNameQualifier"})
	if !present || qualifier != sp {
		t.Fatalf("authenticated qualifier = %q, present %t", qualifier, present)
	}
}

func TestWebSSOBaseIDEncryptedIdentifier(t *testing.T) {
	t.Parallel()

	var calls atomic.Int32

	policy := newBaseIDTestPolicy(t, &calls)
	chain, recipient := testcert.New(t), encryptionKey(t)
	key := protocol.SigningKey{Key: chain.LeafKey, CertificateDER: chain.Leaf.Raw}
	for _, target := range []protocol.EncryptionTargets{protocol.EncryptNameID, protocol.EncryptAssertion, protocol.EncryptNameID | protocol.EncryptAssertion} {
		t.Run(strconv.Itoa(int(target)), func(t *testing.T) {
			t.Parallel()

			spec := baseIDSpec(t, policy, baseIDWire)
			spec.Encryption = &protocol.EncryptionOptions{Targets: target, Recipient: &recipient.PublicKey}
			doc, err := protocol.SignResponse(t.Context(), spec, key)
			if err != nil {
				t.Fatal(err)
			}

			raw, err := doc.XML(t.Context())
			if err != nil || bytes.Contains(raw, []byte("opaque-user-key")) {
				t.Fatalf("BaseID leaked: %v", err)
			}

			verification := options()
			verification.BaseIDs = policy
			verification.RequireEncryption = target
			verification.Decryption = &protocol.DecryptionOptions{Keys: []crypto.Decrypter{recipient}}
			got, err := protocol.VerifyResponse(t.Context(), doc, []crypto.PublicKey{chain.LeafKey.Public()}, verification)
			if err != nil || got.Encryption() != target {
				t.Fatalf("encrypted BaseID = %v, %v", got, err)
			}

			assertBaseIDResult(t, got)
		})
	}
}

func TestWebSSOBaseIDFailClosed(t *testing.T) {
	t.Parallel()

	var calls atomic.Int32

	policy := newBaseIDTestPolicy(t, &calls)
	chain := testcert.New(t)
	key := protocol.SigningKey{Key: chain.LeafKey, CertificateDER: chain.Leaf.Raw}
	for _, tc := range []struct{ name, raw string }{
		{"missing xsi:type", strings.Replace(baseIDWire, baseIDTypeAttribute, "", 1)},
		{"unbound type prefix", strings.Replace(baseIDWire, baseIDPrefix, "", 1)},
		{"abstract SAML type", strings.Replace(baseIDWire, "account:"+baseIDConcrete, "saml:BaseIDAbstractType", 1)},
		{"unregistered concrete type", strings.Replace(baseIDWire, baseIDConcrete, "UnknownType", 1)},
		{"other issuer", strings.Replace(baseIDWire, idp, "urn:other:issuer", 1)},
		{"other relying party", strings.Replace(baseIDWire, sp, "urn:other:audience", 1)},
		{"unproven XML comment", strings.Replace(baseIDWire, baseIDValue, `<!--extension-data-->`+baseIDValue, 1)},
		{"invalid registered schema contents", strings.Replace(baseIDWire, baseIDValue, `<value:Other/>`, 1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if got, err := protocol.SignResponse(t.Context(), baseIDSpec(t, policy, tc.raw), key); got != nil || !errors.Is(err, protocol.ErrProfile) {
				t.Fatalf("invalid BaseID issuance = %v, %v", got, err)
			}
		})
	}

	spec := baseIDSpec(t, policy, baseIDWire)
	spec.Assertion.NameID = "other"
	if doc, err := protocol.SignResponse(t.Context(), spec, key); doc != nil || !errors.Is(err, protocol.ErrProfile) {
		t.Fatalf("mixed identifiers = %v, %v", doc, err)
	}
}

func TestWebSSOBaseIDNeedsAuthenticatedNamespaceBindings(t *testing.T) {
	t.Parallel()

	var calls atomic.Int32

	policy := newBaseIDTestPolicy(t, &calls)
	chain := testcert.New(t)
	key := protocol.SigningKey{Key: chain.LeafKey, CertificateDER: chain.Leaf.Raw}
	signed, err := protocol.SignResponse(t.Context(), baseIDSpec(t, policy, baseIDWire), key)
	if err != nil {
		t.Fatal(err)
	}

	verification := options()
	verification.BaseIDs = policy
	keys := []crypto.PublicKey{chain.LeafKey.Public()}
	cases := []struct {
		name string
		doc  *document.Document
		keys []crypto.PublicKey
	}{
		{"unbound xsi:type namespace", resign(t, signed, chain, func(*tree.Node) {}), keys},
		{"untrusted key", signed, []crypto.PublicKey{chain.ResponderKey.Public()}},
	}

	before := calls.Load()
	for _, tc := range cases {
		if got, err := protocol.VerifyResponse(t.Context(), tc.doc, tc.keys, verification); got != nil || !errors.Is(err, protocol.ErrSignature) || calls.Load() != before {
			t.Fatalf("%s = result %v, err %v, callbacks %d", tc.name, got, err, calls.Load()-before)
		}
	}

	verification.AllowUnsignedResponse = true
	got, err := protocol.VerifyResponse(t.Context(), removeSignatures(t, signed, false), keys, verification)
	if err != nil {
		t.Fatal(err)
	}

	assertBaseIDResult(t, got)
}
