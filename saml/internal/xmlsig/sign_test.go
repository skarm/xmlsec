package xmlsig_test

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"errors"
	"testing"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/saml/internal/xmlsig"
	"github.com/skarm/xmlsec/xmldsig"
)

// SAML Core 5.4.3-5.4.4 permits the standard Exclusive C14N PrefixList.
// OpenSAML uses this for QName-valued attribute content; all listed namespace
// bindings must stay within the signature's authenticated input.
func TestInclusiveNamespaceParameters(t *testing.T) {
	key := testcert.Key(t)
	d, err := document.Parse(t.Context(), []byte(`<Request xmlns:t="urn:original" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" ID="_prefix"><Value xsi:type="t:Custom">signed</Value></Request>`), document.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	signed, err := xmldsig.SignEnveloped(t.Context(), d, key, xmldsig.SignOptions{InclusivePrefixes: []string{"t", "#default"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = xmlsig.Verify(t.Context(), signed, signed.Root(), []crypto.PublicKey{key.Public()}, xmldsig.Policy{}); err != nil {
		t.Fatal(err)
	}
	raw, _ := signed.XML(t.Context())
	changed := bytes.ReplaceAll(raw, []byte("urn:original"), []byte("urn:changed"))
	mutant, err := document.Parse(t.Context(), changed, document.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	if _, err = xmlsig.Verify(t.Context(), mutant, mutant.Root(), []crypto.PublicKey{key.Public()}, xmldsig.Policy{}); err == nil {
		t.Fatal("changed QName namespace accepted")
	}
}

func TestSignCoversOnlySelectedTarget(t *testing.T) {
	key := testcert.Key(t)

	doc, err := document.Parse(t.Context(), []byte(`<Envelope><Request ID="_request"><Issuer>urn:issuer</Issuer><Value>signed</Value></Request><Other ID="_other"/></Envelope>`), document.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}

	target := doc.Root().Children()[0]

	signed, err := xmlsig.Sign(t.Context(), doc, target, xmlsig.SigningKey{Key: key, Method: xmldsig.ECDSASHA256}, false)
	if err != nil {
		t.Fatal(err)
	}

	if len(xmldsig.Signatures(doc)) != 0 {
		t.Fatal("original document mutated")
	}

	result, err := xmlsig.Verify(t.Context(), signed, signed.Root().Children()[0], []crypto.PublicKey{key.Public()}, xmldsig.Policy{})
	if err != nil {
		t.Fatal(err)
	}

	if !result.CoversElement(signed.Root().Children()[0]) || result.CoversElement(signed.Root()) {
		t.Fatal("signature target coverage expanded")
	}

	if _, err := xmlsig.Verify(t.Context(), signed, signed.Root().Children()[0], []crypto.PublicKey{testcert.Key(t).Public()}, xmldsig.Policy{}); err == nil {
		t.Fatal("untrusted key accepted")
	}
}

func TestCloneKeysAndPolicyOwnTheirInputs(t *testing.T) {
	key := testcert.Key(t)

	keys, err := xmlsig.CloneKeys([]crypto.PublicKey{key.Public()})
	if err != nil {
		t.Fatal(err)
	}

	cloned, ok := keys[0].(*ecdsa.PublicKey)
	if !ok || cloned == nil {
		t.Fatalf("unexpected key type %T", keys[0])
	}

	if cloned == &key.PublicKey || !cloned.Equal(key.Public()) {
		t.Fatal("key not copied")
	}

	policy := xmldsig.DefaultPolicy()
	clonedPolicy := xmlsig.ClonePolicy(policy)

	clonedPolicy.AllowedSignatureMethods[0] = "changed"
	if policy.AllowedSignatureMethods[0] == "changed" {
		t.Fatal("policy shares slice storage")
	}

	for _, input := range [][]crypto.PublicKey{nil, {nil}, make([]crypto.PublicKey, 17)} {
		if _, err := xmlsig.CloneKeys(input); !errors.Is(err, xmlsig.ErrSignature) {
			t.Fatalf("invalid key set: %v", err)
		}
	}
}

func TestSigningCertificateEncodingConsistency(t *testing.T) {
	chain := testcert.New(t)
	for _, test := range testcert.CertificateEncodings(t, chain) {
		t.Run(test.Name, func(t *testing.T) {
			doc, err := document.Parse(t.Context(), []byte(`<Request ID="_certificate"><Value>signed</Value></Request>`), document.DefaultLimits())
			if err != nil {
				t.Fatal(err)
			}
			signed, err := xmlsig.Sign(t.Context(), doc, doc.Root(), xmlsig.SigningKey{Key: chain.LeafKey, CertificateDER: test.DER, Method: xmldsig.ECDSASHA256}, false)
			if !test.Valid {
				if signed != nil || err == nil {
					t.Fatal("SAML signing accepted invalid certificate DER")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			result, err := xmlsig.Verify(t.Context(), signed, signed.Root(), []crypto.PublicKey{chain.LeafKey.Public()}, xmldsig.Policy{})
			if err != nil || result == nil || !result.CoversElement(signed.Root()) {
				t.Fatal("certificate syntax changed signing/trust contract", err)
			}
		})
	}
}

func TestSAMLSignatureObjectPolicy(t *testing.T) {
	t.Parallel()
	key := testcert.Key(t)
	keys := []crypto.PublicKey{key.Public()}
	for _, name := range []string{"EntityDescriptor", "AuthnRequest", "Response", "Assertion"} {
		doc, err := document.Parse(t.Context(), []byte("<"+name+` ID="_source"/>`), document.DefaultLimits())
		if err != nil {
			t.Fatal(err)
		}
		signed, err := xmlsig.Sign(t.Context(), doc, doc.Root(), xmlsig.SigningKey{Key: key, Method: xmldsig.ECDSASHA256}, false)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := xmlsig.Verify(t.Context(), signed, signed.Root(), keys, xmldsig.Policy{}); err != nil {
			t.Fatal(err)
		}
		raw, err := signed.XML(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		changed := bytes.Replace(raw, []byte("</ds:Signature>"), []byte(`<x:Object xmlns:x="http://www.w3.org/2000/09/xmldsig#"/></ds:Signature>`), 1)
		if bytes.Equal(raw, changed) {
			t.Fatal("missing signature")
		}
		other, err := document.Parse(t.Context(), changed, document.DefaultLimits())
		if err != nil {
			t.Fatal(err)
		}
		if got, err := xmlsig.Verify(t.Context(), other, other.Root(), keys, xmldsig.Policy{}); got != nil || !errors.Is(err, xmlsig.ErrSignature) {
			t.Fatal(name, err)
		}
	}
}
