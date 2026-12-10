package protocol_test

import (
	"crypto"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/saml/internal/xmlsig"
	"github.com/skarm/xmlsec/saml/internal/xmlutil"
	"github.com/skarm/xmlsec/saml/protocol"
	"github.com/skarm/xmlsec/xmldsig"
)

func TestUnsolicitedResponseCorrelation(t *testing.T) {
	t.Parallel()

	chain := testcert.New(t)
	key := protocol.SigningKey{Key: chain.LeafKey, CertificateDER: chain.Leaf.Raw}
	keys := []crypto.PublicKey{chain.LeafKey.Public()}
	spec := responseSpec()

	if result, err := protocol.SignUnsolicitedResponse(t.Context(), spec, key); result != nil || !errors.Is(err, protocol.ErrProfile) {
		t.Fatalf("unsolicited sign with request correlation = %v, %v", result, err)
	}

	spec.InResponseTo = ""
	if result, err := protocol.SignResponse(t.Context(), spec, key); result != nil || !errors.Is(err, protocol.ErrProfile) {
		t.Fatalf("solicited sign without request correlation = %v, %v", result, err)
	}

	doc, err := protocol.SignUnsolicitedResponse(t.Context(), spec, key)
	if err != nil {
		t.Fatal(err)
	}

	wire, err := doc.XML(t.Context())
	if err != nil || strings.Contains(string(wire), "InResponseTo") {
		t.Fatalf("unsolicited wire contains correlation: %v", err)
	}

	opt := options()
	if got, err := protocol.VerifyResponse(t.Context(), doc, keys, opt); got != nil || err == nil {
		t.Fatalf("solicited verification = %v, %v", got, err)
	}

	opt.ExpectedRequestID = ""
	got, err := protocol.VerifyUnsolicitedResponse(t.Context(), doc, keys, opt)
	if err != nil || got.NameID() != spec.Assertion.NameID || got.InResponseTo() != "" || !got.ResponseAuthenticated() {
		t.Fatalf("valid unsolicited response = %v, %v", got, err)
	}

	for _, tc := range []struct {
		name   string
		mutate func(*tree.Node)
	}{
		{"empty envelope correlation", func(root *tree.Node) { set(root, "InResponseTo", "") }},
		{"empty bearer correlation", func(root *tree.Node) { set(find(root, "SubjectConfirmationData"), "InResponseTo", "") }},
		{"nonempty alternate bearer correlation", func(root *tree.Node) {
			other := tree.ImportSubtree(find(root, "SubjectConfirmation"))
			set(find(other, "SubjectConfirmationData"), "InResponseTo", "_other")
			xmlutil.Add(find(root, "Subject"), other)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			signed := resign(t, doc, chain, tc.mutate)
			if result, err := protocol.VerifyUnsolicitedResponse(t.Context(), signed, keys, opt); result != nil || !errors.Is(err, protocol.ErrCorrelation) {
				t.Fatalf("correlated input = %v, %v", result, err)
			}
		})
	}
}

func TestUnsolicitedEncryptedAssertionRequiresEnvelopeIssuer(t *testing.T) {
	t.Parallel()

	const ns = ` xmlns:saml="` + protocol.AssertionNamespace + `" xmlns:samlp="` + protocol.ProtocolNamespace + `"`
	o := options()
	o.ExpectedRequestID, o.AllowUnsignedResponse = "", true
	raw := `<samlp:Response` + ns + ` ID="_response" Version="2.0" Destination="` + o.Destination +
		`" IssueInstant="` + o.At.Format(time.RFC3339Nano) + `"><samlp:Status><samlp:StatusCode Value="` +
		protocol.Success + `"/></samlp:Status><saml:EncryptedAssertion/></samlp:Response>`
	doc, err := document.Parse(t.Context(), []byte(raw), document.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}

	chain := testcert.New(t)
	if got, err := protocol.VerifyUnsolicitedResponse(t.Context(), doc, []crypto.PublicKey{chain.LeafKey.Public()}, o); got != nil || !errors.Is(err, protocol.ErrProfile) {
		t.Fatalf("issuerless encrypted assertion reached decryption: %v, %v", got, err)
	}
}

func TestUnsolicitedSignaturePolicies(t *testing.T) {
	t.Parallel()

	chain := testcert.New(t)
	key := protocol.SigningKey{Key: chain.LeafKey, CertificateDER: chain.Leaf.Raw}
	keys := []crypto.PublicKey{chain.LeafKey.Public()}
	spec, opt := responseSpec(), options()
	spec.InResponseTo, opt.ExpectedRequestID = "", ""
	ctx := t.Context()
	doc, err := protocol.SignUnsolicitedResponse(ctx, spec, key)
	if err != nil {
		t.Fatal(err)
	}

	assertionOnly, err := tree.Clone(ctx, removeSignatures(t, doc, false))
	if err != nil {
		t.Fatal(err)
	}

	root := tree.Root(assertionOnly)
	root.Children = root.Children[1:] // optional envelope issuer
	root.Attrs = slices.DeleteFunc(root.Attrs, func(a tree.Attribute) bool { return a.Name == (document.Name{Local: "Destination"}) })
	assertionOnlyXML, err := assertionOnly.XML(ctx)
	if err != nil {
		t.Fatal(err)
	}

	assertionOnly, err = document.Parse(ctx, assertionOnlyXML, document.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}

	withoutSignatures := removeSignatures(t, doc, true)
	responseOnly, err := xmlsig.Sign(ctx, withoutSignatures, withoutSignatures.Root(), xmlsig.SigningKey{
		Key: chain.LeafKey, CertificateDER: chain.Leaf.Raw, Method: xmldsig.ECDSASHA256,
	}, true)
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name              string
		doc               *document.Document
		unsignedResponse  bool
		unsignedAssertion bool
		wantAccepted      bool
	}{
		{"unsigned envelope explicitly allowed", assertionOnly, true, false, true},
		{"unsigned envelope disabled", assertionOnly, false, false, false},
		{"envelope covers unsigned assertion", responseOnly, false, true, true},
		{"unsigned assertion disabled", responseOnly, false, false, false},
		{"no authenticated assertion or envelope", withoutSignatures, true, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			verification := opt
			verification.AllowUnsignedResponse, verification.AllowUnsignedAssertion = tc.unsignedResponse, tc.unsignedAssertion
			result, err := protocol.VerifyUnsolicitedResponse(t.Context(), tc.doc, keys, verification)
			if (err == nil) != tc.wantAccepted || (result != nil) != tc.wantAccepted {
				t.Fatalf("verified = %v, %v; want acceptance %v", result, err, tc.wantAccepted)
			}
		})
	}
}
