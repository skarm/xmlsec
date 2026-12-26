package sp //nolint:testpackage // Checks the replay store through both authenticated confirmation choices.

import (
	"crypto"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/saml/internal/xmlsig"
	"github.com/skarm/xmlsec/saml/internal/xmlutil"
	"github.com/skarm/xmlsec/saml/protocol"
	"github.com/skarm/xmlsec/saml/replay"
	"github.com/skarm/xmlsec/xmldsig"
)

func TestUnsolicitedReplayCoversAlternateConfirmation(t *testing.T) {
	t.Parallel()

	const skew, age = 20 * time.Second, time.Minute
	at, ctx := testcert.Now(), t.Context()
	chain := testcert.New(t)
	key := protocol.SigningKey{Key: chain.LeafKey, CertificateDER: chain.Leaf.Raw}
	instant := at.Add(skew)
	opt := protocol.ResponseOptions{
		Issuer: idpEntityID, Audience: spEntityID, Destination: assertionConsumerURL, At: at,
		AllowUnsignedResponse: true, Limits: protocol.Limits{MaxMessageAge: age, ClockSkew: skew},
	}
	spec := protocol.Response{
		ID: "_envelope", Issuer: opt.Issuer, Audience: opt.Audience, Destination: opt.Destination, IssueInstant: instant, Limits: opt.Limits,
		Assertion: protocol.AssertionData{
			ID: "_assertion", NameID: "alice", NotBefore: instant, NotOnOrAfter: at.Add(4 * time.Minute),
			AuthnInstant: instant, AuthnContext: "urn:test:password",
		},
	}
	doc := signedResponseWithAlternateConfirmation(t, spec, key, at.Add(25*time.Second))
	keys := []crypto.PublicKey{chain.LeafKey.Public()}
	first, err := protocol.VerifyUnsolicitedResponse(ctx, doc, keys, opt)
	if err != nil {
		t.Fatal(err)
	}

	store, err := replay.NewMemoryStore(replay.Config{})
	if err != nil {
		t.Fatal(err)
	}

	service := &ServiceProvider{c: Config{EntityID: spEntityID, Replay: store, Limits: opt.Limits}}
	if err := service.consumeReplay(ctx, []*protocol.VerifiedAssertion{first}, opt.Issuer, at, "", time.Time{}); err != nil {
		t.Fatal(err)
	}

	opt.At = at.Add(age + skew + time.Second)
	second, err := protocol.VerifyUnsolicitedResponse(ctx, doc, keys, opt)
	if err != nil || !second.NotOnOrAfter().After(first.NotOnOrAfter()) {
		t.Fatalf("later verification did not select the longer confirmation: %v, %v", second, err)
	}

	if err := service.consumeReplay(ctx, []*protocol.VerifiedAssertion{second}, opt.Issuer, opt.At, "", time.Time{}); !errors.Is(err, replay.ErrReplay) {
		t.Fatalf("earlier replay guard expired before the last acceptance window: %v", err)
	}
}

func signedResponseWithAlternateConfirmation(t *testing.T, spec protocol.Response, key protocol.SigningKey, early time.Time) *document.Document {
	t.Helper()

	ctx := t.Context()
	doc, err := protocol.SignUnsolicitedResponse(ctx, spec, key)
	if err != nil {
		t.Fatal(err)
	}

	mutable, err := tree.Clone(ctx, doc)
	if err != nil {
		t.Fatal(err)
	}

	root := tree.Root(mutable)
	removeDirectSignature(root)

	assertion := root.Children[len(root.Children)-1]
	removeDirectSignature(assertion)

	subject := assertion.Children[1]
	longer := subject.Children[1]
	shorter := tree.ImportSubtree(longer)
	data := *longer.Children[0]
	data.Attrs = slices.Clone(data.Attrs)
	data.Parent = shorter
	shorter.Children = []*tree.Node{&data}

	for i := range data.Attrs {
		if data.Attrs[i].Name == (document.Name{Local: "NotOnOrAfter"}) {
			data.Attrs[i].Value = early.Format(time.RFC3339Nano)
		}
	}

	shorter.Parent = subject
	subject.Children = slices.Insert(subject.Children, 1, shorter)

	wire, err := mutable.XML(ctx)
	if err != nil {
		t.Fatal(err)
	}

	doc, err = document.Parse(ctx, wire, document.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}

	selected, err := xmlutil.Direct(doc.Root(), document.Name{Space: protocol.AssertionNamespace, Local: "Assertion"})
	if err != nil {
		t.Fatal(err)
	}

	doc, err = xmlsig.Sign(ctx, doc, selected, xmlsig.SigningKey{Key: key.Key, CertificateDER: key.CertificateDER, Method: xmldsig.ECDSASHA256}, true)
	if err != nil {
		t.Fatal(err)
	}

	return doc
}

func removeDirectSignature(parent *tree.Node) {
	parent.Children = slices.DeleteFunc(parent.Children, func(child *tree.Node) bool {
		return child.Name == (document.Name{Space: xmldsig.Namespace, Local: "Signature"})
	})
}
