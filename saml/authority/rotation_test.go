package authority //nolint:testpackage // Reuses the signed SOAP and role metadata fixtures.

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/saml/binding"
	"github.com/skarm/xmlsec/saml/metadata"
	"github.com/skarm/xmlsec/saml/protocol"
	"github.com/skarm/xmlsec/saml/replay"
)

type activePublication struct {
	atomic.Pointer[metadata.Snapshot]
}

func (p *activePublication) Lookup(ctx context.Context, id string, at time.Time) (*metadata.Entity, error) {
	return p.Load().Lookup(ctx, id, at)
}

func TestRotateAuthoritySigningKey(t *testing.T) {
	t.Parallel()
	ctx, at := t.Context(), testcert.Now()
	old, next, caller := testcert.New(t), testcert.New(t), testcert.New(t)
	const endpoint = "https://authority.test/soap"
	source := new(activePublication)
	publish := func(cert []byte, url string) {
		t.Helper()
		source.Store(authorityMetadata(t, at, cert, url, "https://authority.test/assertion"))
	}
	publish(old.Leaf.Raw, endpoint)
	started, resume := make(chan struct{}), make(chan struct{})
	cfg := Config{
		EntityID: issuer, Endpoint: endpoint, Metadata: source, Signing: protocol.SigningKey{Key: old.LeafKey, CertificateDER: old.Leaf.Raw},
		Replay: replayStore(t), Kinds: []protocol.QueryKind{protocol.AuthenticationQuery, protocol.AttributeQuery, protocol.AuthorizationQuery, protocol.AssertionRequest},
		Trust: func(context.Context, string, time.Time) ([]crypto.PublicKey, error) {
			return []crypto.PublicKey{caller.LeafKey.Public()}, nil
		},
		Query: func(ctx context.Context, _ *protocol.VerifiedQuery) ([]*document.Document, error) {
			close(started)
			select {
			case <-resume:
				return nil, nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		},
		Mapping: func(context.Context, *protocol.VerifiedNameIDMappingRequest) (*document.Document, error) {
			return nil, ErrDenied
		},
	}
	fixed, err := NewService(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err = fixed.RotateSigningKey(ctx, old.LeafKey, old.Leaf.Raw, at); !errors.Is(err, ErrDenied) {
		t.Fatal("no opt-in", err)
	}
	cfg.AllowSigningKeyRotation = true
	if _, err = NewService(cfg); !errors.Is(err, ErrDenied) {
		t.Fatal("missing assertion request role", err)
	}
	cfg.AssertionRequestRole = metadata.AttributeAuthority
	service, err := NewService(cfg)
	if err != nil {
		t.Fatal(err)
	}
	rotate := func() error { return service.RotateSigningKey(ctx, next.LeafKey, next.Leaf.Raw, at) }
	if err := rotate(); !errors.Is(err, ErrDenied) {
		t.Fatal("unpublished", err)
	}
	header := protocol.MessageHeader{ID: "_old", Issuer: requester, Destination: endpoint, IssueInstant: at}
	sub, err := protocol.NewSubject(ctx, protocol.NameIdentifier{Value: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	query := protocol.Query{MessageHeader: header, Kind: protocol.AuthenticationQuery, Subject: sub}
	signing := protocol.SigningKey{Key: caller.LeafKey}
	request, err := protocol.SignQuery(ctx, query, signing)
	if err != nil {
		t.Fatal(err)
	}
	type result struct {
		doc *document.Document
		err error
	}
	response := make(chan result, 1)
	go func() {
		doc, err := service.Respond(ctx, request, requester, at)
		response <- result{doc, err}
	}()
	select {
	case <-started:
	case r := <-response:
		t.Fatalf("backend skipped: %v", r.err)
	}
	publish(next.Leaf.Raw, endpoint+"/other")
	if err := rotate(); !errors.Is(err, ErrDenied) {
		t.Fatal("wrong endpoint", err)
	}
	publish(next.Leaf.Raw, endpoint)
	header.ID = "_new"
	mapping, err := protocol.SignNameIDMappingRequest(ctx, protocol.NameIDMappingRequest{MessageHeader: header, NameID: protocol.NameIdentifier{Value: "alice"}}, signing)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := service.Respond(ctx, mapping, requester, at); out != nil || !errors.Is(err, ErrDenied) {
		t.Fatal("retired key", err)
	}
	err = rotate()
	close(resume)
	initial := <-response
	if err != nil || initial.err != nil {
		t.Fatal("handover", err, initial.err)
	}
	opts := protocol.ExchangeOptions{Issuer: issuer, ExpectedRequestID: query.ID, At: at, Binding: metadata.SOAP}
	v, err := protocol.VerifyQueryResponse(ctx, rotationPayload(t, initial.doc), []crypto.PublicKey{old.LeafKey.Public()}, query, protocol.QueryResponseOptions{ExchangeOptions: opts})
	if err != nil || v.Status().Code != protocol.Success {
		t.Fatal("in-flight request", err)
	}
	if _, err := service.Respond(ctx, request, requester, at); !errors.Is(err, replay.ErrReplay) {
		t.Fatal("lost replay history", err)
	}
	out, err := service.Respond(ctx, mapping, requester, at)
	if err != nil {
		t.Fatal("refusal consumed replay ID", err)
	}
	opts.ExpectedRequestID = header.ID
	m, err := protocol.VerifyNameIDMappingResponse(ctx, rotationPayload(t, out), []crypto.PublicKey{next.LeafKey.Public()}, opts)
	if err != nil || m.Status().Code != protocol.Requester {
		t.Fatal("new key", err)
	}
}

func rotationPayload(t *testing.T, doc *document.Document) *document.Document {
	t.Helper()
	raw, err := doc.XML(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	message, err := binding.DecodeSOAP(t.Context(), raw, binding.SOAPOptions{})
	if err != nil {
		t.Fatal(err)
	}
	payload, err := message.Payload(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return payload
}

func TestAuthorityRotationRequiresEveryRole(t *testing.T) {
	t.Parallel()
	ctx, at := t.Context(), testcert.Now()
	old, next := testcert.New(t), testcert.New(t)
	const endpoint = "https://authority.test/soap"
	source := new(activePublication)
	cfg := Config{
		EntityID: issuer, Endpoint: endpoint, Metadata: source, AllowSigningKeyRotation: true,
		Signing: protocol.SigningKey{Key: old.LeafKey, CertificateDER: old.Leaf.Raw},
		Replay:  replayStore(t), Kinds: []protocol.QueryKind{protocol.AttributeQuery, protocol.AuthorizationQuery},
		Trust: func(context.Context, string, time.Time) ([]crypto.PublicKey, error) { return nil, ErrDenied },
		Query: func(context.Context, *protocol.VerifiedQuery) ([]*document.Document, error) { return nil, ErrDenied },
	}
	service, err := NewService(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, use := range []string{"encryption", "signing"} {
		descriptor := metadata.EntityDescriptor{
			EntityID: issuer, ValidUntil: at.Add(time.Hour),
			AttributeAuthority: &metadata.RoleDescriptor{
				Keys:      []metadata.KeyDescriptor{{Use: "signing", CertificateDER: next.Leaf.Raw}},
				Endpoints: map[string][]metadata.Endpoint{metadata.AttributeService: {{Binding: metadata.SOAP, Location: endpoint}}},
			},
			PDP: &metadata.RoleDescriptor{
				Keys:      []metadata.KeyDescriptor{{Use: "signing", CertificateDER: old.Leaf.Raw}, {Use: use, CertificateDER: next.Leaf.Raw}},
				Endpoints: map[string][]metadata.Endpoint{metadata.AuthzService: {{Binding: metadata.SOAP, Location: endpoint}}},
			},
		}
		doc, err := metadata.Build(ctx, descriptor, at, metadata.Options{})
		if err != nil {
			t.Fatal(err)
		}
		raw, err := doc.XML(ctx)
		if err != nil {
			t.Fatal(err)
		}
		snapshot, err := metadata.ParseTrusted(ctx, raw, at, metadata.Options{})
		if err != nil {
			t.Fatal(err)
		}
		source.Store(snapshot)
		err = service.RotateSigningKey(ctx, next.LeafKey, next.Leaf.Raw, at)
		if use == "encryption" {
			if !errors.Is(err, ErrDenied) || service.active.Load().Key != old.LeafKey {
				t.Fatal("accepted incomplete publication", err)
			}
		} else if err != nil || service.active.Load().Key != next.LeafKey {
			t.Fatal("complete publication", err)
		}
	}
}

func TestIndependentAssertionRotation(t *testing.T) {
	t.Parallel()
	ctx, at := t.Context(), testcert.Now()
	old, next, response, caller := testcert.New(t), testcert.New(t), testcert.New(t), testcert.New(t)
	const endpoint = "https://authority.test/soap"
	source := new(activePublication)
	publish := func(cert []byte) {
		source.Store(authorityMetadata(t, at, cert, endpoint, "https://authority.test/assertion"))
	}
	publish(old.Leaf.Raw)
	subject, err := protocol.NewSubject(ctx, protocol.NameIdentifier{Value: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	statement := parsed(t, `<saml:AttributeStatement xmlns:saml="`+protocol.AssertionNamespace+`"><saml:Attribute Name="role"><saml:AttributeValue>reader</saml:AttributeValue></saml:Attribute></saml:AttributeStatement>`)
	started, resume := make(chan struct{}), make(chan struct{})
	cfg := Config{
		EntityID: issuer, Endpoint: endpoint, Metadata: source, Signing: protocol.SigningKey{Key: response.LeafKey},
		Replay: replayStore(t), Kinds: []protocol.QueryKind{protocol.AttributeQuery},
		Trust: func(context.Context, string, time.Time) ([]crypto.PublicKey, error) {
			return []crypto.PublicKey{caller.LeafKey.Public()}, nil
		},
		QueryAssertions: func(ctx context.Context, q *protocol.VerifiedQuery) ([]protocol.AuthorityAssertion, error) {
			if q.Query().ID == "_old" {
				close(started)
				select {
				case <-resume:
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			}
			return []protocol.AuthorityAssertion{{ID: "_fact", Subject: subject, Statements: []*document.Document{statement}}}, nil
		},
	}
	if _, err := NewService(cfg); !errors.Is(err, ErrDenied) {
		t.Fatal("missing assertion key", err)
	}
	cfg.AssertionSigning = &protocol.SigningKey{Key: old.LeafKey, CertificateDER: old.Leaf.Raw}
	service, err := NewService(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cfg.AssertionSigning.Key = caller.LeafKey
	rotate := func() error { return service.RotateAssertionSigningKey(ctx, next.LeafKey, next.Leaf.Raw, at) }
	if err := rotate(); !errors.Is(err, ErrDenied) {
		t.Fatal("unpublished", err)
	}
	request := func(id string) (protocol.Query, *document.Document) {
		t.Helper()
		q := protocol.Query{Kind: protocol.AttributeQuery, ID: id, Issuer: requester, Destination: endpoint, IssueInstant: at, Subject: subject}
		d, err := protocol.SignQuery(ctx, q, protocol.SigningKey{Key: caller.LeafKey})
		if err != nil {
			t.Fatal(err)
		}
		return q, d
	}
	verify := func(q protocol.Query, d *document.Document, expected crypto.PublicKey) {
		t.Helper()
		opts := protocol.QueryResponseOptions{Issuer: issuer, ExpectedRequestID: q.ID, At: at, Binding: metadata.SOAP, Audience: requester, AssertionTrust: func(context.Context, string) ([]crypto.PublicKey, error) { return []crypto.PublicKey{expected}, nil }}
		v, err := protocol.VerifyQueryResponse(ctx, rotationPayload(t, d), []crypto.PublicKey{response.LeafKey.Public()}, q, opts)
		if err != nil || len(v.Assertions()) != 1 {
			t.Fatal(q.ID, err)
		}
	}
	q, d := request("_old")
	type result struct {
		doc *document.Document
		err error
	}
	done := make(chan result, 1)
	go func() { doc, err := service.Respond(ctx, d, requester, at); done <- result{doc, err} }()
	select {
	case <-started:
	case r := <-done:
		t.Fatal("backend skipped", r.err)
	}
	publish(next.Leaf.Raw)
	q2, d2 := request("_new")
	if out, err := service.Respond(ctx, d2, requester, at); out != nil || !errors.Is(err, ErrDenied) {
		t.Fatal("retired key", err)
	}
	err = rotate()
	close(resume)
	initial := <-done
	if err != nil || initial.err != nil {
		t.Fatal(err, initial.err)
	}
	verify(q, initial.doc, old.LeafKey.Public())
	out, err := service.Respond(ctx, d2, requester, at)
	if err != nil {
		t.Fatal(err)
	}
	verify(q2, out, next.LeafKey.Public())
}

func TestMappingDecryptionRotation(t *testing.T) {
	t.Parallel()
	ctx, at := t.Context(), testcert.Now()
	c := testcert.New(t)
	recipient, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	old, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := *c.Leaf
	template.KeyUsage = x509.KeyUsageKeyEncipherment
	cert := testcert.Issue(t, &template, c.Root, &recipient.PublicKey, c.RootKey)
	const endpoint = "https://authority.test/soap"
	source := new(activePublication)
	publish := func(url string) {
		source.Store(authorityMetadata(t, at, cert.Raw, url, "https://authority.test/assertion"))
	}
	publish(endpoint)
	calls := 0
	cfg := Config{
		EntityID: issuer, Endpoint: endpoint, Metadata: source, Signing: protocol.SigningKey{Key: c.LeafKey},
		Replay: replayStore(t), AllowDecryptionKeyRotation: true,
		Options: protocol.ExchangeOptions{Decryption: &protocol.DecryptionOptions{Keys: []crypto.Decrypter{old}}},
		Trust: func(context.Context, string, time.Time) ([]crypto.PublicKey, error) {
			return []crypto.PublicKey{c.TSAKey.Public()}, nil
		},
		Mapping: func(_ context.Context, r *protocol.VerifiedNameIDMappingRequest) (*document.Document, error) {
			calls++
			if r.Request().NameID.Value != "alice" {
				t.Fatal("wrong decrypted identifier")
			}
			return nil, ErrDenied
		},
	}
	service, err := NewService(cfg)
	if err != nil {
		t.Fatal(err)
	}
	d, err := protocol.SignNameIDMappingRequest(ctx, protocol.NameIDMappingRequest{ID: "_encrypted", Issuer: requester, Destination: endpoint, IssueInstant: at, NameID: protocol.NameIdentifier{Value: "alice"}, Encryption: &protocol.EncryptionOptions{Targets: protocol.EncryptNameID, Recipient: &recipient.PublicKey}}, protocol.SigningKey{Key: c.TSAKey})
	if err != nil {
		t.Fatal(err)
	}
	if out, err := service.Respond(ctx, d, requester, at); out != nil || !errors.Is(err, ErrDenied) || calls != 0 {
		t.Fatal("unpublished", err)
	}
	rotate := func() error { return service.RotateDecryptionKeys(ctx, []crypto.Decrypter{recipient}, at) }
	publish(endpoint + "/other")
	if err := rotate(); !errors.Is(err, ErrDenied) {
		t.Fatal("wrong endpoint", err)
	}
	publish(endpoint)
	if err := rotate(); err != nil {
		t.Fatal(err)
	}
	if out, err := service.Respond(ctx, d, requester, at); out == nil || err != nil || calls != 1 {
		t.Fatal("mapping", err, calls)
	}
}
