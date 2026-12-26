//go:build interop

package interop_test

import (
	"crypto"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/skarm/xmlsec/saml/authority"
	"github.com/skarm/xmlsec/saml/binding"
	"github.com/skarm/xmlsec/saml/metadata"
	"github.com/skarm/xmlsec/saml/protocol"
	"github.com/skarm/xmlsec/saml/replay"
)

func TestOpenSAMLMappingHTTPS(t *testing.T) {
	selected(t, "opensaml")
	f := newInteropFixture(t)
	_ = openSAMLOracle(t, f)
	const requester, issuer, target = "https://requester.test/entity", "https://authority.test/entity", "https://target.test/entity"
	ctx := t.Context()
	sp := hokOracleKey(t, f, "requester", nameRSASHA256)
	idp := hokOracleKey(t, f, "authority", nameRSASHA256)
	rp := hokOracleKey(t, f, "target", nameRSASHA256)
	publisher := hokOracleKey(t, f, "publisher", nameRSASHA256)
	targetFile := filepath.Join(f.work, "target.xml")
	publish := func(entity string, signer testKey, use string, at time.Time) {
		t.Helper()
		// The first certificate is deliberately usable by the requester, but only for signing.
		role := &metadata.RoleDescriptor{Keys: []metadata.KeyDescriptor{{Use: "signing", CertificateDER: sp.cert.Raw}, {Use: use, CertificateDER: rp.cert.Raw}}, Endpoints: map[string][]metadata.Endpoint{
			metadata.AssertionConsumerService: {{Binding: metadata.HTTPPost, Location: target + "/acs", Indexed: true}},
		}}
		d, err := metadata.Build(ctx, metadata.EntityDescriptor{EntityID: entity, ValidUntil: at.Add(time.Hour), SP: role}, at, metadata.Options{})
		if err != nil {
			t.Fatal(err)
		}
		signed, err := metadata.Sign(ctx, d, signer.signer, signer.cert.Raw, signer.method, at, metadata.Options{})
		if err != nil {
			t.Fatal(err)
		}
		write(t, targetFile, xmlBytes(t, signed))
	}
	publish(target, publisher, "encryption", time.Now().UTC())
	origin, transport := startOpenSAMLServer(t, f, idp, sp, targetFile, publisher.certificate)
	store, err := replay.NewMemoryStore(replay.Config{})
	if err != nil {
		t.Fatal(err)
	}
	client := func(path string, trusted testKey) authority.Client {
		t.Helper()
		at := time.Now().UTC()
		role := &metadata.RoleDescriptor{Keys: []metadata.KeyDescriptor{{Use: "signing", CertificateDER: trusted.cert.Raw}}, Endpoints: map[string][]metadata.Endpoint{
			metadata.SingleSignOnService:  {{Binding: metadata.HTTPPost, Location: origin + "/sso"}},
			metadata.NameIDMappingService: {{Binding: metadata.SOAP, Location: origin + path}},
		}}
		d, err := metadata.Build(ctx, metadata.EntityDescriptor{EntityID: issuer, ValidUntil: at.Add(time.Hour), IDP: role}, at, metadata.Options{})
		if err != nil {
			t.Fatal(err)
		}
		partners, err := metadata.ParseTrusted(ctx, xmlBytes(t, d), at, metadata.Options{})
		if err != nil {
			t.Fatal(err)
		}
		return authority.Client{EntityID: requester, Peer: issuer, Role: metadata.IdentityProvider, Metadata: partners, Signing: protocol.SigningKey{Key: sp.signer}, Replay: store, SOAP: binding.SOAPClient{Client: transport}, Options: protocol.QueryResponseOptions{ExchangeOptions: protocol.ExchangeOptions{Destination: requester}}}
	}
	q := protocol.NameIDMappingRequest{NameID: protocol.NameIdentifier{Value: "alice"}, Policy: protocol.NameIDPolicy{Format: protocol.NameIDPersistent, SPNameQualifier: target, AllowCreate: true}}
	want := protocol.NameIdentifier{Value: "mapped-alice", Format: q.Policy.Format, SPNameQualifier: target}
	c := client("/map", idp)
	denied := func(c authority.Client, request protocol.NameIDMappingRequest) {
		t.Helper()
		if got, err := c.Map(ctx, request, time.Now().UTC()); got != nil || !errors.Is(err, binding.ErrBinding) || !strings.Contains(err.Error(), "HTTP status 403") {
			t.Fatalf("expected HTTP 403, got %v", err)
		}
	}
	wrong := c
	wrong.Signing.Key = rp.signer
	denied(wrong, q)
	if got, err := client("/map", rp).Map(ctx, q, time.Now().UTC()); got != nil || !errors.Is(err, protocol.ErrSignature) {
		t.Fatalf("unexpected authority key: %v", err)
	}
	bad := q
	bad.Policy.SPNameQualifier = requester
	failure, err := c.Map(ctx, bad, time.Now().UTC())
	if err != nil || failure.Identifier() != nil || failure.Status().Code != protocol.Requester || len(failure.Status().Subcodes) != 1 || failure.Status().Subcodes[0] != protocol.InvalidNameIDPolicy {
		t.Fatalf("signed policy refusal: %v", err)
	}
	publish(target, sp, "encryption", time.Now().UTC())
	denied(c, q)
	publish(requester, publisher, "encryption", time.Now().UTC())
	denied(c, q)
	publish(target, publisher, "encryption", time.Now().UTC().Add(-2*time.Hour))
	denied(c, q)
	publish(target, publisher, "signing", time.Now().UTC())
	denied(c, q)
	publish(target, publisher, "encryption", time.Now().UTC())
	once := q
	once.ID = "_map_once"
	name, err := c.Map(ctx, once, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	denied(c, once)
	if _, err := name.DecryptNameID(ctx, mappingDecryption(t, sp)); !errors.Is(err, protocol.ErrEncryption) {
		t.Fatalf("requester decryption: %v", err)
	}
	if got, err := name.DecryptNameID(ctx, mappingDecryption(t, rp)); err != nil || got != want {
		t.Fatalf("target mapping: %+v %v", got, err)
	}
	limited, err := client("/limited", idp).Map(ctx, q, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	checkLimitedMapping(t, limited, []crypto.PublicKey{idp.signer.Public()}, protocol.AssertionOptions{Issuer: issuer, Audience: target, At: limited.Header().IssueInstant}, sp, rp, want)
}
