//go:build interop

package interop_test

import (
	"bytes"
	"crypto"
	"path/filepath"
	"testing"
	"time"

	"github.com/skarm/xmlsec/saml/metadata"
)

func TestMetadataAggregateJava(t *testing.T) {
	selected(t, "portable")
	f := newInteropFixture(t)
	compileJava(t, f)
	dir := filepath.Join(f.root, "tests", "interop", "testdata")
	command(t, f, true, nil, "javac", "-cp", f.work, "-d", f.work, filepath.Join(dir, "MetadataDetailsOracle.java"), filepath.Join(dir, "MetadataAggregateOracle.java"))
	signer, rollover := generateKey(t, t.TempDir(), nameRSASHA256), generateKey(t, t.TempDir(), nameRSASHA256)
	at := time.Now().UTC().Truncate(time.Second)
	keys := []metadata.KeyDescriptor{{Use: "signing", KeyValue: signer.signer.Public(), CertificateDER: signer.cert.Raw}, {Use: "signing", CertificateDER: rollover.cert.Raw}, {Use: "encryption", CertificateDER: signer.cert.Raw}}
	spec := metadata.EntityDescriptor{
		EntityID: "urn:example:both", ValidUntil: at.Add(time.Hour),
		IDP: &metadata.RoleDescriptor{AdditionalProtocols: []string{"urn:example:custom"}, WantAuthnRequestsSigned: true, Keys: keys, Endpoints: map[string][]metadata.Endpoint{metadata.SingleSignOnService: {{Binding: metadata.HTTPRedirect, Location: "https://idp.test/sso"}}}},
		SP:  &metadata.RoleDescriptor{AuthnRequestsSigned: true, WantAssertionsSigned: true, Keys: keys, Endpoints: map[string][]metadata.Endpoint{metadata.AssertionConsumerService: {{Binding: metadata.HTTPPost, Location: "https://sp.test/acs", Index: 65535, Default: true}, {Binding: metadata.HTTPPost, Location: "https://sp.test/alt", Index: 1}}}},
	}
	doc, err := metadata.Build(t.Context(), spec, at, metadata.Options{})
	if err != nil {
		t.Fatal(err)
	}
	raw := append([]byte(`<g:EntitiesDescriptor xmlns:g="`+metadata.Namespace+`" ID="_root" cacheDuration="PT30M"><g:EntitiesDescriptor cacheDuration="PT20M">`), xmlBytes(t, doc)...)
	affiliation, err := metadata.Build(t.Context(), metadata.EntityDescriptor{EntityID: "urn:affiliation", ValidUntil: at.Add(time.Hour), Affiliation: &metadata.AffiliationDescriptor{OwnerID: "urn:owner", Members: []string{spec.EntityID}, Keys: keys[:1]}}, at, metadata.Options{})
	if err != nil {
		t.Fatal(err)
	}
	raw = append(raw, xmlBytes(t, affiliation)...)
	raw = append(raw, `</g:EntitiesDescriptor></g:EntitiesDescriptor>`...)
	signed, err := metadata.Sign(t.Context(), xmlDoc(t, raw), signer.signer, signer.cert.Raw, signer.method, at, metadata.Options{})
	if err != nil {
		t.Fatal(err)
	}
	in := write(t, filepath.Join(f.work, "published.xml"), xmlBytes(t, signed))
	out := filepath.Join(f.work, "imported.xml")
	java(t, f, "MetadataAggregateOracle", in, out, signer.public, rollover.private, rollover.method, rollover.public)
	returned := read(t, out)
	verifier, err := metadata.NewVerifier(metadata.Config{TrustedKeys: []crypto.PublicKey{rollover.signer.Public()}})
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][]byte{read(t, in), bytes.Replace(returned, []byte("PT20M"), []byte("PT50M"), 1), bytes.Replace(returned, []byte("#_root"), []byte("#_entity"), 1)} {
		if _, err := verifier.Verify(t.Context(), bad, at); err == nil {
			t.Fatal("accepted incorrect signature or metadata trust")
		}
	}
	snapshot, err := verifier.Verify(t.Context(), returned, at)
	if err != nil {
		t.Fatal(err)
	}
	entity, err := snapshot.Find(spec.EntityID, at)
	if err != nil {
		t.Fatal(err)
	}
	if !snapshot.AuthenticatedSignature() || !snapshot.ExpiresAt().Equal(at.Add(30*time.Minute)) || !entity.ExpiresAt().Equal(at.Add(20*time.Minute)) {
		t.Fatal("aggregate expiry")
	}
	member, err := snapshot.Find("urn:affiliation", at)
	if err != nil {
		t.Fatal(err)
	}
	group, err := member.Affiliation(at)
	if err != nil || !group.Contains(group.OwnerID()) || !group.Contains(spec.EntityID) || len(group.EncryptionKeys()) != 0 || len(group.SigningKeys()) != 1 {
		t.Fatalf("membership: %v", err)
	}
	for _, kind := range []metadata.RoleType{metadata.ServiceProvider, metadata.IdentityProvider} {
		r, err := entity.Role(kind, at)
		if err != nil {
			t.Fatal(err)
		}
		if len(r.Certificates("signing")) != 1 || len(r.TLSKeys()) != 2 || len(r.SigningKeys()) != 2 || len(r.EncryptionKeys()) != 1 || !r.ExpiresAt().Equal(at.Add(10*time.Minute)) {
			t.Fatal("wrong role key selection or expiration")
		}
		if kind == metadata.ServiceProvider {
			ep, err := r.ACS(metadata.HTTPPost, nil)
			if err != nil || ep.Index != 65535 || !r.AuthnRequestsSigned() || !r.WantAssertionsSigned() {
				t.Fatal(ep, err)
			}
		} else if !r.WantAuthnRequestsSigned() || len(r.Protocols()) != 2 || r.Protocols()[0] != "urn:example:custom" {
			t.Fatal("missing signing flag")
		}
	}
}
