package metadata_test

import (
	"errors"
	"testing"
	"time"

	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/saml/metadata"
)

func TestAffiliationMetadata(t *testing.T) {
	c := testcert.New(t)
	at := testcert.Now()
	spec := metadata.EntityDescriptor{EntityID: "urn:test:group", ValidUntil: at.Add(time.Hour), CacheDuration: time.Minute, Affiliation: &metadata.AffiliationDescriptor{OwnerID: "urn:test:owner", Members: []string{"urn:member:one", "urn:member:two"}, Keys: []metadata.KeyDescriptor{{Use: "encryption", KeyValue: c.Leaf.PublicKey}}, ValidUntil: at.Add(30 * time.Minute)}}
	d, err := metadata.Build(t.Context(), spec, at, metadata.Options{})
	if err != nil {
		t.Fatal(err)
	}
	wire, err := d.XML(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := metadata.ParseTrusted(t.Context(), wire, at, metadata.Options{})
	if err != nil {
		t.Fatal(err)
	}
	e, err := snapshot.Find(spec.EntityID, at)
	if err != nil {
		t.Fatal(err)
	}
	a, err := e.Affiliation(at)
	if err != nil {
		t.Fatal(err)
	}
	if a.Contains(a.OwnerID()) || a.OwnerID() != spec.Affiliation.OwnerID || len(a.SigningKeys()) != 0 || len(a.EncryptionKeys()) != 1 || !a.ExpiresAt().Equal(at.Add(time.Minute)) {
		t.Fatal("affiliation policy")
	}
	a.Members()[0] = "changed"
	if !a.Contains(spec.Affiliation.Members[0]) {
		t.Fatal("mutable membership")
	}
	if _, err := e.Affiliation(at.Add(time.Minute)); !errors.Is(err, metadata.ErrExpired) {
		t.Fatal(err)
	}
	for _, edit := range []func(*metadata.EntityDescriptor){
		func(s *metadata.EntityDescriptor) { s.Affiliation.OwnerID = "" }, func(s *metadata.EntityDescriptor) { s.Affiliation.ID = "1invalid" },
		func(s *metadata.EntityDescriptor) { s.Affiliation.Members = nil }, func(s *metadata.EntityDescriptor) { s.Affiliation.Members = []string{"urn:m", "urn:m"} },
		func(s *metadata.EntityDescriptor) { s.Affiliation.Members = []string{"relative"} }, func(s *metadata.EntityDescriptor) { s.SP = descriptiveMetadata().SP },
	} {
		input := spec
		a := *input.Affiliation
		input.Affiliation = &a
		edit(&input)
		if _, err := metadata.Build(t.Context(), input, at, metadata.Options{}); err == nil {
			t.Fatal("invalid affiliation")
		}
	}
}
