package pki

import (
	"crypto/x509"
	"math/big"
	"testing"

	"github.com/skarm/xmlsec/internal/testutil/testcert"
)

func TestPathPolicyInputs(t *testing.T) {
	a, _ := x509.ParseOID("1.2.3")
	b, _ := x509.ParseOID("1.2.4")
	anyID, _ := x509.ParseOID("2.5.29.32.0")
	chain := []*x509.Certificate{{Policies: []x509.OID{b}}, {Policies: []x509.OID{a}, PolicyMappings: []x509.PolicyMapping{{IssuerDomainPolicy: a, SubjectDomainPolicy: b}}}, {}}
	p := PathPolicy{InitialSet: []x509.OID{a}, RequireExplicitPolicy: true}
	if !p.accepts(chain) {
		t.Fatal("mapping rejected")
	}
	p.InhibitPolicyMapping = true
	if p.accepts(chain) {
		t.Fatal("mapping allowed")
	}
	chain[0].Policies = []x509.OID{anyID}
	chain[1].PolicyMappings = nil
	if !p.accepts(chain) {
		t.Fatal("anyPolicy rejected")
	}
	p.InhibitAnyPolicy = true
	if p.accepts(chain) {
		t.Fatal("anyPolicy allowed")
	}
}

func TestPathPolicyVerification(t *testing.T) {
	c := testcert.New(t)
	a, _ := x509.ParseOID("1.2.3")
	b, _ := x509.ParseOID("1.2.4")
	anyID, _ := x509.ParseOID("2.5.29.32.0")
	cfg := Config{Roots: [][]byte{c.Root.Raw}, PathPolicy: PathPolicy{InitialSet: []x509.OID{a}, RequireExplicitPolicy: true, InhibitAnyPolicy: true}}
	v, err := NewVerifier(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cfg.PathPolicy.InitialSet[0] = b
	both, err := v.WithRequiredPolicies([]x509.OID{b})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		ids         []x509.OID
		base, extra bool
	}{{nil, false, false}, {[]x509.OID{a}, true, false}, {[]x509.OID{b}, false, false}, {[]x509.OID{a, b}, true, true}, {[]x509.OID{a, anyID}, true, false}} {
		leaf := *c.Leaf
		leaf.Policies = tc.ids
		cert := testcert.Issue(t, &leaf, c.Root, c.Leaf.PublicKey, c.RootKey)
		for verifier, want := range map[*Verifier]bool{v: tc.base, both: tc.extra} {
			result, _, err := verifier.Verify(t.Context(), cert.Raw, testcert.Now(), Evidence{})
			if (err == nil) != want || (result != nil) != want {
				t.Fatalf("policies %v, want acceptance %v, got %v", tc.ids, want, err)
			}
		}
	}
}

func TestPathLengthSelfIssuedRollover(t *testing.T) {
	c := testcert.New(t)
	parent := *c.Root
	parent.MaxPathLenZero = true
	parent.MaxPathLen = 0
	parent.Subject.CommonName = "intermediate"
	parent.RawSubject = nil
	parent.SubjectKeyId = []byte{8}
	parent.SerialNumber = big.NewInt(10)
	first := testcert.Key(t)
	issuer := testcert.Issue(t, &parent, c.Root, first.Public(), c.RootKey)
	second := testcert.Key(t)
	for _, same := range []bool{true, false} {
		next := parent
		if !same {
			next.Subject.CommonName = "subordinate"
		}
		next.SerialNumber = big.NewInt(11)
		next.SubjectKeyId = []byte{9}
		rollover := testcert.Issue(t, &next, issuer, second.Public(), first)
		leaf := testcert.Issue(t, c.Leaf, rollover, c.Leaf.PublicKey, second)
		cfg := Config{Roots: [][]byte{c.Root.Raw}, Intermediates: [][]byte{issuer.Raw, rollover.Raw}}
		v, err := NewVerifier(cfg)
		if err != nil {
			t.Fatal(err)
		}
		result, _, err := v.Verify(t.Context(), leaf.Raw, testcert.Now(), Evidence{})
		if (err == nil) != same || (result != nil) != same {
			t.Fatalf("self-issued=%v: %v", same, err)
		}
	}
}
