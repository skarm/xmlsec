package xmldsig_test

import (
	"crypto/ecdsa"
	"errors"
	"strings"
	"testing"

	"github.com/skarm/xmlsec/c14n"
	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/xmldsig"
)

type materialCase struct {
	name, source string
	accepted     bool
}

func materialCases(t *testing.T, key *ecdsa.PrivateKey) []materialCase {
	t.Helper()
	const object = `<ds:Object Id="data"><p:m label="a&#x9;b">café&amp;<!--note--><?signed value?></p:m></ds:Object>`
	const start = `<wrapper xmlns:p="urn:original" xml:lang="fr"><unsigned>outside</unsigned>`
	var cases []materialCase
	for _, mode := range []string{c14n.Canonical10, c14n.Canonical10WithComments} {
		template := coreTemplate("s", xmldsig.ECDSASHA256, mode, coreRef("#xpointer(id('data'))", mode), object)
		template = strings.Replace(template, "<ds:SignedInfo>", "<ds:SignedInfo><?inside value?><!--inside-->", 1)
		signed := coreSign(t, coreParse(t, start+template+"</wrapper>"), key, xmldsig.SignatureOptions{AllowedCanonicalizationMethods: []string{mode}})
		source := coreXML(t, signed)
		cases = append(cases, materialCase{mode, source, true})
		for _, change := range []struct {
			from, to string
			valid    bool
		}{
			{"<?inside value?>", "<?inside other?>", false},
			{"<?signed value?>", "<?signed other?>", false},
			{"<!--note-->", "<!--other-->", mode == c14n.Canonical10},
			{"<!--inside-->", "<!--outside-->", mode == c14n.Canonical10},
			{"outside</unsigned>", "changed</unsigned>", true},
			{"café", "cafe\u0301", false},
			{"&amp;", "&#38;", true},
			{"a&#x9;b", "a&#9;b", true},
			{"a&#x9;b", "a b", false},
			{` label="a&#x9;b"`, "", false},
			{"urn:original", "urn:changed", false},
			{`xml:lang="fr"`, `xml:lang="en"`, false},
		} {
			altered := strings.Replace(source, change.from, change.to, 1)
			if altered == source {
				t.Fatal(change.from)
			}
			cases = append(cases, materialCase{mode + change.from, altered, change.valid})
		}
	}
	return cases
}

func TestSignedMaterial(t *testing.T) {
	key := coreEC(t)
	for _, tc := range materialCases(t, key) {
		d := coreParse(t, tc.source)
		r, err := xmldsig.VerifySignature(t.Context(), d, xmldsig.Signatures(d)[0], &key.PublicKey, xmldsig.SignatureOptions{AllowedCanonicalizationMethods: []string{c14n.Canonical10, c14n.Canonical10WithComments}, ExpectedURIs: []string{"#xpointer(id('data'))"}})
		if tc.accepted {
			if err != nil || r == nil || r.CoversElement(d.Root().Children()[0]) {
				t.Errorf("%s: %v", tc.name, err)
			}
		} else if r != nil || !(errors.Is(err, xmldsig.ErrSignature) || errors.Is(err, xmldsig.ErrDigest)) {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
	_, err := document.Parse(t.Context(), []byte(`<!DOCTYPE r [<!ENTITY x "value">]><r>&x;</r>`), document.DefaultLimits())
	if !errors.Is(err, document.ErrUnsupported) {
		t.Fatal(err)
	}
}
