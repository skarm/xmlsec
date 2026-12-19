package xmlenc //nolint:testpackage // Checks the private legacy KDF against independent vectors.

import (
	"bytes"
	"context"
	"crypto"
	"crypto/fips140"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"testing"

	"github.com/skarm/xmlsec/document"
)

const (
	dhFixtureRecipient  = "dddae3510a3bd537ebf007dca17d29bfb47177e84a2b1caadbff2be2cdd9c06d"
	dhFixtureOriginator = "+3a+7Z0M0mgI/eJb6jYDU4k/3kutAycSSyf6rBq6vDImYy9c1bSfIwtVzLqJNoqiAyiOj2wO+48CdiLzx2cyyj08zkujWbej1wJMrHuFT7G2WxbRJWrslVO1pb/3ILVsu4VaNuWqmdwd9YupDpfbhlR9Xzt9Ppntq7Ln9ldVjtYeThgOt3W7iDU454bYTbOCaZkrWvXIv9DnAHdIh1DxE5aDtpJFWR6ncxgtarf7vaNUIQg+7jTXz2xuxfy5ojKVbq1cwwY2oZTc0eEIrxXrZBpvNs4C7Ep2PF0zZsx8HJC4AS9xS4f3fwE2wQl+0bvWHqhecSB/gJSlz6IWnHYmEw=="
	dhFixturePlaintext  = "external DH agreement vector"
)

func dhSkipFIPS(t *testing.T) {
	t.Helper()

	if fips140.Enabled() {
		t.Skip("finite-field DH profile is unavailable in Go FIPS mode")
	}
}

func dhHex(t *testing.T, value string) []byte {
	t.Helper()

	raw, err := hex.DecodeString(value)
	if err != nil {
		t.Fatal(err)
	}

	return raw
}

func dhFixtureKey(t *testing.T) *DHPrivateKey {
	t.Helper()

	key, err := NewDHPrivateKey(DH2048, dhHex(t, dhFixtureRecipient))
	if err != nil {
		t.Fatal(err)
	}

	return key
}

func dhParse(t *testing.T, xml string) *document.Document {
	t.Helper()

	doc, err := document.Parse(t.Context(), []byte(xml), document.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}

	return doc
}

func TestDHKnownAnswer(t *testing.T) {
	t.Parallel()
	dhSkipFIPS(t)

	// OpenSSL named-group domain parameters, independent of the Go constants.
	for _, v := range []struct {
		group DHGroup
		prime string
		order string
	}{
		{DH2048, "9cd3b7f336872f46c09428d1bbc19877a4d440512cda8d1c1cf0cd6e33698966", "3072ed775345bbd8721aeb890833aa381bf5a19a889fb8c2b71ebd5cead60fe1"},
		{DH3072, "0eaf67db3a839156d5013494a5318a772b5697d270d721f37f092efc69ea5a17", "181f68e06ad73585303cbcab43a6ac96ce2ce8e4927e8dbf2251a469108b72a3"},
	} {
		p, q, g := v.group.Parameters()
		if fmt.Sprintf("%x", sha256.Sum256(p)) != v.prime || fmt.Sprintf("%x", sha256.Sum256(q)) != v.order || new(big.Int).SetBytes(g).BitLen() != 160 {
			t.Fatalf("group %d parameters differ from the expected domain", v.group)
		}
	}

	// Independent Python pow() produced the peer value and the fixed-width ZZ.
	private := dhFixtureKey(t)
	raw, err := base64.StdEncoding.DecodeString(dhFixtureOriginator)
	if err != nil {
		t.Fatal(err)
	}

	peer, err := NewDHPublicKey(DH2048, raw)
	if err != nil {
		t.Fatal(err)
	}

	secret, err := private.DH(t.Context(), peer)
	if err != nil {
		t.Fatal(err)
	}

	if hash := fmt.Sprintf("%x", sha256.Sum256(private.PublicKey().Bytes())); hash != "b7ae85ace8d1c0866a9916c67ac1ac84873a29b4f166a6c1b2a189928f12a7a5" {
		t.Fatalf("recipient public-key hash = %s", hash)
	}

	if len(secret) != 256 || secret[0] != 0 || fmt.Sprintf("%x", sha256.Sum256(secret)) != "55885b45b3067ef7d9c244aadf24bdd03989fde04771868c6152437bf5ba2218" {
		t.Fatalf("incorrect modulus-width shared secret (length %d)", len(secret))
	}

	legacy := DHLegacyKDFParameters{Hash: crypto.SHA1, Nonce: []byte("fixture nonce"), AllowSHA1: true}
	key, err := deriveDHLegacyKey(t.Context(), secret, AES256GCM, 32, legacy)
	if err != nil || hex.EncodeToString(key) != "bd53e11907bfd0fe86aac926e11f07fe11a4fdb772c851285e7f52679ac8a9be" {
		t.Fatalf("legacy two-block KDF = %x, %v", key, err)
	}

	// The printed SHA-1 in W3C Example 41 differs from the OpenSSL SHA-1
	// of the printed input octets in Example 40.
	legacy.Nonce = []byte("foo")
	key, err = deriveDHLegacyKey(t.Context(), dhHex(t, "deadbeef"), "Example:Block/Alg", 10, legacy)
	if err != nil || hex.EncodeToString(key) != "59d9ba5e06072c119409" {
		t.Fatalf("legacy W3C octets KDF = %x, %v", key, err)
	}
}

type dhCountingRecipient struct {
	private *DHPrivateKey
	calls   int
	secret  []byte
}

func (r *dhCountingRecipient) PublicKey() *DHPublicKey { return r.private.PublicKey() }

func (r *dhCountingRecipient) DH(ctx context.Context, peer *DHPublicKey) ([]byte, error) {
	r.calls++
	if r.secret != nil {
		return bytes.Clone(r.secret), nil
	}

	return r.private.DH(ctx, peer)
}

func TestDHIndependentDecryption(t *testing.T) {
	t.Parallel()
	dhSkipFIPS(t)

	// OpenSSL AES-256-GCM and Python hashlib generated these CipherValues
	// using a deterministic modulus-width shared secret starting with zero.
	const concatStart = `<xenc11:KeyDerivationMethod Algorithm="` + ConcatKDF + `"><xenc11:ConcatKDFParams AlgorithmID="006669787475726520616c676f726974686d"><ds:DigestMethod Algorithm="` + SHA256 + `"/></xenc11:ConcatKDFParams></xenc11:KeyDerivationMethod>`
	const legacyStart = `<xenc:KA-Nonce>Zml4dHVyZSBub25jZQ==</xenc:KA-Nonce><ds:DigestMethod Algorithm="` + SHA256 + `"/>`
	const pbkdfStart = `<xenc11:KeyDerivationMethod Algorithm="` + PBKDF2 + `"><xenc11:PBKDF2-params><xenc11:Salt><xenc11:Specified>Zml4dHVyZSB0ZXN0IHNhbHQ=</xenc11:Specified></xenc11:Salt><xenc11:IterationCount>100</xenc11:IterationCount><xenc11:KeyLength>32</xenc11:KeyLength><xenc11:PRF Algorithm="http://www.w3.org/2001/04/xmldsig-more#hmac-sha256"/></xenc11:PBKDF2-params></xenc11:KeyDerivationMethod>`

	for _, fixture := range []struct {
		name      string
		algorithm string
		kdf       string
		options   DHOptions
		cipher    string
	}{
		{"legacy", DHLegacy, legacyStart, DHOptions{LegacyKDF: &DHLegacyKDFParameters{Nonce: []byte("fixture nonce")}}, "AAECAwQFBgcICQoLkGgpNN4PjOKv1AkLQCbHIQ6HmuG57Y0WczeURkaeZEV+VDnOGPnqQXZrNXI="},
		{"concat", DHES, concatStart, DHOptions{KDF: &ConcatKDFParameters{AlgorithmID: append([]byte{0}, "fixture algorithm"...)}}, "AQECAwQFBgcICQoLXSmImPjxjaIjC1xd5B/mP2weZcnIpH6RUN1gsZPfasSu7HRyuoEP5CmRd/M="},
		{"pbkdf2", DHES, pbkdfStart, DHOptions{PBKDF2: &PBKDF2Parameters{Salt: []byte("fixture test salt"), Iterations: 100, KeyBytes: 32}}, "AgECAwQFBgcICQoLDFNv9teGMZPxJOdn0ooMfXygbz+UdRSNUiW0AdBwsWVQlUCylfNSxc2Hp74="},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			t.Parallel()

			doc := dhParse(t, `<xenc:EncryptedData xmlns:xenc="`+Namespace+`" xmlns:xenc11="`+Namespace11+`" xmlns:ds="`+SignatureNamespace+`"><xenc:EncryptionMethod Algorithm="`+AES256GCM+`"/><ds:KeyInfo><xenc:AgreementMethod Algorithm="`+fixture.algorithm+`">`+fixture.kdf+
				`<xenc:OriginatorKeyInfo><ds:KeyValue><xenc:DHKeyValue><xenc:Public>`+dhFixtureOriginator+`</xenc:Public></xenc:DHKeyValue></ds:KeyValue></xenc:OriginatorKeyInfo></xenc:AgreementMethod></ds:KeyInfo><xenc:CipherData><xenc:CipherValue>`+fixture.cipher+`</xenc:CipherValue></xenc:CipherData></xenc:EncryptedData>`)
			recipient := dhFixtureKey(t)
			fixture.options.Direct = true

			got, err := DecryptBytesWithDH(t.Context(), doc, recipient, fixture.options, DecryptOptions{})
			if err != nil || string(got) != dhFixturePlaintext {
				t.Fatalf("independent direct fixture = %q, %v", got, err)
			}

			graph := KeyGraphOptions{Keys: []KeyGraphKey{{Algorithm: AES256GCM, DHRecipient: recipient, DH: &fixture.options}}}
			got, err = DecryptBytesWithKeyGraph(t.Context(), doc, doc.Root(), graph)
			if err != nil || string(got) != dhFixturePlaintext {
				t.Fatalf("independent graph fixture = %q, %v", got, err)
			}
		})
	}
}

func TestDHMalformedWirePrecedesPrivateOperation(t *testing.T) {
	t.Parallel()
	dhSkipFIPS(t)

	recipient := dhFixtureKey(t)
	options := DHOptions{RecipientKeyName: "recipient", PBKDF2: &PBKDF2Parameters{Iterations: 10, Salt: []byte("test salt"), KeyBytes: 32}}
	doc, err := EncryptBytesWithDH(t.Context(), []byte(dhFixturePlaintext), recipient.PublicKey(), options)
	if err != nil {
		t.Fatal(err)
	}

	serialized, err := doc.XML(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	p, _, g := DH2048.Parameters()
	outsideSubgroup := new(big.Int).Sub(new(big.Int).SetBytes(p), big.NewInt(2)).Bytes()
	_, tail, _ := strings.Cut(string(serialized), "<xenc:Public>")
	public, _, _ := strings.Cut(tail, "</xenc:Public>")
	if public == "" {
		t.Fatal("wire is missing the originator public value")
	}

	for _, v := range []struct{ name, old, replacement string }{
		{"bound hint", ">recipient<", ">somebody else<"},
		{"agreement algorithm", DHES, DHLegacy},
		{"KDF iterations", ">10<", ">11<"},
		{"group generator", "<xenc:Generator>" + base64.StdEncoding.EncodeToString(g), "<xenc:Generator>Ag=="},
		{"leading zero", public, "AAI="},
		{"subgroup", public, base64.StdEncoding.EncodeToString(outsideSubgroup)},
		{"zero", public, "AA=="},
		{"one", public, "AQ=="},
		{"modulus", public, base64.StdEncoding.EncodeToString(p)},
	} {
		t.Run(v.name, func(t *testing.T) {
			t.Parallel()

			original := string(serialized)
			if !strings.Contains(original, v.old) {
				t.Fatalf("wire precursor %q absent", v.old)
			}

			wire := dhParse(t, strings.Replace(original, v.old, v.replacement, 1))
			provider := &dhCountingRecipient{private: recipient}
			plain, err := DecryptBytesWithDH(t.Context(), wire, provider, options, DecryptOptions{})
			if plain != nil || err == nil || provider.calls != 0 {
				t.Fatalf("invalid input reached private operation: %q, %v, %d calls", plain, err, provider.calls)
			}
		})
	}

	provider := &dhCountingRecipient{private: recipient, secret: []byte{7}}
	plain, err := DecryptBytesWithDH(t.Context(), doc, provider, options, DecryptOptions{})
	if plain != nil || !errors.Is(err, ErrDecrypt) || provider.calls != 1 {
		t.Fatalf("wrong-width provider response = %q, %v, %d calls", plain, err, provider.calls)
	}
}

func TestDHDegenerateProviderSecret(t *testing.T) {
	t.Parallel()
	dhSkipFIPS(t)

	recipient := dhFixtureKey(t)
	options := DHOptions{Direct: true}
	doc, err := EncryptBytesWithDH(t.Context(), []byte(dhFixturePlaintext), recipient.PublicKey(), options)
	if err != nil {
		t.Fatal(err)
	}

	prime, _, _ := recipient.PublicKey().Group().Parameters()
	zero := make([]byte, len(prime))
	one := make([]byte, len(prime))
	one[len(one)-1] = 1
	minusOne := bytes.Clone(prime)
	minusOne[len(minusOne)-1]--

	for _, v := range []struct {
		name   string
		secret []byte
	}{
		{"zero", zero}, {"one", one}, {"minus one", minusOne}, {"modulus", prime},
	} {
		t.Run(v.name, func(t *testing.T) {
			t.Parallel()

			// Test the derivation itself to ensure a rejected value cannot
			// produce key material even if paired with matching ciphertext.
			provider := &dhCountingRecipient{private: recipient, secret: v.secret}
			p, err := dhDecryptProfile(t.Context(), provider, options, DecryptOptions{})
			if err != nil {
				t.Fatal(err)
			}

			if _, _, err := decodeProfile(t.Context(), doc, "", p); err != nil {
				t.Fatal(err)
			}

			key, err := p.transport.unwrap(t.Context(), nil)
			if key != nil || !errors.Is(err, ErrDecrypt) || provider.calls != 1 {
				t.Fatalf("degenerate provider secret derived %x, %v, %d private calls", key, err, provider.calls)
			}
		})
	}
}

func TestDHRoundtripProfiles(t *testing.T) {
	t.Parallel()
	dhSkipFIPS(t)

	recipient, err := GenerateDHKey(t.Context(), DH3072)
	if err != nil {
		t.Fatal(err)
	}

	for _, mode := range []struct {
		name    string
		options DHOptions
	}{
		{"wrapped concat", DHOptions{KeyAlgorithm: AES192KeyWrap, RecipientKeyName: "static"}},
		{"wrapped legacy", DHOptions{KeyAlgorithm: AES128KeyWrap, LegacyKDF: &DHLegacyKDFParameters{Hash: crypto.SHA1, AllowSHA1: true}}},
		{"wrapped pbkdf2", DHOptions{KeyAlgorithm: AES128KeyWrap, PBKDF2: &PBKDF2Parameters{Iterations: 20, Salt: []byte("sample salt"), KeyBytes: 16}}},
		{"direct concat", DHOptions{Direct: true}},
	} {
		t.Run(mode.name, func(t *testing.T) {
			t.Parallel()

			source := dhParse(t, `<r xmlns="urn:example"><item>mixed<!--retained--><child/></item></r>`)
			encrypted, err := EncryptDocumentWithDH(t.Context(), source, recipient.PublicKey(), mode.options)
			if err != nil {
				t.Fatal(err)
			}

			got, err := DecryptDocumentWithDH(t.Context(), encrypted, recipient, mode.options, DecryptOptions{})
			if err != nil || got.Root().Name() != source.Root().Name() || got.Root().Children()[0].Text() != "mixed" {
				t.Fatalf("document roundtrip = %v, %v", got, err)
			}

			graphOptions := mode.options
			graphOptions.KeyAlgorithm, graphOptions.RecipientKeyName = "", ""
			algorithm := mode.options.KeyAlgorithm
			if mode.options.Direct {
				algorithm = AES256GCM
			}

			graph := KeyGraphOptions{Keys: []KeyGraphKey{{Name: mode.options.RecipientKeyName, Algorithm: algorithm, DHRecipient: recipient, DH: &graphOptions}}}
			got, err = DecryptDocumentWithKeyGraph(t.Context(), encrypted, encrypted.Root(), graph)
			if err != nil || got.Root().Name() != source.Root().Name() || got.Root().Children()[0].Text() != "mixed" {
				t.Fatalf("document graph roundtrip = %v, %v", got, err)
			}

			content, selected, err := EncryptContentWithDH(t.Context(), source, source.Root().Children()[0], recipient.PublicKey(), mode.options)
			if err != nil {
				t.Fatal(err)
			}

			restored, parent, err := DecryptContentWithDH(t.Context(), content, selected, recipient, mode.options, DecryptOptions{})
			if err != nil || restored.Root().Name() != source.Root().Name() || parent.Text() != "mixed" || len(parent.Children()) != 1 {
				t.Fatalf("selected mixed content roundtrip = %v, %v", restored, err)
			}
		})
	}
}

func TestDHGraphWrappingBudget(t *testing.T) {
	t.Parallel()
	dhSkipFIPS(t)

	const name = "recipient"
	material := bytes.Repeat([]byte{0x42}, aes256KeyBytes)
	recipient := dhFixtureKey(t)
	dh := &DHOptions{PBKDF2: &PBKDF2Parameters{Iterations: 20, Salt: []byte("wire salt"), KeyBytes: aes256KeyBytes}}
	public := KeyGraphKey{Name: name, Algorithm: AES256KeyWrap, DHPublicKey: recipient.PublicKey(), DH: dh}

	a, err := EncryptKey(t.Context(), material, public, EncryptedKeyOptions{Algorithm: AES256KeyWrap})
	if err != nil {
		t.Fatal(err)
	}

	b, err := EncryptKey(t.Context(), material, public, EncryptedKeyOptions{Algorithm: AES256KeyWrap})
	if err != nil {
		t.Fatal(err)
	}

	encrypted, err := EncryptBytesWithKey(t.Context(), []byte(dhFixturePlaintext), material, SymmetricOptions{})
	if err != nil {
		t.Fatal(err)
	}

	wire := strings.Replace(dhXML(t, encrypted), "<xenc:CipherData>", "<ds:KeyInfo>"+dhXML(t, a)+dhXML(t, b)+"</ds:KeyInfo><xenc:CipherData>", 1)
	doc := dhParse(t, wire)

	provider := &dhCountingRecipient{private: recipient}
	graph := KeyGraphOptions{
		Keys:   []KeyGraphKey{{Name: name, Algorithm: AES256KeyWrap, DHRecipient: provider, DH: dh}},
		Limits: KeyGraphLimits{MaxPBKDF2Work: 39},
	}
	got, err := DecryptBytesWithKeyGraph(t.Context(), doc, doc.Root(), graph)
	if got != nil || !errors.Is(err, document.ErrLimit) || provider.calls != 0 {
		t.Fatalf("aggregate PBKDF2 limit = %q, %v, %d private calls", got, err, provider.calls)
	}

	graph.Limits.MaxPBKDF2Work++
	got, err = DecryptBytesWithKeyGraph(t.Context(), doc, doc.Root(), graph)
	if err != nil || string(got) != dhFixturePlaintext || provider.calls != 2 {
		t.Fatalf("two generated EncryptedKey candidates = %q, %v, %d private calls", got, err, provider.calls)
	}
}

func dhXML(t *testing.T, doc *document.Document) string {
	t.Helper()

	raw, err := doc.XML(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	return string(raw)
}

func TestDHFIPSPolicy(t *testing.T) {
	t.Parallel()

	if !fips140.Enabled() {
		t.Skip("requires Go FIPS mode")
	}

	if key, err := GenerateDHKey(t.Context(), DH2048); key != nil || !errors.Is(err, ErrPolicy) {
		t.Fatalf("software key generation = %v, %v, want policy rejection", key, err)
	}

	raw, err := base64.StdEncoding.DecodeString(dhFixtureOriginator)
	if err != nil {
		t.Fatal(err)
	}

	public, err := NewDHPublicKey(DH2048, raw)
	if err != nil {
		t.Fatal(err)
	}

	if encrypted, err := EncryptBytesWithDH(t.Context(), []byte("plaintext"), public, DHOptions{}); encrypted != nil || !errors.Is(err, ErrPolicy) {
		t.Fatalf("finite-field data encryption = %v, %v, want policy rejection", encrypted, err)
	}
}

func TestDHGenerationMetadata(t *testing.T) {
	dhSkipFIPS(t)
	k := dhFixtureKey(t)
	opt := DHOptions{Direct: true}
	d, e := EncryptBytesWithDH(t.Context(), []byte("metadata"), k.PublicKey(), opt)
	if e != nil {
		t.Fatal(e)
	}
	wire, e := d.XML(t.Context())
	if e != nil {
		t.Fatal(e)
	}
	const seed = "<xenc:seed>AQ==</xenc:seed>"
	const counter = "<xenc:pgenCounter>Ag==</xenc:pgenCounter>"
	for _, hint := range []string{seed + counter, seed, counter, counter + seed, seed + counter + counter, strings.Replace(seed, "AQ==", "!", 1) + counter} {
		parsed := dhParse(t, strings.Replace(string(wire), "</xenc:Public>", "</xenc:Public>"+hint, 1))
		plain, e := DecryptBytesWithDH(t.Context(), parsed, k, opt, DecryptOptions{})
		if hint == seed+counter {
			if e != nil || string(plain) != "metadata" {
				t.Fatal(e)
			}
		} else if e == nil || plain != nil {
			t.Fatal(hint)
		}
	}
}
