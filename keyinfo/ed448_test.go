package keyinfo_test

import (
	"bytes"
	"errors"
	"testing"

	"github.com/cloudflare/circl/sign/ed448"

	"github.com/skarm/xmlsec/internal/ed448key"
	"github.com/skarm/xmlsec/keyinfo"
)

func TestEd448DEREncodedKeyValue(t *testing.T) {
	t.Parallel()

	public := ed448.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed448.SeedSize)).Public().(ed448.PublicKey)
	document, err := keyinfo.Build(t.Context(), keyinfo.Template{
		Keys: []keyinfo.PublicKeyValue{{Key: public, Format: keyinfo.DERKeyValue}},
	})
	if err != nil {
		t.Fatal(err)
	}

	result, err := keyinfo.Parse(t.Context(), document, document.Root(), keyinfo.Options{})
	if err != nil {
		t.Fatal(err)
	}

	candidates := result.Candidates()
	if len(candidates) != 1 {
		t.Fatalf("DEREncodedKeyValue returned %d candidates", len(candidates))
	}

	key, err := candidates[0].PublicKey()
	if err != nil || !public.Equal(key) {
		t.Fatalf("wrong Ed448 candidate: %T %v", key, err)
	}

	clear(key.(ed448.PublicKey))
	key, err = candidates[0].PublicKey()
	if err != nil || !public.Equal(key) {
		t.Fatal("candidate leaked key ownership", err)
	}

	identity := make(ed448.PublicKey, ed448.PublicKeySize)
	identity[0] = 1
	_, err = keyinfo.Build(t.Context(), keyinfo.Template{
		Keys: []keyinfo.PublicKeyValue{{Key: identity, Format: keyinfo.DERKeyValue}},
	})
	if err == nil || !errors.Is(err, keyinfo.ErrKey) && !errors.Is(err, ed448key.ErrKey) {
		t.Fatalf("identity key accepted: %v", err)
	}
}
