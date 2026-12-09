package ed448key_test

import (
	"bytes"
	"encoding/asn1"
	"errors"
	"testing"

	"github.com/cloudflare/circl/ecc/goldilocks"
	"github.com/cloudflare/circl/sign/ed448"

	"github.com/skarm/xmlsec/internal/der"
	"github.com/skarm/xmlsec/internal/ed448key"
)

func TestPublicKeyPrimeSubgroup(t *testing.T) {
	t.Parallel()

	curve := goldilocks.Curve{}
	generator, err := curve.Generator().MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}

	identity, err := curve.Identity().MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}

	// The Edwards point with x=0 and y=-1 has order two.
	orderTwo := bytes.Repeat([]byte{0xff}, ed448.PublicKeySize)
	orderTwo[0], orderTwo[28], orderTwo[56] = 0xfe, 0xfe, 0
	torsion, err := goldilocks.FromBytes(orderTwo)
	if err != nil {
		t.Fatal(err)
	}

	twisted, err := curve.Add(curve.Generator(), torsion).MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}

	for _, key := range [][]byte{identity, orderTwo, twisted, generator[:len(generator)-1]} {
		if err := ed448key.ValidatePublicKey(ed448.PublicKey(key)); !errors.Is(err, ed448key.ErrKey) {
			t.Fatalf("invalid public key accepted: %x", key)
		}
	}

	if err := ed448key.ValidatePublicKey(ed448.PublicKey(generator)); err != nil {
		t.Fatal(err)
	}
}

func TestEd448SPKIRequiresAbsentParameters(t *testing.T) {
	t.Parallel()

	public := ed448.NewKeyFromSeed(make([]byte, ed448.SeedSize)).Public().(ed448.PublicKey)
	raw, err := ed448key.MarshalPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}

	value, err := der.Read(raw, len(raw))
	if err != nil {
		t.Fatal(err)
	}

	got, recognized, err := ed448key.ParsePublicKeyInfo(value)
	if err != nil || !recognized || !public.Equal(got) {
		t.Fatalf("parse valid key = %v, %v", recognized, err)
	}

	fields, err := der.Sequence(value, 2, 2)
	if err != nil {
		t.Fatal(err)
	}

	bad := der.Seq(der.Seq(der.OID(ed448key.OID()), []byte{asn1.TagNull, 0}), fields[1].FullBytes)
	badValue, err := der.Read(bad, len(bad))
	if err != nil {
		t.Fatal(err)
	}
	if got, recognized, err := ed448key.ParsePublicKeyInfo(badValue); got != nil || !recognized || !errors.Is(err, ed448key.ErrKey) {
		t.Fatalf("parse key with NULL parameters = %v, %v", recognized, err)
	}

	clear(raw)
	if !public.Equal(got) {
		t.Fatal("parsed public key borrowed the input")
	}
}
