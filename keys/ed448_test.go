package keys_test

import (
	"bytes"
	"crypto/fips140"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"testing"

	"github.com/cloudflare/circl/sign/ed448"

	"github.com/skarm/xmlsec/internal/der"
	"github.com/skarm/xmlsec/internal/ed448key"
	"github.com/skarm/xmlsec/keys"
)

func TestEd448KeyMaterial(t *testing.T) {
	t.Parallel()

	// RFC 8032 section 7.4, first Ed448 test vector.
	seed, err := hex.DecodeString("6c82a562cb808d10d632be89c8513ebf6c929f34ddfa8c9f63c9960ef6e348a3528c8a3fcc2f044e39a3fc5b94492f8f032e7549a20098f95b")
	if err != nil {
		t.Fatal(err)
	}

	public, err := hex.DecodeString("5fd7449b59b461fd2ce787ec616ad46a1da1342485a70e1f8a0ea75d80e96778edf124769b46c7061bd6783df1e50f6cd1fa1abeafe8256180")
	if err != nil {
		t.Fatal(err)
	}

	publicDER, err := ed448key.MarshalPublicKey(ed448.PublicKey(public))
	if err != nil {
		t.Fatal(err)
	}

	key, err := keys.ParsePublic(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: publicDER}), keys.Limits{})
	if err != nil || !ed448.PublicKey(public).Equal(key) {
		t.Fatalf("RFC 8410 public key = %T, %v", key, err)
	}

	algorithm := der.Seq(der.OID(ed448key.OID()))
	privateDER := der.Seq(der.Int(0), algorithm, der.Octets(der.Octets(seed)))
	private, err := keys.ParsePrivate(privateDER, keys.Limits{})
	if fips140.Enabled() {
		if private != nil || !errors.Is(err, keys.ErrPolicy) || errors.Is(err, keys.ErrFormat) {
			t.Fatalf("Ed448 private key under FIPS = %T, %v", private, err)
		}

		privatePEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateDER})
		if private, err := keys.ParsePrivate(privatePEM, keys.Limits{}); private != nil || !errors.Is(err, keys.ErrPolicy) || errors.Is(err, keys.ErrFormat) {
			t.Fatalf("Ed448 PEM private key under FIPS = %T, %v", private, err)
		}

		return
	}

	if err != nil || !ed448.PublicKey(public).Equal(private.Public()) {
		t.Fatalf("RFC 8410 private key = %T, %v", private, err)
	}

	clear(privateDER)
	if !ed448.PublicKey(public).Equal(private.Public()) {
		t.Fatal("private key borrowed the input")
	}

	// RFC 5958 v2 binds a supplied public component to the Ed448 seed.
	publicField := append([]byte{0}, public...)
	withPublic := der.Seq(der.Int(1), algorithm, der.Octets(der.Octets(seed)),
		der.Wrap(asn1.ClassContextSpecific, 1, false, publicField))
	parsedWithPublic, err := keys.ParsePrivate(withPublic, keys.Limits{})
	if err != nil || !ed448.PublicKey(public).Equal(parsedWithPublic.Public()) {
		t.Fatalf("RFC 5958 Ed448 key = %T, %v", parsedWithPublic, err)
	}

	publicField[len(publicField)-1] ^= 0x80
	inconsistent := der.Seq(der.Int(1), algorithm, der.Octets(der.Octets(seed)),
		der.Wrap(asn1.ClassContextSpecific, 1, false, publicField))
	if parsed, err := keys.ParsePrivate(inconsistent, keys.Limits{}); parsed != nil || !errors.Is(err, keys.ErrFormat) {
		t.Fatalf("inconsistent public key accepted = %T, %v", parsed, err)
	}

	password := []byte("Ed448 encrypted key")
	protected, err := keys.MarshalEncryptedPrivate(t.Context(), private, password, keys.EncryptionOptions{}, keys.Limits{})
	if err != nil {
		t.Fatal(err)
	}

	roundTrip, err := keys.ParseEncryptedPrivate(t.Context(), protected, password, keys.Limits{})
	if err != nil || !ed448.PublicKey(public).Equal(roundTrip.Public()) {
		t.Fatalf("encrypted RFC 8410 key = %T, %v", roundTrip, err)
	}

	bad := der.Seq(der.Int(0), der.Seq(der.OID(ed448key.OID()), []byte{5, 0}), der.Octets(der.Octets(seed)))
	if parsed, err := keys.ParsePrivate(bad, keys.Limits{}); parsed != nil || !errors.Is(err, keys.ErrFormat) {
		t.Fatalf("Ed448 with forbidden parameters = %T, %v", parsed, err)
	}

	invalid := bytes.Clone(private.(ed448.PrivateKey))
	invalid[len(invalid)-1] ^= 0x80
	if out, err := keys.MarshalEncryptedPrivate(t.Context(), ed448.PrivateKey(invalid), password, keys.EncryptionOptions{}, keys.Limits{}); out != nil || !errors.Is(err, keys.ErrFormat) {
		t.Fatalf("inconsistent Ed448 private encoding = %x, %v", out, err)
	}
}
