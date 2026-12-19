package cms

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"
	"errors"

	"github.com/skarm/xmlsec/internal/aeskw"
	"github.com/skarm/xmlsec/internal/der"
	"github.com/skarm/xmlsec/internal/x509cert"
)

// KEK is a pre-shared AES key with an application-assigned identifier.
// Key must contain 16, 24 or 32 bytes. Neither field is retained.
type KEK struct{ ID, Key []byte }

const wrapIV uint64 = 0xa6a6a6a6a6a6a6a6

func wrapAlgorithm(n int) []byte {
	switch n {
	case 16, 24, 32:
	default:
		return nil
	}

	return der.Seq(der.OID(asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 5 + (n-16)/8*20}))
}

func wrapSize(raw []byte) int {
	for _, n := range []int{16, 24, 32} {
		if bytes.Equal(raw, wrapAlgorithm(n)) {
			return n
		}
	}

	return 0
}

func wrapSecret(kek, key []byte) ([]byte, error) {
	block, err := aes.NewCipher(kek)
	if err != nil || len(key) < 16 || len(key) > 64 || len(key)%8 != 0 {
		return nil, ErrPolicy
	}

	out := make([]byte, 8+len(key))
	copy(out[8:], key)
	aeskw.WrapRounds(block, out, wrapIV)

	return out, nil
}

func unwrapSecret(kek, wrapped []byte, size int) ([]byte, error) {
	block, err := aes.NewCipher(kek)
	if err != nil || !validWrapped(wrapped) || size != 0 && len(wrapped) != size+8 {
		return nil, ErrDecryption
	}

	key := make([]byte, len(wrapped)-8)

	var iv [16]byte
	binary.BigEndian.PutUint64(iv[:8], aeskw.UnwrapRounds(block, key, wrapped))
	binary.BigEndian.PutUint64(iv[8:], wrapIV)

	if subtle.ConstantTimeCompare(iv[:8], iv[8:]) != 1 {
		clear(key)
		return nil, ErrDecryption
	}

	return key, nil
}
func validWrapped(b []byte) bool { return len(b) >= 24 && len(b) <= 72 && len(b)%8 == 0 }

func encodeKEK(k *KEK, key []byte) ([]byte, error) {
	if len(k.ID) == 0 || len(k.ID) > maximumSubjectKeyIDBytes {
		return nil, ErrPolicy
	}

	wrapped, err := wrapSecret(k.Key, key)
	if err != nil {
		return nil, err
	}

	return der.Ctx(2, der.Int(4), der.Seq(der.Octets(k.ID)), wrapAlgorithm(len(k.Key)), der.Octets(wrapped)), nil
}

func parseKEK(v asn1.RawValue) (keyTransportRecipient, []byte, error) {
	var r keyTransportRecipient

	f, err := der.ChildrenLimit(v, 4)
	if err != nil || len(f) != 4 || !bytes.Equal(f[0].FullBytes, der.Int(4)) {
		return r, nil, ErrSyntax
	}

	ids, err := der.Sequence(f[1], 1, 1)
	if err != nil || !der.Is(ids[0], 0, 4, false) || len(ids[0].Bytes) == 0 || len(ids[0].Bytes) > maximumSubjectKeyIDBytes {
		return r, nil, ErrSyntax
	}

	r.kekID = ids[0].Bytes

	r.wrapSize = wrapSize(f[2].FullBytes)
	if r.wrapSize == 0 {
		return r, nil, ErrUnsupported
	}

	if !der.Is(f[3], 0, 4, false) || !validWrapped(f[3].Bytes) {
		return r, nil, ErrSyntax
	}

	r.encrypted = f[3].Bytes

	return r, der.Ctx(2, ids[0].FullBytes), nil
}

func agreementCertificate(raw []byte) (*x509.Certificate, *ecdh.PublicKey, error) {
	c, err := x509cert.ParseDefault(raw)
	if err != nil {
		return nil, nil, ErrCertificate
	}

	pub, ok := c.PublicKey.(*ecdsa.PublicKey)
	if !ok || c.KeyUsage != 0 && c.KeyUsage&x509.KeyUsageKeyAgreement == 0 {
		return nil, nil, ErrCertificate
	}

	key, err := pub.ECDH()
	if err != nil {
		return nil, nil, ErrCertificate
	}

	return c, key, nil
}

func agreementOID() []byte { return der.OID(asn1.ObjectIdentifier{1, 3, 132, 1, 11, 1}) }
func ecKeyOID() []byte     { return der.OID(asn1.ObjectIdentifier{1, 2, 840, 10045, 2, 1}) }

// RFC 5753 ECC-CMS-SharedInfo and X9.63 KDF. One SHA-256 block suffices
// for every AES wrapping key size.
func deriveKEK(priv *ecdh.PrivateKey, pub *ecdh.PublicKey, size int, ukm []byte) ([]byte, error) {
	z, err := priv.ECDH(pub)
	if err != nil {
		return nil, ErrDecryption
	}
	defer clear(z)

	var user []byte
	if ukm != nil {
		user = der.Ctx(0, der.Octets(ukm))
	}

	if size < 16 || size > 32 {
		return nil, ErrDecryption
	}

	bits := binary.BigEndian.AppendUint32(nil, uint32(size)*8)
	info := der.Seq(wrapAlgorithm(size), user, der.Ctx(2, der.Octets(bits)))
	h := sha256.New()
	h.Write(z)
	h.Write([]byte{0, 0, 0, 1})
	h.Write(info)

	return h.Sum(nil)[:size], nil
}

func encodeAgreement(pub *ecdh.PublicKey, identity, key []byte, ski bool) ([]byte, error) {
	ephemeral, err := pub.Curve().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}

	kek, err := deriveKEK(ephemeral, pub, 32, nil)
	if err != nil {
		return nil, err
	}
	defer clear(kek)

	wrapped, err := wrapSecret(kek, key)
	if err != nil {
		return nil, err
	}

	if ski {
		v, err := der.Read(identity, len(identity))
		if err != nil {
			return nil, err
		}

		identity = der.Ctx(0, der.Octets(v.Bytes))
	}

	point := der.Wrap(0, 3, false, append([]byte{0}, ephemeral.PublicKey().Bytes()...))
	sender := der.Ctx(0, der.Ctx(1, der.Seq(ecKeyOID()), point))

	return der.Ctx(1, der.Int(3), sender, der.Seq(agreementOID(), wrapAlgorithm(32)), der.Seq(der.Seq(identity, der.Octets(wrapped)))), nil
}

func parseAgreement(v asn1.RawValue, limit int) (keyTransportRecipient, []asn1.RawValue, error) {
	var r keyTransportRecipient

	f, err := der.ChildrenLimit(v, 5)
	if err != nil || len(f) < 4 || !bytes.Equal(f[0].FullBytes, der.Int(3)) {
		return r, nil, ErrSyntax
	}

	sender, err := der.Explicit(f[1], 0)
	if err != nil || !der.Is(sender, 2, 1, true) {
		return r, nil, ErrUnsupported
	}

	origin, err := der.ChildrenLimit(sender, 2)
	if err != nil || len(origin) != 2 || !bytes.Equal(origin[0].FullBytes, der.Seq(ecKeyOID())) || !der.Is(origin[1], 0, 3, false) || len(origin[1].Bytes) < 2 || origin[1].Bytes[0] != 0 {
		return r, nil, ErrSyntax
	}

	r.point = origin[1].Bytes[1:]

	if len(f) == 5 {
		ukm, err := der.Explicit(f[2], 1)
		if err != nil || !der.Is(ukm, 0, 4, false) || len(ukm.Bytes) > 1024 {
			return r, nil, ErrSyntax
		}

		r.ukm = ukm.Bytes
		f = f[1:]
	}

	alg, err := der.Sequence(f[2], 2, 2)
	if err != nil || !bytes.Equal(alg[0].FullBytes, agreementOID()) {
		return r, nil, ErrUnsupported
	}

	r.wrapSize = wrapSize(alg[1].FullBytes)
	if r.wrapSize == 0 {
		return r, nil, ErrUnsupported
	}

	if limit < 1 {
		return r, nil, ErrPolicy
	}

	entries, err := der.Sequence(f[3], 1, limit)
	if errors.Is(err, der.ErrLimit) {
		return r, nil, ErrPolicy
	}

	if err != nil {
		return r, nil, ErrSyntax
	}

	return r, entries, nil
}

func parseAgreementEntry(r keyTransportRecipient, entry asn1.RawValue) (keyTransportRecipient, []byte, error) {
	pair, err := der.Sequence(entry, 2, 2)
	if err != nil || !der.Is(pair[1], 0, 4, false) || !validWrapped(pair[1].Bytes) {
		return r, nil, ErrSyntax
	}

	r.encrypted = pair[1].Bytes
	if der.Is(pair[0], 2, 0, true) {
		id, err := der.Explicit(pair[0], 0)
		if err != nil || !der.Is(id, 0, 4, false) || len(id.Bytes) == 0 || len(id.Bytes) > maximumSubjectKeyIDBytes {
			return r, nil, ErrSyntax
		}

		r.ski = id.Bytes

		return r, der.Wrap(2, 0, false, id.Bytes), nil
	}

	id, err := parseRecipientIdentity(pair[0], 0)
	if err != nil {
		return r, nil, err
	}

	r.issuer, r.serial = id.issuer, id.serial

	return r, pair[0].FullBytes, nil
}

func (r keyTransportRecipients) unwrapAlternative(ctx context.Context, key KeyTransportKey, size int) ([]byte, error) {
	recipients := r

	if key.PrivateKey != nil {
		return nil, ErrDecryption
	}

	if k := key.KEK; k != nil {
		if key.AgreementKey != nil || len(key.CertificateDER) != 0 {
			return nil, ErrDecryption
		}

		for _, r := range recipients {
			if r.kekID != nil && bytes.Equal(k.ID, r.kekID) && r.wrapSize == len(k.Key) {
				return unwrapSecret(k.Key, r.encrypted, size)
			}
		}

		return nil, ErrDecryption
	}

	cert, pub, err := agreementCertificate(key.CertificateDER)
	if err != nil || !key.AgreementKey.PublicKey().Equal(pub) {
		return nil, ErrDecryption
	}

	var match *keyTransportRecipient

	for i, r := range recipients {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		if r.point == nil {
			continue
		}

		ok, err := r.matches(ctx, cert)
		if err != nil {
			return nil, err
		}

		if ok && match != nil {
			return nil, ErrDecryption
		}

		if ok {
			match = &recipients[i]
		}
	}

	if match == nil {
		return nil, ErrDecryption
	}

	peer, err := pub.Curve().NewPublicKey(match.point)
	if err != nil {
		return nil, ErrDecryption
	}

	kek, err := deriveKEK(key.AgreementKey, peer, match.wrapSize, match.ukm)
	if err != nil {
		return nil, err
	}
	defer clear(kek)

	return unwrapSecret(kek, match.encrypted, size)
}
