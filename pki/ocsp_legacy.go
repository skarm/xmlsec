package pki

import (
	"crypto"
	"crypto/dsa" //nolint:staticcheck // RFC 6960 historical DSA/SHA-1 verification only.
	"crypto/ed25519"
	"crypto/fips140"
	"crypto/rsa"
	"crypto/sha1" // #nosec G505 -- isolated RFC 6960 legacy verification.
	"crypto/x509"
	"encoding/asn1"
	"math/big"

	"github.com/skarm/xmlsec/internal/der"
	"github.com/skarm/xmlsec/internal/signature"
)

func legacyDSAKey(key crypto.PublicKey) bool {
	k, ok := key.(*dsa.PublicKey)
	if !ok || fips140.Enabled() || k.P.BitLen() != 1024 || k.Q.BitLen() != 160 {
		return false
	}

	one := big.NewInt(1)
	for _, x := range []*big.Int{k.G, k.Y} {
		if x.Cmp(one) <= 0 || x.Cmp(k.P) >= 0 || new(big.Int).Exp(x, k.Q, k.P).Cmp(one) != 0 {
			return false
		}
	}

	return new(big.Int).Mod(new(big.Int).Sub(k.P, one), k.Q).Sign() == 0 && k.P.ProbablyPrime(32) && k.Q.ProbablyPrime(32)
}

func verifyOCSPSignature(c, issuer *x509.Certificate, p parsedOCSP, o OCSPOptions) error {
	if p.alg.Algorithm.Equal(asn1.ObjectIdentifier{1, 3, 101, 112}) {
		key, ok := c.PublicKey.(ed25519.PublicKey)
		if !ok || len(key) != ed25519.PublicKeySize || len(p.alg.Parameters.FullBytes) != 0 || !ed25519.Verify(key, p.tbs, p.sig) {
			return ErrEvidence
		}

		return nil
	}

	rsaSHA1 := p.alg.Algorithm.Equal(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 5})

	dsaSHA1 := p.alg.Algorithm.Equal(asn1.ObjectIdentifier{1, 2, 840, 10040, 4, 3})
	if !rsaSHA1 && !dsaSHA1 {
		return signature.Verify(c.PublicKey, p.alg, p.tbs, p.sig)
	}

	if !o.AllowLegacySHA1Signatures || fips140.Enabled() {
		return ErrPolicy
	}

	digest := sha1.Sum(p.tbs) // #nosec G401 -- explicitly enabled verification of archival OCSP responses only.

	if rsaSHA1 {
		key, ok := c.PublicKey.(*rsa.PublicKey)
		if !ok || allowedPublicKey(key) != nil || !signature.NullOrAbsent(p.alg.Parameters) {
			return ErrPolicy
		}

		return rsa.VerifyPKCS1v15(key, crypto.SHA1, digest[:], p.sig)
	}
	// Only normalized out-of-band authorities can supply DSA parameters.
	key, ok := c.PublicKey.(*dsa.PublicKey)
	if !ok || len(p.alg.Parameters.FullBytes) != 0 || !configuredOCSPAuthority(o.Authorities, c, issuer) {
		return ErrPolicy
	}

	v, err := der.Read(p.sig, 48)
	if err != nil {
		return ErrEvidence
	}

	parts, err := der.Sequence(v, 2, 2)

	var r, s *big.Int
	if err != nil || der.Decode(parts[0], &r) != nil || der.Decode(parts[1], &s) != nil || !dsa.Verify(key, digest[:], r, s) {
		return ErrEvidence
	}

	return nil
}
