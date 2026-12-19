package xmldsig

import (
	"bytes"
	"context"
	"crypto"

	// #nosec G406 -- Explicit bounded legacy compatibility only.
	"crypto/dsa" //nolint:staticcheck // XMLDSig 1.1 requires legacy DSA verification; generation is disabled.
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/fips140"
	"crypto/rand"
	"crypto/rsa"
	_ "crypto/sha1" // #nosec G505 -- Explicit legacy policy only; disabled in FIPS mode.
	_ "crypto/sha256"
	_ "crypto/sha3"
	_ "crypto/sha512"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"

	"github.com/cloudflare/circl/sign/ed448"
	//nolint:staticcheck // Legacy RFC 9231 HMAC only on explicit allowlists outside FIPS mode.
	_ "golang.org/x/crypto/ripemd160" // #nosec G507 -- Explicit legacy policy only, excluded in FIPS mode.

	"github.com/skarm/xmlsec/internal/ecdsakey"
	"github.com/skarm/xmlsec/internal/ed448key"
	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/signature"
)

const (
	// signatureOctetBits converts encoded key, digest and signature bytes to bit lengths.
	signatureOctetBits = 8
	maximumRSAExponent = 1<<31 - 1
	// Caps decoded SignatureValue bytes before cryptographic verification or publication.
	maximumSignatureBytes = 2048
	// Smallest permitted odd RSA public exponent in the supported signature profile.
	minimumRSAExponent = 3
)

const (
	// Namespace is the XMLDSig 1.0 namespace URI.
	Namespace = lexicon.NamespaceDSig
	// EnvelopedSignature identifies the transform that removes its containing Signature.
	EnvelopedSignature = lexicon.TransformEnvelopedSignature
	// RIPEMD160 identifies the optional legacy reference digest.
	RIPEMD160 = "http://www.w3.org/2001/04/xmlenc#ripemd160"
	// HMACRIPEMD160 requires explicit method and RIPEMD160 digest permission.
	HMACRIPEMD160 = "http://www.w3.org/2001/04/xmldsig-more#hmac-ripemd160"
	// SHA1 is the legacy SHA-1 digest URI. It requires an explicit compatibility policy.
	SHA1 = lexicon.DigestSHA1
	// DSASHA256 requires an explicit allowlist and 2048/256 or 3072/256
	// parameters. An external crypto.Signer must return DER-encoded r and s.
	DSASHA256 = "http://www.w3.org/2009/xmldsig11#dsa-sha256"
	// ECDSASHA1 is an explicitly allowlisted verification-only legacy method.
	ECDSASHA1 = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha1"
	// DSASHA1 is the legacy DSA-SHA1 URI, supported for verification only.
	DSASHA1 = Namespace + "dsa-sha1"
	// RSASHA1 is the legacy RSA-SHA1 URI. Generation requires AllowLegacySigning.
	RSASHA1 = Namespace + "rsa-sha1"
	// SHA256 is the SHA-256 digest algorithm URI.
	SHA256 = lexicon.DigestSHA256
	// SHA384 is the SHA-384 digest algorithm URI.
	SHA384 = lexicon.DigestSHA384
	// SHA512 is the SHA-512 digest algorithm URI.
	SHA512 = lexicon.DigestSHA512
	// RSASHA256 is the RSA PKCS#1 v1.5 with SHA-256 signature URI.
	RSASHA256 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
	// RSASHA384 is the RSA PKCS#1 v1.5 with SHA-384 signature URI.
	RSASHA384 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384"
	// RSASHA512 is the RSA PKCS#1 v1.5 with SHA-512 signature URI.
	RSASHA512 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512"
	// ECDSASHA256 is the ECDSA with SHA-256 signature URI.
	ECDSASHA256 = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256"
	// ECDSASHA384 is the ECDSA with SHA-384 signature URI.
	ECDSASHA384 = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384"
	// ECDSASHA512 is the ECDSA with SHA-512 signature URI.
	ECDSASHA512 = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512"
	// RSAPSSSHA256 is the fixed-parameter RSA-PSS with SHA-256 signature URI.
	// RFC 9231 section 2.3.10 requires MGF1-SHA256 and a 32-byte salt.
	RSAPSSSHA256 = "http://www.w3.org/2007/05/xmldsig-more#sha256-rsa-MGF1"
	// RSAPSSSHA384 is the fixed-parameter RSA-PSS with SHA-384 signature URI.
	RSAPSSSHA384 = "http://www.w3.org/2007/05/xmldsig-more#sha384-rsa-MGF1"
	// RSAPSSSHA512 is the fixed-parameter RSA-PSS with SHA-512 signature URI.
	RSAPSSSHA512 = "http://www.w3.org/2007/05/xmldsig-more#sha512-rsa-MGF1"
	// Ed25519 identifies pure Ed25519, without the ph or ctx variants.
	// SignedInfo bytes are not prehashed.
	Ed25519 = "http://www.w3.org/2021/04/xmldsig-more#eddsa-ed25519"
	// Ed25519ph identifies Ed25519 with a SHA-512 prehash and an empty context.
	// It is distinct from pure Ed25519 and hashes message input incrementally.
	Ed25519ph = "http://www.w3.org/2021/04/xmldsig-more#eddsa-ed25519ph"
	// Ed25519ctx identifies Ed25519 with an application-supplied context.
	Ed25519ctx = "http://www.w3.org/2021/04/xmldsig-more#eddsa-ed25519ctx"
	// Ed448 identifies pure Ed448 with an empty context.
	Ed448 = "http://www.w3.org/2021/04/xmldsig-more#eddsa-ed448"
	// Ed448ph identifies Ed448 with a SHAKE256 prehash and an empty context.
	Ed448ph = "http://www.w3.org/2021/04/xmldsig-more#eddsa-ed448ph"
)

// Additional RFC 9231 identifiers require explicit signature and digest
// allowlists. Fixed PSS uses MGF1 with the same hash and a digest-sized salt.
const (
	SHA224            = lexicon.DigestSHA224
	RSASHA224         = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha224"
	HMACSHA224        = "http://www.w3.org/2001/04/xmldsig-more#hmac-sha224"
	ECDSASHA224       = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha224"
	RSAPSSSHA224      = "http://www.w3.org/2007/05/xmldsig-more#sha224-rsa-MGF1"
	SHA3Bits224       = "http://www.w3.org/2007/05/xmldsig-more#sha3-224"
	RSAPSSSHA3Bits224 = "http://www.w3.org/2007/05/xmldsig-more#sha3-224-rsa-MGF1"
	ECDSASHA3Bits224  = "http://www.w3.org/2021/04/xmldsig-more#ecdsa-sha3-224"
	SHA3Bits256       = "http://www.w3.org/2007/05/xmldsig-more#sha3-256"
	RSAPSSSHA3Bits256 = "http://www.w3.org/2007/05/xmldsig-more#sha3-256-rsa-MGF1"
	ECDSASHA3Bits256  = "http://www.w3.org/2021/04/xmldsig-more#ecdsa-sha3-256"
	SHA3Bits384       = "http://www.w3.org/2007/05/xmldsig-more#sha3-384"
	RSAPSSSHA3Bits384 = "http://www.w3.org/2007/05/xmldsig-more#sha3-384-rsa-MGF1"
	ECDSASHA3Bits384  = "http://www.w3.org/2021/04/xmldsig-more#ecdsa-sha3-384"
	SHA3Bits512       = "http://www.w3.org/2007/05/xmldsig-more#sha3-512"
	RSAPSSSHA3Bits512 = "http://www.w3.org/2007/05/xmldsig-more#sha3-512-rsa-MGF1"
	ECDSASHA3Bits512  = "http://www.w3.org/2021/04/xmldsig-more#ecdsa-sha3-512"
)

var (
	// ErrStructure reports invalid XMLDSig structure.
	ErrStructure = errors.New("invalid XMLDSig structure")
	// ErrPolicy reports XMLDSig policy violation.
	ErrPolicy = errors.New("XMLDSig policy violation")
	// ErrAlgorithm reports unsupported XMLDSig algorithm.
	ErrAlgorithm = errors.New("unsupported XMLDSig algorithm")
	// ErrReference reports invalid XMLDSig reference.
	ErrReference = errors.New("invalid XMLDSig reference")
	// ErrSignature reports invalid XMLDSig signature value.
	ErrSignature = errors.New("invalid XMLDSig signature value")
	// ErrDigest reports XMLDSig reference digest mismatch.
	ErrDigest = errors.New("XMLDSig reference digest mismatch")
	// ErrKey reports invalid or missing trusted key.
	ErrKey = errors.New("invalid or missing trusted key")
)

func hashForDigest(uri string) (crypto.Hash, error) {
	switch uri {
	case RIPEMD160:
		if fips140.Enabled() {
			return 0, ErrPolicy
		}

		return crypto.RIPEMD160, nil
	case SHA1:
		if fips140.Enabled() {
			return 0, fmt.Errorf("%w: legacy SHA-1 is disabled in FIPS mode", ErrPolicy)
		}

		return crypto.SHA1, nil
	case SHA224:
		return crypto.SHA224, nil
	case SHA3Bits224:
		return crypto.SHA3_224, nil
	case SHA3Bits256:
		return crypto.SHA3_256, nil
	case SHA3Bits384:
		return crypto.SHA3_384, nil
	case SHA3Bits512:
		return crypto.SHA3_512, nil
	case SHA256:
		return crypto.SHA256, nil
	case SHA384:
		return crypto.SHA384, nil
	case SHA512:
		return crypto.SHA512, nil
	}

	return 0, fmt.Errorf("%w: digest %q", ErrAlgorithm, uri)
}

func signatureAlgorithm(uri string) (crypto.Hash, bool, error) {
	switch uri {
	case Poly1305:
		if fips140.Enabled() {
			return 0, false, ErrPolicy
		}

		return 0, false, nil
	case HMACRIPEMD160:
		h, err := hashForDigest(RIPEMD160)
		return h, false, err
	case DSASHA256:
		if fips140.Enabled() {
			return 0, false, fmt.Errorf("%w: DSA disabled in FIPS mode", ErrPolicy)
		}

		return crypto.SHA256, false, nil
	case DSASHA1, ECDSASHA1, RSASHA1, HMACSHA1:
		if fips140.Enabled() {
			return 0, false, fmt.Errorf("%w: legacy methods are disabled in FIPS mode", ErrPolicy)
		}

		return crypto.SHA1, uri == ECDSASHA1, nil
	case Ed25519:
		return 0, false, nil
	case Ed25519ctx, Ed448, Ed448ph:
		if fips140.Enabled() {
			return 0, false, fmt.Errorf("%w: %s is disabled in FIPS mode", ErrPolicy, uri)
		}

		// The provider accepts whole messages for all three variants and
		// performs any required prehash itself.
		return 0, false, nil
	case RSASHA224, RSAPSSSHA224, HMACSHA224:
		return crypto.SHA224, false, nil
	case ECDSASHA224:
		return crypto.SHA224, true, nil
	case RSAPSSSHA3Bits224, ECDSASHA3Bits224:
		return crypto.SHA3_224, uri == ECDSASHA3Bits224, nil
	case RSAPSSSHA3Bits256, ECDSASHA3Bits256:
		return crypto.SHA3_256, uri == ECDSASHA3Bits256, nil
	case RSAPSSSHA3Bits384, ECDSASHA3Bits384:
		return crypto.SHA3_384, uri == ECDSASHA3Bits384, nil
	case RSAPSSSHA3Bits512, ECDSASHA3Bits512:
		return crypto.SHA3_512, uri == ECDSASHA3Bits512, nil
	case RSASHA256, RSAPSSSHA256, RSAPSS, HMACSHA256:
		return crypto.SHA256, false, nil
	case RSASHA384, RSAPSSSHA384, HMACSHA384:
		return crypto.SHA384, false, nil
	case RSASHA512, RSAPSSSHA512, HMACSHA512, Ed25519ph:
		return crypto.SHA512, false, nil
	case ECDSASHA256:
		return crypto.SHA256, true, nil
	case ECDSASHA384:
		return crypto.SHA384, true, nil
	case ECDSASHA512:
		return crypto.SHA512, true, nil
	}

	return 0, false, fmt.Errorf("%w: signature %q", ErrAlgorithm, uri)
}

func defaultSignature(key crypto.PublicKey) string {
	switch key.(type) {
	case ed25519.PublicKey:
		return Ed25519
	case ed448.PublicKey:
		return Ed448
	}

	if k, ok := key.(*ecdsa.PublicKey); ok && k != nil {
		switch k.Curve {
		case elliptic.P384():
			return ECDSASHA384
		case elliptic.P521():
			return ECDSASHA512
		default:
			return ECDSASHA256
		}
	}

	return RSASHA256
}

func validateKey(key crypto.PublicKey, p Policy) error {
	switch k := key.(type) {
	case *rsa.PublicKey:
		if k == nil || k.N == nil || k.N.Sign() <= 0 || k.N.BitLen() < p.MinRSABits || k.N.BitLen() > p.MaxRSABits || k.N.Bit(0) == 0 || k.E < minimumRSAExponent || k.E%2 == 0 || k.E > maximumRSAExponent {
			return fmt.Errorf("%w: RSA key outside policy", ErrKey)
		}
	case *ecdsa.PublicKey:
		if k == nil || k.Curve == nil {
			return fmt.Errorf("%w: incomplete ECDSA key", ErrKey)
		}

		if k.Curve != elliptic.P256() && k.Curve != elliptic.P384() && k.Curve != elliptic.P521() {
			return fmt.Errorf("%w: unsupported ECDSA curve", ErrKey)
		}

		if _, err := ecdsakey.PublicBytes(k); err != nil {
			return fmt.Errorf("%w: point not on curve", ErrKey)
		}
	case ed25519.PublicKey:
		if len(k) != ed25519.PublicKeySize {
			return fmt.Errorf("%w: Ed25519 public key size", ErrKey)
		}
	case ed448.PublicKey:
		if err := ed448key.ValidatePublicKey(k); err != nil {
			return fmt.Errorf("%w: invalid Ed448 public key", ErrKey)
		}
	case *dsa.PublicKey:
		if fips140.Enabled() {
			return fmt.Errorf("%w: legacy DSA is disabled in FIPS mode", ErrPolicy)
		}

		if signature.LegacyDSAKey(k) != nil && signature.DSASHA256Key(k) != nil {
			return fmt.Errorf("%w: invalid DSA public key", ErrKey)
		}
	default:
		return fmt.Errorf("%w: unsupported public key type", ErrKey)
	}

	return nil
}

func matchKeyAlgorithm(uri string, key crypto.PublicKey) error {
	_, ec, err := signatureAlgorithm(uri)
	if err != nil {
		return err
	}

	ok := false

	switch {
	case uri == Poly1305:
		return ErrKey
	case uri == Ed25519 || uri == Ed25519ph || uri == Ed25519ctx:
		_, ok = key.(ed25519.PublicKey)
	case uri == Ed448 || uri == Ed448ph:
		_, ok = key.(ed448.PublicKey)
	case uri == DSASHA1 || uri == DSASHA256:
		k, isDSA := key.(*dsa.PublicKey)
		ok = isDSA && k != nil && k.Q != nil && ((uri == DSASHA1 && k.Q.BitLen() == 160) || (uri == DSASHA256 && k.Q.BitLen() == 256))
	case ec:
		_, ok = key.(*ecdsa.PublicKey)
	default:
		_, ok = key.(*rsa.PublicKey)
	}

	if !ok {
		return fmt.Errorf("%w: algorithm/key mismatch", ErrKey)
	}

	return nil
}

func isPSS(uri string) bool {
	switch uri {
	case RSAPSSSHA224, RSAPSSSHA256, RSAPSSSHA384, RSAPSSSHA512,
		RSAPSSSHA3Bits224, RSAPSSSHA3Bits256, RSAPSSSHA3Bits384, RSAPSSSHA3Bits512:
		return true
	}

	return false
}

func signPreparedValue(ctx context.Context, uri string, signer crypto.Signer, pub crypto.PublicKey, h crypto.Hash, edContext string, digest []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	if uri == DSASHA1 || uri == ECDSASHA1 {
		return nil, fmt.Errorf("%w: legacy signature generation is disabled", ErrPolicy)
	}

	var opts crypto.SignerOpts = h

	switch {
	case isPSS(uri):
		opts = &rsa.PSSOptions{SaltLength: h.Size(), Hash: h}
	case uri == Ed25519ctx:
		if err := requireEd25519Context(edContext); err != nil {
			return nil, err
		}

		opts = &ed25519.Options{Context: edContext}
	case uri == Ed448:
		opts = ed448.SignerOptions{Scheme: ed448.ED448}
	case uri == Ed448ph:
		opts = ed448.SignerOptions{Scheme: ed448.ED448Ph}
	}

	raw, err := signature.SignDigest(ctx, signer, rand.Reader, digest, opts)
	if err == nil {
		err = ctx.Err()
	}

	if err != nil {
		return nil, fmt.Errorf("signer: %w", err)
	}

	if len(raw) > maximumSignatureBytes {
		return nil, fmt.Errorf("%w: signer output size", ErrSignature)
	}

	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		raw, err = encodeSignaturePair(raw, k.Params().N)
	case *dsa.PublicKey:
		raw, err = encodeSignaturePair(raw, k.Q)
	}

	if err != nil {
		return nil, err
	}
	// Do not release a document if an external signer returned a mismatched key,
	// algorithm, or malformed signature. This check is deliberately unconditional.
	if err := verifyPreparedValue(uri, pub, h, edContext, digest, raw); err != nil {
		return nil, fmt.Errorf("signer output: %w", err)
	}

	return bytes.Clone(raw), nil
}

func verifyPreparedValue(uri string, pub crypto.PublicKey, h crypto.Hash, edContext string, digest, sig []byte) error {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		var err error
		if isPSS(uri) {
			err = rsa.VerifyPSS(k, h, digest, sig, &rsa.PSSOptions{SaltLength: h.Size(), Hash: h})
		} else {
			err = rsa.VerifyPKCS1v15(k, h, digest, sig)
		}

		if err != nil {
			return fmt.Errorf("%w: RSA", ErrSignature)
		}
	case ed25519.PublicKey:
		opts := ed25519.Options{Hash: h}

		if uri == Ed25519ctx {
			if err := requireEd25519Context(edContext); err != nil {
				return err
			}

			opts.Context = edContext
		}

		if err := ed25519.VerifyWithOptions(k, digest, sig, &opts); err != nil {
			return fmt.Errorf("%w: Ed25519", ErrSignature)
		}
	case ed448.PublicKey:
		var verified bool

		switch uri {
		case Ed448:
			verified = ed448.Verify(k, digest, sig, "")
		case Ed448ph:
			verified = ed448.VerifyPh(k, digest, sig, "")
		}

		if !verified {
			return fmt.Errorf("%w: Ed448", ErrSignature)
		}
	case *ecdsa.PublicKey:
		n := (k.Params().BitSize + signatureOctetBits - 1) / signatureOctetBits
		if len(sig) != 2*n {
			return fmt.Errorf("%w: ECDSA must be fixed-width r || s", ErrSignature)
		}

		r, s := new(big.Int).SetBytes(sig[:n]), new(big.Int).SetBytes(sig[n:])
		if !ecdsa.Verify(k, digest, r, s) {
			return fmt.Errorf("%w: ECDSA", ErrSignature)
		}
	case *dsa.PublicKey:
		size := k.Q.BitLen() / signatureOctetBits
		if (uri != DSASHA1 || h != crypto.SHA1) && (uri != DSASHA256 || h != crypto.SHA256) || len(digest) != size || len(sig) != 2*size {
			return fmt.Errorf("%w: DSA requires fixed-width r || s", ErrSignature)
		}

		if !dsa.Verify(k, digest, new(big.Int).SetBytes(sig[:size]), new(big.Int).SetBytes(sig[size:])) {
			return fmt.Errorf("%w: DSA", ErrSignature)
		}
	default:
		return ErrKey
	}

	return nil
}

func encodeSignaturePair(raw []byte, order *big.Int) ([]byte, error) {
	var pair struct {
		R *big.Int
		S *big.Int
	}

	rest, err := asn1.Unmarshal(raw, &pair)
	if err != nil || len(rest) != 0 || pair.R == nil || pair.S == nil || pair.R.Sign() <= 0 || pair.S.Sign() <= 0 || pair.R.Cmp(order) >= 0 || pair.S.Cmp(order) >= 0 {
		return nil, fmt.Errorf("%w: signer returned invalid DER signature", ErrSignature)
	}

	n := (order.BitLen() + signatureOctetBits - 1) / signatureOctetBits
	raw = make([]byte, 2*n)
	pair.R.FillBytes(raw[:n])
	pair.S.FillBytes(raw[n:])

	return raw, nil
}
