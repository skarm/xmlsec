package xmldsig

import (
	"crypto"
	"crypto/dsa" //nolint:staticcheck // #nosec G406 -- Archive conversion only.
	"crypto/ecdsa"
	"crypto/fips140"
	"crypto/hmac"
	"crypto/md5" // #nosec G501 -- RFC 9231 historical interchange only.
	"crypto/rsa"
	"math/big"

	"github.com/skarm/xmlsec/internal/nilcheck"
	"github.com/skarm/xmlsec/internal/signature"
)

// Historical identifiers are isolated from the XML signing and trust policies.
const (
	archiveMore    = "http://www.w3.org/2001/04/xmldsig-more#"
	archiveFixed   = "http://www.w3.org/2007/05/xmldsig-more#"
	MD5            = archiveMore + "md5"
	HMACMD5        = archiveMore + "hmac-md5"
	RSAMD5         = archiveMore + "rsa-md5"
	RSARIPEMD160   = archiveMore + "rsa-ripemd160"
	ECDSARIPEMD160 = archiveFixed + "ecdsa-ripemd160"
	ECDSAWhirlpool = archiveFixed + "ecdsa-whirlpool"
	RSAWhirlpool   = archiveFixed + "rsa-whirlpool"
)

// ArchiveMD5 reproduces the obsolete DigestValue octets for historical test data.
// Do not use this checksum to establish integrity.
func ArchiveMD5(data []byte) ([]byte, error) {
	if fips140.Enabled() {
		return nil, ErrPolicy
	}

	sum := md5.Sum(data) // #nosec G401 -- RFC 9231 section 2.1.1 fixture reproduction.

	return sum[:], nil
}

// ArchiveHMACMD5 returns historical SignatureValue octets, including the
// leftmost bits requested by HMACOutputLength. Zero selects the full tag.
// This diagnostic is outside the XMLDSig trust and generation policies.
func ArchiveHMACMD5(info, secret []byte, bits int) ([]byte, error) {
	if fips140.Enabled() {
		return nil, ErrPolicy
	}

	if len(secret) < md5.Size {
		return nil, ErrKey
	}

	if bits == 0 {
		bits = md5.Size * 8
	}

	if bits < 80 || bits > md5.Size*8 {
		return nil, ErrPolicy
	}

	mac := hmac.New(md5.New, secret)
	mac.Write(info)

	tag := mac.Sum(nil)[:(bits+7)/8]
	if rem := bits % 8; rem != 0 {
		tag[len(tag)-1] &= 0xff << (8 - rem)
	}

	return tag, nil
}

// VerifyArchivedRSA1024 checks a historical PKCS#1 signature on canonical
// SignedInfo only. It never authenticates references or establishes trust.
func VerifyArchivedRSA1024(info, value []byte, key *rsa.PublicKey, method string) error {
	if fips140.Enabled() {
		return ErrPolicy
	}

	if method != RSASHA1 && method != RSASHA256 {
		return ErrAlgorithm
	}

	p := DefaultPolicy()

	p.MinRSABits, p.MaxRSABits = 1024, 1024
	if err := validateKey(key, p); err != nil {
		return err
	}

	h, _, err := signatureAlgorithm(method)
	if err != nil {
		return err
	}

	return verifyPreparedValue(method, key, h, "", archiveHash(h, info), value)
}

func archiveHash(h crypto.Hash, info []byte) []byte {
	d := h.New()
	d.Write(info)

	return d.Sum(nil)
}

// ArchivePairSigner supplies an external DSA or ECDSA signature in DER.
// The implementation must bind the indicated method to its configured key.
type ArchivePairSigner interface {
	Public() crypto.PublicKey
	SignArchivePair(method string, signedInfo []byte) ([]byte, error)
}

// SignArchivePair converts an external signature into fixed-width XMLDSig
// r || s and verifies it before returning it. For fixture interchange only.
// It does not sign XML documents or select a method from untrusted input.
func SignArchivePair(info []byte, method string, provider ArchivePairSigner) ([]byte, error) {
	if fips140.Enabled() {
		return nil, ErrPolicy
	}

	if nilcheck.IsNil(provider) {
		return nil, ErrKey
	}

	key := provider.Public()

	order, err := archiveOrder(key, method)
	if err != nil {
		return nil, err
	}

	der, err := provider.SignArchivePair(method, append([]byte(nil), info...))
	if err != nil {
		return nil, err
	}

	if len(der) > maximumSignatureBytes {
		return nil, ErrSignature
	}

	raw, err := encodeSignaturePair(der, order)
	if err != nil {
		return nil, err
	}

	if err = VerifyArchivePair(info, raw, key, method); err != nil {
		return nil, err
	}

	return raw, nil
}

func archiveOrder(key crypto.PublicKey, method string) (*big.Int, error) {
	if fips140.Enabled() {
		return nil, ErrPolicy
	}

	switch method {
	case DSASHA1:
		k, ok := key.(*dsa.PublicKey)
		if !ok || k == nil || signature.LegacyDSAKey(k) != nil {
			return nil, ErrKey
		}

		return k.Q, nil
	case ECDSASHA1, ECDSARIPEMD160, ECDSAWhirlpool:
		k, ok := key.(*ecdsa.PublicKey)
		if !ok || validateKey(k, DefaultPolicy()) != nil {
			return nil, ErrKey
		}

		return k.Params().N, nil
	default:
		return nil, ErrAlgorithm
	}
}

// VerifyArchivePair checks only the raw historical value on canonical SignedInfo.
func VerifyArchivePair(info, value []byte, key crypto.PublicKey, method string) error {
	if _, err := archiveOrder(key, method); err != nil {
		return err
	}

	if method == ECDSAWhirlpool {
		digest, err := WhirlpoolDigest(info)
		if err != nil {
			return err
		}

		return verifyPreparedValue(method, key, 0, "", digest, value)
	}

	h := crypto.SHA1
	if method == ECDSARIPEMD160 {
		h = crypto.RIPEMD160
	}

	return verifyPreparedValue(method, key, h, "", archiveHash(h, info), value)
}

// VerifyArchiveRSA checks historical PKCS#1 v1.5 SignatureValue octets on
// canonical SignedInfo. The normal RSA key-size limits apply.
func VerifyArchiveRSA(info, value []byte, key *rsa.PublicKey, method string) error {
	if fips140.Enabled() {
		return ErrPolicy
	}

	if err := validateKey(key, DefaultPolicy()); err != nil {
		return err
	}

	var digest []byte

	switch method {
	case RSAMD5:
		digest = append([]byte("\x30\x20\x30\x0c\x06\x08\x2a\x86\x48\x86\xf7\x0d\x02\x05\x05\x00\x04\x10"), archiveHash(crypto.MD5, info)...)
	case RSARIPEMD160:
		digest = append([]byte("\x30\x21\x30\x09\x06\x05\x2b\x24\x03\x02\x01\x05\x00\x04\x14"), archiveHash(crypto.RIPEMD160, info)...)
	case RSAWhirlpool:
		sum, err := WhirlpoolDigest(info)
		if err != nil {
			return err
		}
		// RFC 9231 section 2.3.8 specifies the exact DigestInfo prefix.
		digest = append([]byte("\x30\x4e\x30\x0a\x06\x06\x28\xcf\x06\x03\x00\x37\x05\x00\x04\x40"), sum...)
	default:
		return ErrAlgorithm
	}

	return verifyPreparedValue(method, key, 0, "", digest, value)
}

// VerifyArchiveHMACMD5 compares an archival tag at the explicitly requested
// bit length. The diagnostic does not establish trust in a document.
func VerifyArchiveHMACMD5(info, value, secret []byte, bits int) error {
	tag, err := ArchiveHMACMD5(info, secret, bits)
	if err != nil {
		return err
	}

	if !hmac.Equal(tag, value) {
		return ErrSignature
	}

	return nil
}
