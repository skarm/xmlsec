package xmldsig

import (
	"bytes"
	"crypto"
	"crypto/fips140"
)

// Optional ESIGN signature methods from RFC 9231 §2.3.7.
const (
	ESIGNSHA1   = "http://www.w3.org/2001/04/xmldsig-more#esign-sha1"
	ESIGNSHA224 = "http://www.w3.org/2001/04/xmldsig-more#esign-sha224"
	ESIGNSHA256 = "http://www.w3.org/2001/04/xmldsig-more#esign-sha256"
	ESIGNSHA384 = "http://www.w3.org/2001/04/xmldsig-more#esign-sha384"
	ESIGNSHA512 = "http://www.w3.org/2001/04/xmldsig-more#esign-sha512"
)

// ESIGNSigner signs the original canonical octets using a trusted external
// IEEE 1363a ESIGN provider. The provider owns the key, hashes the message
// using the supplied hash and returns the raw signature.
type ESIGNSigner func(hash crypto.Hash, signedInfo []byte) ([]byte, error)

// ESIGNVerifier verifies a raw signature using a trusted external IEEE 1363a
// ESIGN provider. It must enforce the selected hash, key and signature length
// and return a non-nil error on any verification failure.
type ESIGNVerifier func(hash crypto.Hash, signedInfo, signature []byte) error

// SignESIGN returns raw SignatureValue bytes for an explicitly selected
// compatibility method outside FIPS mode. Callers must bind the method to
// canonical SignedInfo and enforce their own policy, especially for SHA-1.
func SignESIGN(method string, signedInfo []byte, sign ESIGNSigner) ([]byte, error) {
	h, err := esignHash(method)
	if err != nil {
		return nil, err
	}

	if sign == nil {
		return nil, ErrKey
	}

	value, err := sign(h, bytes.Clone(signedInfo))
	if err != nil {
		return nil, err
	}

	if len(value) == 0 {
		return nil, ErrSignature
	}

	return bytes.Clone(value), nil
}

// VerifyESIGN checks a decoded SignatureValue for a caller-approved method
// outside FIPS mode. The caller must bind the method to canonical SignedInfo
// and validate the XML structure and references separately.
func VerifyESIGN(method string, signedInfo, value []byte, verify ESIGNVerifier) error {
	h, err := esignHash(method)
	if err != nil {
		return err
	}

	if verify == nil {
		return ErrKey
	}

	if len(value) == 0 {
		return ErrSignature
	}

	return verify(h, bytes.Clone(signedInfo), bytes.Clone(value))
}

func esignHash(method string) (crypto.Hash, error) {
	if fips140.Enabled() {
		return 0, ErrPolicy
	}

	switch method {
	case ESIGNSHA1:
		return crypto.SHA1, nil
	case ESIGNSHA224:
		return crypto.SHA224, nil
	case ESIGNSHA256:
		return crypto.SHA256, nil
	case ESIGNSHA384:
		return crypto.SHA384, nil
	case ESIGNSHA512:
		return crypto.SHA512, nil
	default:
		return 0, ErrAlgorithm
	}
}
