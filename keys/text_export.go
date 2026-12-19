package keys

import (
	"bytes"
	"context"
	"crypto"
	"crypto/aes"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"strings"

	"github.com/skarm/xmlsec/internal/lexicon"
)

// MarshalCertificatePEM validates and encodes the original signed DER.
// It does not evaluate trust or use mutable fields of the certificate.
func MarshalCertificatePEM(cert *x509.Certificate, limits Limits) ([]byte, error) {
	if cert == nil {
		return nil, ErrPolicy
	}

	checked, err := ParseCertificate(cert.Raw, limits)
	if err != nil {
		return nil, err
	}

	if !bytes.Equal(checked.Raw, cert.Raw) {
		return nil, ErrFormat
	}

	return encodeText(certificatePEMType, checked.Raw, limits)
}

// MarshalCRLPEM validates and encodes the original signed CRL as X509 CRL.
// It does not evaluate the issuer, signature or freshness.
func MarshalCRLPEM(crl *x509.RevocationList, limits Limits) ([]byte, error) {
	if crl == nil {
		return nil, ErrPolicy
	}

	checked, err := ParseCRL(crl.Raw, limits)
	if err != nil {
		return nil, err
	}

	if !bytes.Equal(checked.Raw, crl.Raw) {
		return nil, ErrFormat
	}

	return encodeText(crlPEMType, checked.Raw, limits)
}

// MarshalPrivatePEM exports an unencrypted PKCS#8 private key. The caller
// must protect the returned bytes and clear them after use.
func MarshalPrivatePEM(key crypto.Signer, limits Limits) ([]byte, error) {
	l, err := normalizeLimits(limits)
	if err != nil {
		return nil, err
	}

	raw, _, err := privateEncoding(key, l)
	if err != nil {
		return nil, err
	}
	defer clear(raw)

	return encodeText(lexicon.PEMPrivateKey, raw, l)
}

// MarshalEncryptedPrivatePEM emits a password-protected PKCS#8 PEM object.
func MarshalEncryptedPrivatePEM(ctx context.Context, key crypto.Signer, password []byte, options EncryptionOptions, limits Limits) ([]byte, error) {
	raw, err := MarshalEncryptedPrivate(ctx, key, password, options, limits)
	if err != nil {
		return nil, err
	}
	defer clear(raw)

	return encodeText(lexicon.PEMEncryptedPrivateKey, raw, limits)
}

func encodeText(label string, raw []byte, limits Limits) ([]byte, error) {
	l, err := normalizeLimits(limits)
	if err != nil {
		return nil, err
	}

	out := pem.EncodeToMemory(&pem.Block{Type: label, Bytes: raw})
	if len(out) > l.MaxInputBytes {
		clear(out)
		return nil, ErrLimit
	}

	return out, nil
}

// InspectEncryptedECPEM reads the legacy EC PRIVATE KEY framing only.
// The returned ciphertext has no integrity guarantee. This operation never
// decrypts the key or treats headers as trusted algorithm instructions.
func InspectEncryptedECPEM(data []byte, limits Limits) (*pem.Block, error) {
	l, err := normalizeLimits(limits)
	if err != nil {
		return nil, err
	}

	if len(data) > l.MaxInputBytes {
		return nil, ErrLimit
	}

	block, rest := pem.Decode(data)
	if block == nil || len(rest) != 0 {
		return nil, ErrFormat
	}

	canonical, err := EncodeEncryptedECPEM(block, l)
	if err != nil {
		return nil, err
	}

	if !bytes.Equal(bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n")), canonical) {
		return nil, ErrFormat
	}

	return block, nil
}

// EncodeEncryptedECPEM serializes an already encrypted AES-CBC EC block with
// separate Proc-Type and DEK-Info lines. Use MarshalEncryptedPrivatePEM for
// new password-protected keys.
func EncodeEncryptedECPEM(block *pem.Block, limits Limits) ([]byte, error) {
	l, err := normalizeLimits(limits)
	if err != nil {
		return nil, err
	}

	if block == nil || block.Type != ecPrivateKeyPEMType || len(block.Headers) != 2 || block.Headers["Proc-Type"] != "4,ENCRYPTED" || len(block.Bytes) == 0 || len(block.Bytes)%aes.BlockSize != 0 {
		return nil, ErrFormat
	}

	if len(block.Bytes) > l.MaxKeyBytes {
		return nil, ErrLimit
	}

	name, iv, ok := strings.Cut(block.Headers["DEK-Info"], ",")
	if !ok || len(iv) != 2*aes.BlockSize || name != "AES-128-CBC" && name != "AES-192-CBC" && name != "AES-256-CBC" {
		return nil, ErrFormat
	}

	if _, err := hex.DecodeString(iv); err != nil {
		return nil, ErrFormat
	}

	out := pem.EncodeToMemory(block)
	if len(out) > l.MaxInputBytes {
		return nil, ErrLimit
	}

	return out, nil
}
