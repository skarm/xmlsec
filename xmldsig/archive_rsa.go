package xmldsig

import (
	"bytes"
	"crypto/fips140"
	"crypto/rsa"

	"github.com/skarm/xmlsec/internal/nilcheck"
)

// Additional historical fixed methods from RFC 9231 section 2.3.10.
const (
	RSAPSSMD2       = archiveFixed + "md2-rsa-MGF1"
	RSAPSSMD5       = archiveFixed + "md5-rsa-MGF1"
	RSAPSSSHA1      = archiveFixed + "sha1-rsa-MGF1"
	RSAPSSRIPEMD128 = archiveFixed + "ripemd128-rsa-MGF1"
	RSAPSSRIPEMD160 = archiveFixed + "ripemd160-rsa-MGF1"
	RSAPSSWhirlpool = archiveFixed + "whirlpool-rsa-MGF1"
)

// ArchivePSS specifies the fixed hash and MGF1 digest, salt size in octets
// and trailer octet. Both digest operations must use Hash.
type ArchivePSS struct {
	Hash       string
	SaltLength int
	Trailer    byte
}

// ArchiveRSAProvider is a trusted external provider bound to a single key.
// A nil PSS argument denotes PKCS#1 v1.5. Implementations must reject all
// unsupported parameters and report any verification failure as an error.
type ArchiveRSAProvider interface {
	PublicRSA() *rsa.PublicKey
	SignRSA(method string, info []byte, pss *ArchivePSS) ([]byte, error)
	VerifyPSS(key *rsa.PublicKey, info, value []byte, pss ArchivePSS) error
}

func archiveRSAParams(method string) (*ArchivePSS, error) {
	switch method {
	case RSAMD5, RSARIPEMD160, RSAWhirlpool:
		return nil, nil
	case RSAPSSMD2:
		return &ArchivePSS{"MD2", 16, 0xbc}, nil
	case RSAPSSMD5:
		return &ArchivePSS{"MD5", 16, 0xbc}, nil
	case RSAPSSSHA1:
		return &ArchivePSS{"SHA-1", 20, 0xbc}, nil
	case RSAPSSRIPEMD128:
		return &ArchivePSS{"RIPEMD128", 16, 0xbc}, nil
	case RSAPSSRIPEMD160:
		return &ArchivePSS{"RIPEMD160", 20, 0xbc}, nil
	case RSAPSSWhirlpool:
		return &ArchivePSS{"Whirlpool", 64, 0xbc}, nil
	default:
		return nil, ErrAlgorithm
	}
}

// SignArchiveRSA obtains historical fixture octets from a provider. The
// signature is checked against the original input before release.
func SignArchiveRSA(info []byte, method string, provider ArchiveRSAProvider) ([]byte, error) {
	if fips140.Enabled() {
		return nil, ErrPolicy
	}

	if nilcheck.IsNil(provider) {
		return nil, ErrKey
	}

	params, err := archiveRSAParams(method)
	if err != nil {
		return nil, err
	}

	key := provider.PublicRSA()
	if err = validateKey(key, DefaultPolicy()); err != nil {
		return nil, err
	}

	value, err := provider.SignRSA(method, bytes.Clone(info), params)
	if err != nil {
		return nil, err
	}

	if params == nil {
		err = VerifyArchiveRSA(info, value, key, method)
	} else {
		err = VerifyArchivePSS(info, value, key, method, provider.VerifyPSS)
	}

	if err != nil {
		return nil, err
	}

	return bytes.Clone(value), nil
}

// VerifyArchivePSS requires a trusted provider enforcing the complete PSS
// parameters. No XML trust policy or reference checks are performed.
func VerifyArchivePSS(info, value []byte, key *rsa.PublicKey, method string, verify func(*rsa.PublicKey, []byte, []byte, ArchivePSS) error) error {
	if fips140.Enabled() {
		return ErrPolicy
	}

	params, err := archiveRSAParams(method)
	if err != nil || params == nil {
		return ErrAlgorithm
	}

	if verify == nil || validateKey(key, DefaultPolicy()) != nil {
		return ErrKey
	}

	if len(value) != key.Size() {
		return ErrSignature
	}

	return verify(key, info, value, *params)
}
