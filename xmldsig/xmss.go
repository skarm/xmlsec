package xmldsig

import (
	"bytes"
	"context"
	"crypto/fips140"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"strings"

	"github.com/bwesterb/go-xmssmt"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/tree"
)

const (
	xmssNamespace = "http://www.w3.org/2021/04/xmldsig-more#"
	xmssOIDBytes  = 4
	xmssLastOID   = 21
	xmssMTLastOID = 56
)

// xmssKey is only created for the explicit verification APIs. The two
// registries reuse OID values, so the trusted method must identify the
// family independently of any untrusted XML.
type xmssKey struct {
	method     string
	wire       []byte
	prefix     []byte
	height     uint32
	indexBytes int
	size       int
}

// VerifyXMSSSignature checks a selected signature with an independently
// trusted RFC 9231 method and RFC 8391 public key (OID || root || public
// seed). AllowedSignatureMethods must be nil or contain only that method.
// The ordinary reference, coverage, transform and canonicalization policy
// still applies. The key fingerprint covers the complete wire key.
// This verification-only entry point is unavailable in FIPS mode.
func VerifyXMSSSignature(ctx context.Context, doc *document.Document, selected document.Element, method string, publicKey []byte, opt SignatureOptions) (*SignatureResult, error) {
	if allowed := opt.Policy.AllowedSignatureMethods; allowed != nil && (len(allowed) != 1 || allowed[0] != method) {
		return nil, ErrPolicy
	}

	key, err := newXMSSKey(ctx, method, publicKey)
	if err != nil {
		return nil, err
	}

	// The generic allowlist cannot activate XMSS. The precise pinned method
	// is checked directly by parseMethod during this operation only.
	opt.Policy.AllowedSignatureMethods = nil
	result, _, err := verifySignatureDetailed(ctx, doc, selected, signatureCredential{public: key}, opt)

	return result, err
}

// VerifyXMSSMessage verifies an RFC 8391 signature over exact message
// bytes. The trusted method and key have the same meaning as in
// VerifyXMSSSignature. This call does not check XML references.
func VerifyXMSSMessage(ctx context.Context, method string, publicKey, message, value []byte) error {
	key, err := newXMSSKey(ctx, method, publicKey)
	if err != nil {
		return err
	}

	if len(message) > defaultMaxCanonicalBytes {
		return ErrPolicy
	}

	if err := key.verify(message, value); err != nil {
		return err
	}

	return ctx.Err()
}

func newXMSSKey(ctx context.Context, method string, raw []byte) (*xmssKey, error) {
	if ctx == nil {
		return nil, ErrPolicy
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	if fips140.Enabled() {
		return nil, ErrAlgorithm
	}

	if len(raw) < xmssOIDBytes {
		return nil, ErrKey
	}

	mt := strings.HasPrefix(method, xmssNamespace+"xmssmt-")

	oid := binary.BigEndian.Uint32(raw)
	if oid == 0 || oid > xmssMTLastOID || !mt && oid > xmssLastOID {
		return nil, ErrKey
	}

	provider := xmssmt.NewContextFromOid(mt, oid)
	if provider == nil {
		return nil, ErrAlgorithm
	}

	fragment := strings.NewReplacer("_", "-", "/", "-").Replace(strings.ToLower(provider.Name()))
	if method != xmssNamespace+fragment {
		return nil, ErrAlgorithm
	}

	params := provider.Params()
	if len(raw) != xmssOIDBytes+2*int(params.N) {
		return nil, ErrKey
	}

	prefix, err := params.MarshalBinary()
	if err != nil || len(prefix) != xmssOIDBytes {
		return nil, ErrAlgorithm
	}

	width := xmssOIDBytes
	if mt {
		width = (int(params.FullHeight) + signatureOctetBits - 1) / signatureOctetBits
	}

	return &xmssKey{method: method, wire: bytes.Clone(raw), prefix: prefix, height: params.FullHeight, indexBytes: width, size: int(provider.SignatureSize())}, nil
}

func (key *xmssKey) parseMethod(node *tree.Node, policy Policy) (signatureSpec, error) {
	if key == nil {
		return parseSignatureMethod(node, policy)
	}

	children, err := structure(node, lexicon.DSigElementSignatureMethod, lexicon.SecurityAttrAlgorithm)
	if err != nil {
		return signatureSpec{}, err
	}

	uri, err := requiredAttribute(node, lexicon.SecurityAttrAlgorithm)
	if err != nil {
		return signatureSpec{}, err
	}

	if len(children) != 0 || uri != key.method {
		return signatureSpec{}, ErrAlgorithm
	}

	return signatureSpec{algorithm: uri}, nil
}

func (key *xmssKey) signatureLimit() int {
	if key == nil {
		return maximumSignatureBytes
	}

	return key.size
}

func (key *xmssKey) fingerprint() string {
	digest := sha256.Sum256(key.wire)
	return hex.EncodeToString(digest[:])
}

func (key *xmssKey) verify(message, value []byte) error {
	if len(value) != key.size {
		return ErrSignature
	}

	// Reject nonzero unused index bits before passing the wire signature
	// to the provider. The provider uses its own four-byte parameter prefix
	// on both objects, whereas the RFC places an OID on the public key only.
	var index [8]byte
	copy(index[len(index)-key.indexBytes:], value[:key.indexBytes])

	if binary.BigEndian.Uint64(index[:])>>key.height != 0 {
		return ErrSignature
	}

	public := append(bytes.Clone(key.prefix), key.wire[xmssOIDBytes:]...)
	signature := append(bytes.Clone(key.prefix), value...)

	valid, err := xmssmt.Verify(public, signature, message)
	if err != nil || !valid {
		return ErrSignature
	}

	return nil
}
