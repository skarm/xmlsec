package xmlenc

import (
	"bytes"
	"context"
	"crypto"
	"crypto/fips140"
	"crypto/pbkdf2"
	"strconv"
	"strings"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/tree"
)

// PBKDF2 is the XML Encryption 1.1 password-based key derivation method URI.
const PBKDF2 = Namespace11 + "pbkdf2"

const (
	pbkdf2PRFSHA1           = SignatureNamespace + "hmac-sha1"
	pbkdf2PRFSHA224         = "http://www.w3.org/2001/04/xmldsig-more#hmac-sha224"
	pbkdf2PRFSHA256         = "http://www.w3.org/2001/04/xmldsig-more#hmac-sha256"
	pbkdf2PRFSHA384         = "http://www.w3.org/2001/04/xmldsig-more#hmac-sha384"
	pbkdf2PRFSHA512         = "http://www.w3.org/2001/04/xmldsig-more#hmac-sha512"
	minimumPBKDF2SaltBytes  = 8
	maximumPBKDF2SaltBytes  = 64
	maximumPBKDF2NumberText = 32
	minimumFIPSOnlySalt     = 16
	minimumFIPSOnlyPassword = 14
	maximumPBKDF2Iterations = 2_000_000
	maximumPBKDF2Work       = 4_000_000
)

const (
	namePBKDF2Params    = "PBKDF2-params"
	namePBKDF2Salt      = "Salt"
	namePBKDF2Specified = "Specified"
	namePBKDF2OtherSalt = "OtherSource"
	namePBKDF2Count     = "IterationCount"
	namePBKDF2KeyLength = "KeyLength"
	namePBKDF2PRF       = "PRF"
)

// PBKDF2Parameters supplies the caller-selected XML Encryption 1.1 PBKDF2
// context. Salt must be supplied explicitly. Applications generating new
// encrypted messages should provide a fresh random salt and choose a password
// and work factor appropriate to their use.
type PBKDF2Parameters struct {
	// Salt is a specified salt of 8 to 64 bytes (at least 16 in strict Go FIPS mode).
	Salt []byte
	// Iterations is the explicit iteration count, between 1 and 2,000,000.
	Iterations int
	// KeyBytes is the derived key length in octets. It must match the consumer
	// algorithm. This profile supports 16-, 24- and 32-byte keys.
	KeyBytes int
	// PRF is an XML Signature HMAC method URI. Empty selects HMAC-SHA-256.
	// HMAC-SHA-224, SHA-384 and SHA-512 are also supported.
	PRF string
	// AllowLegacy explicitly permits HMAC-SHA-1 when selected by PRF.
	// Go FIPS mode disallows SHA-1 even when this flag is set.
	AllowLegacy bool
}

// DerivePBKDF2Key derives an owned AES-sized key from 1 to 1024 caller-supplied
// password octets. Strict Go FIPS mode requires at least 14 password octets.
// It uses the Go PBKDF2 implementation synchronously, with cancellation checked
// before and after the bounded operation. Input slices must remain unchanged
// during the call.
func DerivePBKDF2Key(ctx context.Context, password []byte, parameters PBKDF2Parameters) ([]byte, error) {
	if ctx == nil {
		return nil, ErrPolicy
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	prf, _, err := parameters.validate()
	if err != nil {
		return nil, err
	}

	if !validPBKDF2Password(password) {
		return nil, ErrPolicy
	}

	key, err := pbkdf2.Key(prf.New, string(password), parameters.Salt, parameters.Iterations, parameters.KeyBytes)
	if canceled := ctx.Err(); canceled != nil {
		clear(key)
		return nil, canceled
	}

	if err != nil {
		clear(key)
		return nil, ErrPolicy
	}

	return key, nil
}

func (p PBKDF2Parameters) validate() (crypto.Hash, int, error) {
	if !sessionKeySize(p.KeyBytes) || p.Iterations < 1 || p.Iterations > maximumPBKDF2Iterations ||
		len(p.Salt) < minimumPBKDF2SaltBytes || len(p.Salt) > maximumPBKDF2SaltBytes ||
		fips140.Enforced() && len(p.Salt) < minimumFIPSOnlySalt {
		return 0, 0, ErrPolicy
	}

	var hash crypto.Hash

	switch p.prfURI() {
	case pbkdf2PRFSHA1:
		if !p.AllowLegacy || fips140.Enabled() {
			return 0, 0, ErrPolicy
		}

		hash = crypto.SHA1
	case pbkdf2PRFSHA224:
		hash = crypto.SHA224
	case pbkdf2PRFSHA256:
		hash = crypto.SHA256
	case pbkdf2PRFSHA384:
		hash = crypto.SHA384
	case pbkdf2PRFSHA512:
		hash = crypto.SHA512
	default:
		return 0, 0, ErrPolicy
	}

	if !hash.Available() {
		return 0, 0, ErrPolicy
	}

	// PBKDF2 performs Iterations evaluations per digest-sized output block.
	blocks := (p.KeyBytes + hash.Size() - 1) / hash.Size()

	return hash, p.Iterations * blocks, nil
}

func (p PBKDF2Parameters) prfURI() string {
	if p.PRF == "" {
		return pbkdf2PRFSHA256
	}

	return p.PRF
}

func validPBKDF2Password(password []byte) bool {
	return len(password) != 0 && len(password) <= maximumGraphSecretBytes &&
		(!fips140.Enforced() || len(password) >= minimumFIPSOnlyPassword)
}

func encodePBKDF2Parameters(ctx context.Context, p PBKDF2Parameters) (*tree.Node, error) {
	if _, _, err := p.validate(); err != nil {
		return nil, err
	}

	method := newElement(Namespace11, prefixXEnc11, nameKeyDerivationMethod)
	setAttribute(method, lexicon.SecurityAttrAlgorithm, PBKDF2)

	params := newElement(Namespace11, prefixXEnc11, namePBKDF2Params)
	salt := newElement(Namespace11, prefixXEnc11, namePBKDF2Salt)
	specified := newElement(Namespace11, prefixXEnc11, namePBKDF2Specified)

	encoded, err := tree.EncodeBase64(ctx, p.Salt)
	if err != nil {
		return nil, err
	}

	appendChild(specified, &tree.Node{Kind: tree.TextNode, Data: encoded})
	appendChild(salt, specified)
	appendChild(params, salt)
	appendChild(params, pbkdf2IntegerNode(namePBKDF2Count, p.Iterations))
	appendChild(params, pbkdf2IntegerNode(namePBKDF2KeyLength, p.KeyBytes))

	prf := newElement(Namespace11, prefixXEnc11, namePBKDF2PRF)
	setAttribute(prf, lexicon.SecurityAttrAlgorithm, p.prfURI())
	appendChild(params, prf)
	appendChild(method, params)

	return method, ctx.Err()
}

func pbkdf2IntegerNode(name string, value int) *tree.Node {
	node := newElement(Namespace11, prefixXEnc11, name)
	appendChild(node, &tree.Node{Kind: tree.TextNode, Data: strconv.Itoa(value)})

	return node
}

func decodePBKDF2Parameters(ctx context.Context, method document.Element) (PBKDF2Parameters, error) {
	var parameters PBKDF2Parameters
	if method.Name() != elementName(Namespace11, nameKeyDerivationMethod) || !matchesMethod(method, PBKDF2, false) {
		return parameters, ErrFormat
	}

	wrapper, err := childElements(method, elementName(Namespace11, namePBKDF2Params))
	if err != nil || !exactAttributes(wrapper[0]) {
		return parameters, ErrFormat
	}

	fields, err := childElements(wrapper[0], elementName(Namespace11, namePBKDF2Salt),
		elementName(Namespace11, namePBKDF2Count), elementName(Namespace11, namePBKDF2KeyLength), elementName(Namespace11, namePBKDF2PRF))
	if err != nil {
		return parameters, err
	}

	parameters.Salt, err = decodePBKDF2Salt(ctx, fields[0])
	if err != nil {
		return parameters, err
	}

	parameters.Iterations, err = pbkdf2PositiveInteger(fields[1], maximumPBKDF2Iterations)
	if err != nil {
		return parameters, err
	}

	parameters.KeyBytes, err = pbkdf2PositiveInteger(fields[2], aes256KeyBytes)
	if err != nil {
		return parameters, err
	}

	prf := fields[3]
	if !graphAttributes(prf, lexicon.SecurityAttrAlgorithm) || len(prf.Children()) != 0 || !graphStructuralText(prf) {
		return parameters, ErrFormat
	}

	parameters.PRF = attributeValue(prf, lexicon.SecurityAttrAlgorithm)
	if parameters.PRF == "" {
		if graphHasAttribute(prf, lexicon.SecurityAttrAlgorithm) {
			return parameters, ErrFormat
		}

		// In the XML grammar PRF is required but its Algorithm is optional.
		// Its omitted algorithm takes the PKCS #5 SHA-1 default, which still
		// requires explicit authorization and parameter matching by the caller.
		parameters.PRF = pbkdf2PRFSHA1
	}

	return parameters, ctx.Err()
}

func decodePBKDF2Salt(ctx context.Context, element document.Element) ([]byte, error) {
	if !exactAttributes(element) || !graphStructuralText(element) {
		return nil, ErrFormat
	}

	children := element.Children()
	if len(children) != 1 {
		return nil, ErrFormat
	}

	specified := children[0]
	if specified.Name() == elementName(Namespace11, namePBKDF2OtherSalt) {
		return nil, ErrPolicy
	}

	if specified.Name() != elementName(Namespace11, namePBKDF2Specified) || !exactAttributes(specified) || len(specified.Children()) != 0 {
		return nil, ErrFormat
	}

	return decodeBase64Text(ctx, specified, maximumPBKDF2SaltBytes)
}

func pbkdf2PositiveInteger(element document.Element, maximum int) (int, error) {
	if !exactAttributes(element) || len(element.Children()) != 0 {
		return 0, ErrFormat
	}

	text := strings.Trim(element.Text(), lexicon.XMLWhitespace)
	if len(text) > maximumPBKDF2NumberText {
		return 0, ErrPolicy
	}

	value, err := strconv.Atoi(text)
	if err != nil || value < 1 {
		return 0, ErrFormat
	}

	if value > maximum {
		return 0, ErrPolicy
	}

	return value, nil
}

func samePBKDF2Parameters(actual, expected PBKDF2Parameters) bool {
	return actual.Iterations == expected.Iterations && actual.KeyBytes == expected.KeyBytes &&
		actual.prfURI() == expected.prfURI() && bytes.Equal(actual.Salt, expected.Salt)
}
