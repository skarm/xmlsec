package xmlenc

import (
	"bytes"
	"context"
	"crypto/fips140"
	"crypto/rand"
	"encoding/hex"
	"math/big"

	"filippo.io/bigmod"
)

// DHGroup selects the pinned prime, generator and subgroup used by a DH key.
type DHGroup uint16

const (
	// DH2048 uses the RFC 7919 appendix A.1 prime and generator 2^159.
	DH2048 DHGroup = 2048
	// DH3072 uses the RFC 7919 appendix A.2 prime and generator 2^159.
	DH3072 DHGroup = 3072

	// XML Encryption requires a generator of at least 160 bits. Raising the
	// RFC 7919 generator 2 to 159 preserves its prime order (q does not divide
	// 159). The resulting groups do not use the TLS wire parameters.
	dhGeneratorHex = "8000000000000000000000000000000000000000"
	dhPrimePrefix  = "FFFFFFFFFFFFFFFFADF85458A2BB4A9AAFDC5620273D3CF1" +
		"D8B9C583CE2D3695A9E13641146433FBCC939DCE249B3EF9" +
		"7D2FE363630C75D8F681B202AEC4617AD3DF1ED5D5FD6561" +
		"2433F51F5F066ED0856365553DED1AF3B557135E7F57C935" +
		"984F0C70E0E68B77E2A689DAF3EFE8721DF158A136ADE735" +
		"30ACCA4F483A797ABC0AB182B324FB61D108A94BB2C8E3FB" +
		"B96ADAB760D7F4681D4F42A3DE394DF4AE56EDE76372BB19" +
		"0B07A7C8EE0A6D709E02FCE1CDF7E2ECC03404CD28342F61" +
		"9172FE9CE98583FF8E4F1232EEF28183C3FE3B1B4C6FAD73" +
		"3BB5FCBC2EC22005C58EF1837D1683B2C6F34A26C1B2EFFA886B4238"
	dhPrime2048 = dhPrimePrefix + "61285C97FFFFFFFFFFFFFFFF"
	dhPrime3072 = dhPrimePrefix + "611FCFDCDE355B3B6519035BBC34F4DEF99C0238" +
		"61B46FC9D6E6C9077AD91D2691F7F7EE598CB0FAC186D91C" +
		"AEFE130985139270B4130C93BC437944F4FD4452E2D74DD3" +
		"64F2E21E71F54BFF5CAE82AB9C9DF69EE86D2BC522363A0D" +
		"ABC521979B0DEADA1DBF9A42D5C4484E0ABCD06BFA53DDEF" +
		"3C1B20EE3FD59D7C25E41D2B66C62E37FFFFFFFFFFFFFFFF"
	dhExponentBytes2048 = 32
	dhExponentBytes3072 = 40
	dhExponentHighBit   = 0x80
)

var (
	dhParameters2048 = newDHGroup(dhPrime2048, dhExponentBytes2048) //nolint:gochecknoglobals // Read-only domain with precomputed public arithmetic constants.
	dhParameters3072 = newDHGroup(dhPrime3072, dhExponentBytes3072) //nolint:gochecknoglobals // Read-only domain with precomputed public arithmetic constants.
)

type dhGroupParameters struct {
	prime, order, generator []byte
	modulus                 *bigmod.Modulus
	exponentBytes           int
}

func newDHGroup(hexPrime string, exponentBytes int) *dhGroupParameters {
	prime, err := hex.DecodeString(hexPrime)
	if err != nil {
		panic(err)
	}

	generator, err := hex.DecodeString(dhGeneratorHex)
	if err != nil {
		panic(err)
	}

	modulus, err := bigmod.NewModulus(prime)
	if err != nil {
		panic(err)
	}

	// The subgroup order is derived solely from the public safe prime.
	p := new(big.Int).SetBytes(prime)
	order := p.Rsh(p, 1).Bytes()

	return &dhGroupParameters{prime: prime, generator: generator, order: order, modulus: modulus, exponentBytes: exponentBytes}
}

func (g DHGroup) parameters() *dhGroupParameters {
	switch g {
	case DH2048:
		return dhParameters2048
	case DH3072:
		return dhParameters3072
	default:
		return nil
	}
}

// Parameters returns copies of the big-endian unsigned p, q and g values. An
// unknown group returns three nil slices.
func (g DHGroup) Parameters() (prime, order, generator []byte) {
	p := g.parameters()
	if p == nil {
		return nil, nil, nil
	}

	return bytes.Clone(p.prime), bytes.Clone(p.order), bytes.Clone(p.generator)
}

// DHPublicKey is an immutable, validated member of a pinned DH group.
type DHPublicKey struct {
	group DHGroup
	value []byte
}

// NewDHPublicKey validates a minimally encoded, unsigned big-endian public
// integer. It rejects values outside [2, p-2] and outside the order-q subgroup.
func NewDHPublicKey(group DHGroup, public []byte) (*DHPublicKey, error) {
	p := group.parameters()
	if p == nil || len(public) == 0 || len(public) > p.modulus.Size() || public[0] == 0 {
		return nil, ErrPolicy
	}

	y, err := bigmod.NewNat().SetBytes(public, p.modulus)
	if err != nil || y.IsOne() == 1 || y.IsMinusOne(p.modulus) == 1 || bigmod.NewNat().Exp(y, p.order, p.modulus).IsOne() != 1 {
		return nil, ErrPolicy
	}

	return &DHPublicKey{group: group, value: bytes.Clone(public)}, nil
}

// Group returns the public key's pinned group.
func (k *DHPublicKey) Group() DHGroup { return k.group }

// Bytes returns a copy of the minimally encoded, unsigned public integer.
func (k *DHPublicKey) Bytes() []byte { return bytes.Clone(k.value) }

// DHRecipient is a trusted application-owned private-key operation. PublicKey
// must correspond to the private operation. DH receives a validated public
// key and computes the order-q DH shared secret with constant-time arithmetic.
// It returns an owned big-endian result of exactly the modulus width, including
// leading zero bytes, and must honor context cancellation. The caller clears
// the returned buffer.
type DHRecipient interface {
	PublicKey() *DHPublicKey
	DH(context.Context, *DHPublicKey) ([]byte, error)
}

// DHPrivateKey is an immutable software DH key that implements DHRecipient.
type DHPrivateKey struct {
	public   *DHPublicKey
	exponent []byte
}

// GenerateDHKey generates a private key with 255 (DH2048) or 319 (DH3072)
// uniformly random exponent bits. The extra high bit fixes its width.
func GenerateDHKey(ctx context.Context, group DHGroup) (*DHPrivateKey, error) {
	p := group.parameters()
	if p == nil || ctx == nil || fips140.Enabled() {
		return nil, ErrPolicy
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	exponent := make([]byte, p.exponentBytes)
	defer clear(exponent)

	if _, err := rand.Read(exponent); err != nil {
		return nil, err
	}

	exponent[0] |= dhExponentHighBit

	key, err := NewDHPrivateKey(group, exponent)
	if cancelErr := ctx.Err(); cancelErr != nil && key != nil {
		clear(key.exponent)

		return nil, cancelErr
	}

	return key, err
}

// NewDHPrivateKey imports an unsigned, big-endian exponent generated with a
// cryptographic random source. The encoded width must be 32 bytes (DH2048) or
// 40 bytes (DH3072), with the most significant bit set.
func NewDHPrivateKey(group DHGroup, exponent []byte) (*DHPrivateKey, error) {
	p := group.parameters()
	if p == nil || fips140.Enabled() || len(exponent) != p.exponentBytes || exponent[0]&dhExponentHighBit == 0 {
		return nil, ErrPolicy
	}

	g, err := bigmod.NewNat().SetBytes(p.generator, p.modulus)
	if err != nil {
		return nil, ErrPolicy
	}

	x := bytes.Clone(exponent)
	y := bigmod.NewNat().Exp(g, x, p.modulus).Bytes(p.modulus)
	public := &DHPublicKey{group: group, value: bytes.TrimLeft(y, "\x00")}

	return &DHPrivateKey{public: public, exponent: x}, nil
}

// PublicKey returns the immutable public key corresponding to k.
func (k *DHPrivateKey) PublicKey() *DHPublicKey {
	if k == nil {
		return nil
	}

	return k.public
}

// DH derives the modulus-width shared secret for a validated peer key.
func (k *DHPrivateKey) DH(ctx context.Context, peer *DHPublicKey) ([]byte, error) {
	if ctx == nil || fips140.Enabled() || k == nil || k.public == nil || peer == nil || peer.group != k.public.group || len(peer.value) == 0 {
		return nil, ErrPolicy
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	p := peer.group.parameters()

	y, err := bigmod.NewNat().SetBytes(peer.value, p.modulus)
	if err != nil {
		return nil, ErrPolicy
	}

	// Exp iterates over every encoded exponent byte and uses masked table
	// selection. The exponent length is fixed by the public group.
	shared := bigmod.NewNat().Exp(y, k.exponent, p.modulus)
	defer clear(shared.Bits())

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	return shared.Bytes(p.modulus), nil
}

func (p *dhGroupParameters) validSecret(secret []byte) bool {
	if len(secret) != p.modulus.Size() {
		return false
	}

	z := bigmod.NewNat()
	defer func() { clear(z.Bits()) }()

	if _, err := z.SetBytes(secret, p.modulus); err != nil {
		return false
	}

	return z.IsZero()|z.IsOne()|z.IsMinusOne(p.modulus) == 0
}
