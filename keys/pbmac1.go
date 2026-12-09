package keys

import (
	"crypto/fips140"
	"crypto/sha256"
	"encoding/asn1"
	"math/bits"

	"golang.org/x/crypto/scrypt"

	"github.com/skarm/xmlsec/internal/der"
)

const (
	defaultScryptN = 32768
	defaultScryptR = 8
	defaultScryptP = 1

	// RFC 7914 uses 128 bytes per r for each ROMix block.
	scryptBlockBytes = 128
	// ROMix runs BlockMix twice per cost iteration, with 2*r Salsa20/8
	// invocations in each BlockMix.
	scryptSalsaCallsPerR = 4
)

func oidScrypt() asn1.ObjectIdentifier {
	return asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11591, 4, 11}
}

func normalizePBMAC1(options PKCS12Options) (PBMAC1Options, error) {
	mac := options.PBMAC1
	if options.ClassicMAC {
		if mac != (PBMAC1Options{}) {
			return PBMAC1Options{}, ErrPolicy
		}

		return mac, nil
	}

	if mac.Hash == 0 {
		mac.Hash = options.Encryption.Hash
	}

	if !sha2(mac.Hash) && !sha3(mac.Hash) {
		return PBMAC1Options{}, ErrPolicy
	}

	if mac.Scrypt == nil {
		if mac.PBKDF2Hash == 0 {
			mac.PBKDF2Hash = options.Encryption.Hash
		}

		if !sha2(mac.PBKDF2Hash) && !sha3(mac.PBKDF2Hash) {
			return PBMAC1Options{}, ErrPolicy
		}

		return mac, nil
	}

	if mac.PBKDF2Hash != 0 || fips140.Enabled() {
		return PBMAC1Options{}, ErrPolicy
	}

	cost := *mac.Scrypt
	if cost.N == 0 {
		cost.N = defaultScryptN
	}

	if cost.R == 0 {
		cost.R = defaultScryptR
	}

	if cost.P == 0 {
		cost.P = defaultScryptP
	}

	if !validScryptCost(cost) {
		return PBMAC1Options{}, ErrPolicy
	}

	mac.Scrypt = &cost

	return mac, nil
}

func derivePBMAC1Key(state *passwordState, kdf asn1.RawValue, macSize int) ([]byte, error) {
	oid, params, err := algorithm(kdf)
	if err != nil {
		return nil, err
	}

	switch {
	case oid.Equal(oidPBKDF2()):
		kdf, err := parsePBKDF2(params, macSize, true)
		if err != nil {
			return nil, err
		}

		if (!sha2(kdf.hash) && !sha3(kdf.hash)) || !validPBMAC1KeySize(state, kdf.keyBytes, macSize) {
			return nil, ErrPolicy
		}

		return state.derive(kdf.hash, kdf.salt, kdf.iterations, kdf.keyBytes)
	case oid.Equal(oidScrypt()):
		salt, cost, size, err := parseScrypt(params)
		if err != nil {
			return nil, err
		}

		if !validPBMAC1KeySize(state, size, macSize) {
			return nil, ErrPolicy
		}

		return state.deriveScrypt(salt, cost, size)
	default:
		return nil, ErrPolicy
	}
}

func validPBMAC1KeySize(state *passwordState, size, macSize int) bool {
	return size == macSize || state.allowNonDefaultMACKeyLength &&
		size >= minimumNonDefaultMACKeyBytes && size <= maximumDerivedKeyBytes
}

func encodePBMAC1Algorithm(state *passwordState, salt []byte, config PBMAC1Options, iterations int) (key, alg []byte, err error) {
	size := config.Hash.Size()

	var kdf []byte

	if config.Scrypt == nil {
		key, err = state.derive(config.PBKDF2Hash, salt, iterations, size)
		kdf = kdfEncoding(salt, iterations, size, config.PBKDF2Hash)
	} else {
		key, err = state.deriveScrypt(salt, *config.Scrypt, size)
		kdf = scryptEncoding(salt, *config.Scrypt, size)
	}

	if err != nil {
		return nil, nil, err
	}

	return key, der.Seq(der.OID(oidPBMAC1()), der.Seq(kdf, hmacAlgorithm(config.Hash))), nil
}

// validScryptCost checks the RFC 7914 parameter relationships independent of
// the local work and memory limits applied before calling the implementation.
func validScryptCost(cost ScryptOptions) bool {
	const (
		maxParallelBlockProduct = 1<<30 - 1
		costBitsPerR            = 16
	)

	return cost.N > 1 && cost.N&(cost.N-1) == 0 && cost.R > 0 && cost.P > 0 &&
		cost.P <= maxParallelBlockProduct/cost.R &&
		cost.R >= (bits.Len(uint(cost.N))+costBitsPerR-1)/costBitsPerR
}

func (p *passwordState) scryptWork(cost ScryptOptions, size int) (int, error) {
	if fips140.Enabled() || !validScryptCost(cost) || size < 1 || size > maximumDerivedKeyBytes {
		return 0, ErrPolicy
	}

	if cost.N < p.limits.MinIterations || cost.N > p.limits.MaxIterations {
		return 0, ErrLimit
	}

	// Account for the exact bulk buffers allocated by golang.org/x/crypto:
	// V, both BlockMix buffers and the initial PBKDF2 buffer. Divide before
	// multiplying to avoid overflow on attacker-supplied INTEGERs.
	memoryBlocks := p.limits.MaxScryptMemoryBytes / scryptBlockBytes / cost.R
	if cost.N > memoryBlocks-2 || cost.P > memoryBlocks-2-cost.N {
		return 0, ErrLimit
	}

	// The initial PBKDF2 call needs 4*r*p SHA-256 output blocks; the final
	// call produces the requested key. The memory check bounds r*p before
	// this multiplication.
	lanes := cost.R * cost.P
	initialBlocks := scryptBlockBytes / sha256.Size * lanes
	finalBlocks := (size + sha256.Size - 1) / sha256.Size
	mixCallsPerCost := scryptSalsaCallsPerR * lanes

	available := p.remaining - initialBlocks - finalBlocks
	if available < 0 || mixCallsPerCost > available/cost.N {
		return 0, ErrLimit
	}

	return cost.N*mixCallsPerCost + initialBlocks + finalBlocks, nil
}

func (p *passwordState) deriveScrypt(salt []byte, cost ScryptOptions, size int) ([]byte, error) {
	if err := p.ctx.Err(); err != nil {
		return nil, err
	}

	if len(salt) < minimumSaltBytes || len(salt) > maximumSaltBytes {
		return nil, ErrPolicy
	}

	work, err := p.scryptWork(cost, size)
	if err != nil {
		return nil, err
	}

	p.remaining -= work

	// The implementation is synchronous. A canceled operation discards the
	// key when this bounded call returns.
	key, err := scrypt.Key(p.password, salt, cost.N, cost.R, cost.P, size)
	if cancelErr := p.ctx.Err(); cancelErr != nil {
		clear(key)

		return nil, cancelErr
	}

	if err != nil {
		return nil, ErrPolicy
	}

	return key, nil
}

func parseScrypt(params asn1.RawValue) (salt []byte, cost ScryptOptions, size int, err error) {
	// RFC 7914 permits omitting keyLength in other contexts; PBMAC1
	// requires it, so this profile expects all five fields.
	const scryptFields = 5

	fields, err := der.Sequence(params, scryptFields, scryptFields)
	if err != nil || !der.Is(fields[0], asn1.ClassUniversal, asn1.TagOctetString, false) {
		return nil, ScryptOptions{}, 0, ErrFormat
	}

	for i, target := range []*int{&cost.N, &cost.R, &cost.P, &size} {
		*target, err = integer(fields[i+1])
		if err != nil || *target < 1 {
			return nil, ScryptOptions{}, 0, ErrFormat
		}
	}

	if !validScryptCost(cost) {
		return nil, ScryptOptions{}, 0, ErrFormat
	}

	return fields[0].Bytes, cost, size, nil
}

func scryptEncoding(salt []byte, cost ScryptOptions, size int) []byte {
	params := der.Seq(der.Octets(salt), der.Int(cost.N), der.Int(cost.R), der.Int(cost.P), der.Int(size))

	return der.Seq(der.OID(oidScrypt()), params)
}
