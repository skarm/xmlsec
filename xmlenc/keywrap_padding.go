package xmlenc

import (
	"crypto/aes"
	"crypto/subtle"
	"encoding/binary"
)

const (
	// Bound work and allocation in this byte-oriented key wrapping API.
	keyWrapPaddingMaxBytes = 64 << 10
	keyWrapPaddingAIV      = 0xa65959a600000000
	keyWrapPaddingMLIMask  = 1<<32 - 1
)

// WrapAESKeyWithPadding wraps key material with a 16-, 24-, or 32-byte AES
// key-encryption key using RFC 5649. It accepts key material from 1 byte
// through 64 KiB and returns newly allocated wrapped bytes. Invalid key
// lengths return ErrPolicy. This is a raw operation for applications whose
// protocol explicitly selects AES Key Wrap with Padding.
func WrapAESKeyWithPadding(kek, key []byte) ([]byte, error) {
	if len(key) == 0 || len(key) > keyWrapPaddingMaxBytes {
		return nil, ErrPolicy
	}

	block, err := aes.NewCipher(kek)
	if err != nil {
		return nil, ErrPolicy
	}

	dataBytes := (len(key) + keyWrapBlockBytes - 1) / keyWrapBlockBytes * keyWrapBlockBytes
	wrapped := make([]byte, keyWrapBlockBytes+dataBytes)
	copy(wrapped[keyWrapBlockBytes:], key)

	aiv := keyWrapPaddingAIV | uint64(len(key))
	if dataBytes == keyWrapBlockBytes {
		binary.BigEndian.PutUint64(wrapped, aiv)
		block.Encrypt(wrapped, wrapped)
	} else {
		wrapKeyRounds(block, wrapped, aiv)
	}

	return wrapped, nil
}

// UnwrapAESKeyWithPadding recovers RFC 5649 key material of up to 64 KiB
// with a 16-, 24-, or 32-byte AES key-encryption key. It returns newly
// allocated key bytes only after checking the integrity register, encoded
// length and zero padding. Invalid wrapped data returns ErrDecrypt and an
// invalid key-encryption key length returns ErrPolicy.
func UnwrapAESKeyWithPadding(kek, wrapped []byte) ([]byte, error) {
	if len(wrapped) < aes.BlockSize || len(wrapped) > keyWrapPaddingMaxBytes+keyWrapBlockBytes || len(wrapped)%keyWrapBlockBytes != 0 {
		return nil, ErrDecrypt
	}

	block, err := aes.NewCipher(kek)
	if err != nil {
		return nil, ErrPolicy
	}

	padded := make([]byte, len(wrapped)-keyWrapBlockBytes)

	var aiv uint64

	if len(wrapped) == aes.BlockSize {
		var buffer [aes.BlockSize]byte
		defer clear(buffer[:])

		block.Decrypt(buffer[:], wrapped)
		aiv = binary.BigEndian.Uint64(buffer[:keyWrapBlockBytes])
		copy(padded, buffer[keyWrapBlockBytes:])
	} else {
		aiv = unwrapKeyRounds(block, padded, wrapped)
	}

	size, valid := keyWrapPaddingSize(aiv, padded)
	if !valid {
		clear(padded)
		return nil, ErrDecrypt
	}

	return padded[:size:size], nil
}

func keyWrapPaddingSize(aiv uint64, padded []byte) (int, bool) {
	mli := aiv & keyWrapPaddingMLIMask
	// Compute a candidate length within the final eight bytes. Comparing
	// against the complete recovered AIV also checks the prefix and rejects
	// any MLI that falls outside that range, even if its low bits match.
	paddedSize := uint64(len(padded))
	padBytes := (paddedSize - mli) & (keyWrapBlockBytes - 1)
	paddingLen := int(padBytes)

	var recovered, expected [keyWrapBlockBytes]byte

	binary.BigEndian.PutUint64(recovered[:], aiv)
	binary.BigEndian.PutUint64(expected[:], keyWrapPaddingAIV|(paddedSize-padBytes))
	valid := subtle.ConstantTimeCompare(recovered[:], expected[:])

	for i := 1; i < keyWrapBlockBytes; i++ {
		inPadding := subtle.ConstantTimeLessOrEq(i, paddingLen)
		isZero := subtle.ConstantTimeByteEq(padded[len(padded)-i], 0)
		valid &= (1 - inPadding) | isZero
	}

	return len(padded) - paddingLen, valid == 1
}
