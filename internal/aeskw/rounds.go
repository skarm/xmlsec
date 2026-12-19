// RFC 3394 round functions adapted from github.com/knroy/go-xmlsec/xenc/keywrap.go
// at 038f602c093dcefd3c66f0022a243a9b67deb4ef.
// Copyright (c) 2026 Komol Nath Roy. MIT License.
//
// SPDX-License-Identifier: MIT
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.

// Package aeskw implements the RFC 3394 register rounds for AES key wrapping.
package aeskw

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
)

const (
	keyWrapBlockBytes = 8
	keyWrapRounds     = 6
)

// WrapRounds applies the shared RFC 3394 round function. Wrapped has an
// empty leading register followed by two or more key-data registers.
func WrapRounds(block cipher.Block, wrapped []byte, a uint64) {
	var buffer [aes.BlockSize]byte
	defer clear(buffer[:])

	var counter uint64

	for range keyWrapRounds {
		for offset := keyWrapBlockBytes; offset < len(wrapped); offset += keyWrapBlockBytes {
			counter++

			binary.BigEndian.PutUint64(buffer[:keyWrapBlockBytes], a)
			copy(buffer[keyWrapBlockBytes:], wrapped[offset:offset+keyWrapBlockBytes])
			block.Encrypt(buffer[:], buffer[:])
			a = binary.BigEndian.Uint64(buffer[:keyWrapBlockBytes]) ^ counter
			copy(wrapped[offset:offset+keyWrapBlockBytes], buffer[keyWrapBlockBytes:])
		}
	}

	binary.BigEndian.PutUint64(wrapped[:keyWrapBlockBytes], a)
}

// UnwrapRounds reverses the shared RFC 3394 rounds and returns the
// unverified integrity register. The caller must validate it before using out.
func UnwrapRounds(block cipher.Block, out, wrapped []byte) uint64 {
	copy(out, wrapped[keyWrapBlockBytes:])

	a := binary.BigEndian.Uint64(wrapped[:keyWrapBlockBytes])

	var buffer [aes.BlockSize]byte
	defer clear(buffer[:])

	counter := uint64(len(out) / keyWrapBlockBytes * keyWrapRounds)
	for range keyWrapRounds {
		for offset := len(out) - keyWrapBlockBytes; offset >= 0; offset -= keyWrapBlockBytes {
			binary.BigEndian.PutUint64(buffer[:keyWrapBlockBytes], a^counter)
			counter--

			copy(buffer[keyWrapBlockBytes:], out[offset:offset+keyWrapBlockBytes])
			block.Decrypt(buffer[:], buffer[:])
			a = binary.BigEndian.Uint64(buffer[:keyWrapBlockBytes])
			copy(out[offset:offset+keyWrapBlockBytes], buffer[keyWrapBlockBytes:])
		}
	}

	return a
}
