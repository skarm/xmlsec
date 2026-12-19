// Adapted from Jimmy Zelinskie (https://github.com/jzelinskie).
// Source: https://github.com/jzelinskie/whirlpool/tree/0675e54bb004
// SPDX-License-Identifier: BSD-3-Clause
// https://github.com/jzelinskie/whirlpool/blob/0675e54bb004/LICENSE

/*
Copyright (c) 2012, Jimmy Zelinskie
All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:
    * Redistributions of source code must retain the above copyright
      notice, this list of conditions and the following disclaimer.
    * Redistributions in binary form must reproduce the above copyright
      notice, this list of conditions and the following disclaimer in the
      documentation and/or other materials provided with the distribution.
    * Neither the name of the <organization> nor the
      names of its contributors may be used to endorse or promote products
      derived from this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND
ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL <COPYRIGHT HOLDER> BE LIABLE FOR ANY
DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
*/

// Package whirlpool implements the Whirlpool hash (ISO/IEC 10118-3:2004).
package whirlpool

import (
	"encoding/binary"
	"hash"
)

// whirlpool represents the partial evaluation of a checksum.
type whirlpool struct {
	bitLength [lengthBytes]byte       // Number of hashed bits.
	buffer    [wblockBytes]byte       // Buffer of data to be hashed.
	bufferPos int                     // Current byte location on buffer.
	hash      [digestBytes / 8]uint64 // Hash state.
}

// New returns a new hash.Hash computing the whirlpool checksum.
func New() hash.Hash {
	return new(whirlpool)
}

func (w *whirlpool) Reset() { *w = whirlpool{} }

func (w *whirlpool) Size() int {
	return digestBytes
}

func (w *whirlpool) BlockSize() int {
	return wblockBytes
}

// mix combines one byte from each word for both the key schedule and cipher.
func mix(words *[8]uint64, i uint) uint64 {
	return tables[0][words[i]>>56] ^
		tables[1][(words[(i+7)%8]>>48)&0xff] ^
		tables[2][(words[(i+6)%8]>>40)&0xff] ^
		tables[3][(words[(i+5)%8]>>32)&0xff] ^
		tables[4][(words[(i+4)%8]>>24)&0xff] ^
		tables[5][(words[(i+3)%8]>>16)&0xff] ^
		tables[6][(words[(i+2)%8]>>8)&0xff] ^
		tables[7][words[(i+1)%8]&0xff]
}

func (w *whirlpool) transform() {
	key := w.hash

	var state [8]uint64
	for i := range state {
		state[i] = binary.BigEndian.Uint64(w.buffer[8*i:]) ^ key[i]
	}
	// Keep the initial state for Miyaguchi-Preneel feed-forward.
	initial := state

	for _, constant := range roundConstants {
		var nextKey, nextState [8]uint64
		for i := range key {
			nextKey[i] = mix(&key, uint(i))
		}

		nextKey[0] ^= constant
		for i := range state {
			nextState[i] = mix(&state, uint(i)) ^ nextKey[i]
		}

		key, state = nextKey, nextState
	}

	for i := range state {
		w.hash[i] = initial[i] ^ state[i]
	}
}

// Write accepts whole bytes. Keep the 256-bit bit count separately from
// the number of unprocessed bytes. Convert before shifting on 32-bit hosts.
func (w *whirlpool) Write(p []byte) (int, error) {
	n := len(p)
	// Add the low five byte-count bits separately so the shift cannot overflow.
	last := len(w.bitLength) - 1
	low := uint64(w.bitLength[last]) + uint64(n&31)<<3
	w.bitLength[last] = byte(low & 255)
	carry := uint64(n)>>5 + low>>8

	for i := last - 1; i >= 0 && carry != 0; i-- {
		carry += uint64(w.bitLength[i])
		w.bitLength[i] = byte(carry & 255)
		carry >>= 8
	}

	for len(p) > 0 {
		used := copy(w.buffer[w.bufferPos:], p)
		w.bufferPos += used
		p = p[used:]

		if w.bufferPos == len(w.buffer) {
			w.transform()
			w.bufferPos = 0
		}
	}

	return n, nil
}

// Sum finalizes a copy so callers may continue writing.
func (w *whirlpool) Sum(in []byte) []byte {
	n := *w
	n.buffer[n.bufferPos] = 0x80
	n.bufferPos++
	clear(n.buffer[n.bufferPos:])

	if n.bufferPos > wblockBytes-lengthBytes {
		n.transform()
		clear(n.buffer[:])
	}

	copy(n.buffer[wblockBytes-lengthBytes:], n.bitLength[:])
	n.transform()

	var digest [digestBytes]byte
	for i, v := range n.hash {
		binary.BigEndian.PutUint64(digest[8*i:], v)
	}

	return append(in, digest[:]...)
}
