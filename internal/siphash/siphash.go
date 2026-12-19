// Written in 2012-2014 by Dmitry Chestnykh (https://github.com/dchest).
// Source: https://github.com/dchest/siphash/tree/v1.2.3
// SPDX-License-Identifier: CC0-1.0
//
// To the extent possible under law, the author have dedicated all copyright
// and related and neighboring rights to this software to the public domain
// worldwide. This software is distributed without any warranty.
// https://creativecommons.org/publicdomain/zero/1.0/legalcode

// Package siphash implements SipHash-2-4, a fast short-input PRF
// created by Jean-Philippe Aumasson and Daniel J. Bernstein.
package siphash

import (
	"encoding/binary"
	"hash"
	"math/bits"
)

const (
	// BlockSize is the block size of hash algorithm in bytes.
	BlockSize = 8

	// Size is the size of hash output in bytes.
	Size = 8
)

type digest struct {
	v0, v1, v2, v3 uint64          // state
	k0, k1         uint64          // two parts of key
	x              [BlockSize]byte // buffer for unprocessed bytes
	nx             int             // number of bytes in buffer x
	t              uint8           // message bytes counter (mod 256)
}

// New returns a streaming SipHash-2-4 for a 16-byte key.
func New(key []byte) hash.Hash64 {
	if len(key) != 16 {
		panic("siphash: expected a 16-byte key")
	}

	d := &digest{k0: binary.LittleEndian.Uint64(key), k1: binary.LittleEndian.Uint64(key[8:])}
	d.Reset()

	return d
}

func (d *digest) Reset() {
	d.v0 = d.k0 ^ 0x736f6d6570736575
	d.v1 = d.k1 ^ 0x646f72616e646f6d
	d.v2 = d.k0 ^ 0x6c7967656e657261
	d.v3 = d.k1 ^ 0x7465646279746573
	d.t = 0
	d.nx = 0
}

func (d *digest) Size() int { return Size }

func (d *digest) BlockSize() int { return BlockSize }

// Hash returns the SipHash-2-4 tag for a key given as two little-endian words.
func Hash(k0, k1 uint64, p []byte) uint64 {
	d := digest{k0: k0, k1: k1}
	d.Reset()
	_, _ = d.Write(p)

	return d.Sum64()
}

func (d *digest) Write(p []byte) (int, error) {
	n := len(p)

	d.t += uint8(n & 0xff)
	if d.nx != 0 {
		used := copy(d.x[d.nx:], p)

		d.nx += used
		if d.nx < BlockSize {
			return n, nil
		}

		d.compress(d.x[:])

		p = p[used:]
	}

	full := len(p) &^ (BlockSize - 1)
	d.compress(p[:full])
	d.nx = copy(d.x[:], p[full:])

	return n, nil
}

func round(v0, v1, v2, v3 uint64) (uint64, uint64, uint64, uint64) {
	v0 += v1
	v1 = bits.RotateLeft64(v1, 13) ^ v0
	v0 = bits.RotateLeft64(v0, 32)
	v2 += v3
	v3 = bits.RotateLeft64(v3, 16) ^ v2
	v0 += v3
	v3 = bits.RotateLeft64(v3, 21) ^ v0
	v2 += v1
	v1 = bits.RotateLeft64(v1, 17) ^ v2
	v2 = bits.RotateLeft64(v2, 32)

	return v0, v1, v2, v3
}

func (d *digest) compress(p []byte) {
	v0, v1, v2, v3 := d.v0, d.v1, d.v2, d.v3

	for len(p) >= BlockSize {
		m := binary.LittleEndian.Uint64(p)
		v0, v1, v2, v3 = round(v0, v1, v2, v3^m)
		v0, v1, v2, v3 = round(v0, v1, v2, v3)
		v0 ^= m
		p = p[BlockSize:]
	}

	d.v0, d.v1, d.v2, d.v3 = v0, v1, v2, v3
}

func (d *digest) Sum64() uint64 {
	final := *d
	clear(final.x[final.nx:])
	final.x[BlockSize-1] = final.t
	final.compress(final.x[:])

	v0, v1, v2, v3 := final.v0, final.v1, final.v2^0xff, final.v3
	for range 4 {
		v0, v1, v2, v3 = round(v0, v1, v2, v3)
	}

	return v0 ^ v1 ^ v2 ^ v3
}

func (d *digest) Sum(in []byte) []byte {
	return binary.LittleEndian.AppendUint64(in, d.Sum64())
}
