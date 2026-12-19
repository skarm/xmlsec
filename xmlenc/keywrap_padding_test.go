package xmlenc //nolint:testpackage // Constructs controlled invalid wrap registers.

import (
	"bytes"
	"crypto/aes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math"
	"strconv"
	"testing"
)

func TestRFC5649Vectors(t *testing.T) {
	t.Parallel()

	const kekHex = "5840df6e29b02af1ab493b705bf16ea1ae8338f4dcc176a8"

	for _, tt := range []struct {
		name string
		key  string
		want string
	}{
		{"twenty-octet key", "c37b7e6492584340bed12207808941155068f738", "138bdeaa9b8fa7fc61f97742e72248ee5ae6ae5360d1ae6a5f54f373fa543b6a"},
		{"seven-octet key", "466f7250617369", "afbeb0f07dfbf5419200f2ccb50bb24f"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			kek := hexInWrapTest(t, kekHex)
			key, want := hexInWrapTest(t, tt.key), hexInWrapTest(t, tt.want)
			wrapped, err := WrapAESKeyWithPadding(kek, key)
			if err != nil || !bytes.Equal(wrapped, want) {
				t.Fatalf("wrap = %x, %v; want %x", wrapped, err, want)
			}

			plain, err := UnwrapAESKeyWithPadding(kek, want)
			if err != nil || !bytes.Equal(plain, key) {
				t.Fatalf("unwrap = %x, %v; want %x", plain, err, key)
			}

			for i := range want {
				for bit := byte(1); bit != 0; bit <<= 1 {
					damaged := bytes.Clone(want)
					damaged[i] ^= bit
					if out, err := UnwrapAESKeyWithPadding(kek, damaged); out != nil || !errors.Is(err, ErrDecrypt) {
						t.Fatalf("accepted modified ciphertext at octet %d bit %x: %v", i, bit, err)
					}
				}
			}
		})
	}
}

func TestAESKeyWrapWithPaddingBoundaries(t *testing.T) {
	t.Parallel()

	for _, kekSize := range []int{aes128KeyBytes, aes192KeyBytes, aes256KeyBytes} {
		for _, dataSize := range []int{1, 7, 8, 9, 15, 16, 17, 24, 31, 32, keyWrapPaddingMaxBytes - 1, keyWrapPaddingMaxBytes} {
			name := strconv.Itoa(kekSize) + "/" + strconv.Itoa(dataSize)
			t.Run(name, func(t *testing.T) {
				t.Parallel()

				kek := bytes.Repeat([]byte{0xa5}, kekSize)
				key := bytes.Repeat([]byte{0xd7}, dataSize)
				// Key material can end with arbitrary zeros, separate from padding.
				key[dataSize-1] = 0
				kekBefore, keyBefore := bytes.Clone(kek), bytes.Clone(key)
				wrapped, err := WrapAESKeyWithPadding(kek, key)
				wantBytes := keyWrapBlockBytes * (1 + (dataSize+keyWrapBlockBytes-1)/keyWrapBlockBytes)
				if err != nil || len(wrapped) != wantBytes {
					t.Fatalf("wrap size = %d, %v; want %d", len(wrapped), err, wantBytes)
				}

				wrappedBefore := bytes.Clone(wrapped)
				result, err := UnwrapAESKeyWithPadding(kek, wrapped)
				if err != nil || !bytes.Equal(result, keyBefore) || cap(result) != len(result) {
					t.Fatalf("unwrap size/capacity = %d/%d, %v; want %d unpadded key octets", len(result), cap(result), err, dataSize)
				}

				clear(result)
				if !bytes.Equal(wrapped, wrappedBefore) || !bytes.Equal(key, keyBefore) || !bytes.Equal(kek, kekBefore) {
					t.Fatal("input modified or shared with result")
				}
			})
		}
	}
}

func TestAESKeyWrapWithPaddingRejectsInvalidRegisters(t *testing.T) {
	t.Parallel()

	kek := make([]byte, aes128KeyBytes)
	block, err := aes.NewCipher(kek)
	if err != nil {
		t.Fatal(err)
	}

	for _, tt := range []struct {
		name      string
		aiv       uint64
		dataSize  int
		lastOctet byte
	}{
		{"wrong prefix", keyWrapIV&0xffffffff00000000 | 8, 8, 0},
		{"zero length", keyWrapPaddingAIV, 8, 0},
		{"shorter than last register", keyWrapPaddingAIV | 8, 16, 0},
		{"exceeds padded length", keyWrapPaddingAIV | 17, 16, 0},
		{"max uint32 length", keyWrapPaddingAIV | math.MaxUint32, 16, 0},
		{"nonzero single-block padding", keyWrapPaddingAIV | 7, 8, 1},
		{"nonzero multiblock padding", keyWrapPaddingAIV | 15, 16, 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			wrapped := make([]byte, keyWrapBlockBytes+tt.dataSize)
			wrapped[len(wrapped)-1] = tt.lastOctet
			if len(wrapped) == aes.BlockSize {
				binary.BigEndian.PutUint64(wrapped, tt.aiv)
				block.Encrypt(wrapped, wrapped)
			} else {
				wrapKeyRounds(block, wrapped, tt.aiv)
			}

			if got, err := UnwrapAESKeyWithPadding(kek, wrapped); got != nil || !errors.Is(err, ErrDecrypt) {
				t.Fatalf("unwrapping invalid register = %x, %v", got, err)
			}
		})
	}
}

func TestAESKeyWrapWithPaddingPolicyAndDomainSeparation(t *testing.T) {
	t.Parallel()

	kek := make([]byte, aes192KeyBytes)
	key := bytes.Repeat([]byte{0x71}, aes256KeyBytes)
	for _, dataSize := range []int{0, keyWrapPaddingMaxBytes + 1} {
		if got, err := WrapAESKeyWithPadding(kek, make([]byte, dataSize)); got != nil || !errors.Is(err, ErrPolicy) {
			t.Fatalf("wrapped out-of-policy size %d: %x, %v", dataSize, got, err)
		}
	}

	for _, wrappedSize := range []int{0, 8, 15, 17, keyWrapPaddingMaxBytes + 2*keyWrapBlockBytes} {
		if got, err := UnwrapAESKeyWithPadding(kek, make([]byte, wrappedSize)); got != nil || !errors.Is(err, ErrDecrypt) {
			t.Fatalf("unwrapped invalid size %d: %x, %v", wrappedSize, got, err)
		}
	}

	if got, err := WrapAESKeyWithPadding(kek[:17], key); got != nil || !errors.Is(err, ErrPolicy) {
		t.Fatalf("invalid wrapping KEK: %x, %v", got, err)
	}

	block, err := aes.NewCipher(kek)
	if err != nil {
		t.Fatal(err)
	}

	regular, err := wrapKey(block, key)
	if err != nil {
		t.Fatal(err)
	}

	padded, err := WrapAESKeyWithPadding(kek, key)
	if err != nil {
		t.Fatal(err)
	}

	if got, err := UnwrapAESKeyWithPadding(kek[:17], padded); got != nil || !errors.Is(err, ErrPolicy) {
		t.Fatalf("invalid unwrapping KEK: %x, %v", got, err)
	}

	if got, err := UnwrapAESKeyWithPadding(kek, regular); got != nil || !errors.Is(err, ErrDecrypt) {
		t.Fatalf("accepted RFC3394 input in RFC5649: %x, %v", got, err)
	}

	if got, err := unwrapKey(block, padded, len(key)); got != nil || !errors.Is(err, ErrDecrypt) {
		t.Fatalf("accepted RFC5649 input in RFC3394: %x, %v", got, err)
	}
}

func TestAESKeyWrapWithPaddingReservedXMLMethods(t *testing.T) {
	t.Parallel()

	const bitsPerByte = 8
	for _, tt := range []struct {
		bits     int
		unpadded string
	}{
		{128, AES128KeyWrap}, {192, AES192KeyWrap}, {256, AES256KeyWrap},
	} {
		t.Run(strconv.Itoa(tt.bits), func(t *testing.T) {
			t.Parallel()

			uri := Namespace11 + "kw-aes-" + strconv.Itoa(tt.bits) + "-pad"
			kek := make([]byte, tt.bits/bitsPerByte)
			ctx := t.Context()
			plain := []byte("key wrap method check")

			if doc, err := EncryptBytesWithKeyWrap(ctx, plain, kek, KeyWrapOptions{KeyAlgorithm: uri}); doc != nil || !errors.Is(err, ErrPolicy) {
				t.Fatal("reserved AES-KWP URI was selected", err)
			}

			profile, err := keyWrapProfile(ctx, kek, KeyWrapOptions{KeyAlgorithm: tt.unpadded})
			if err != nil {
				t.Fatal(err)
			}

			wrapped, err := WrapAESKeyWithPadding(kek, make([]byte, profile.keyBytes))
			if err != nil {
				t.Fatal(err)
			}

			profile.transport.algorithm = uri
			doc, err := encodeProfile(ctx, wrapped, make([]byte, profile.data.overhead()), profile, "")
			if err != nil {
				t.Fatal(err)
			}

			if got, err := DecryptBytesWithKeyWrap(ctx, doc, kek, KeyWrapOptions{KeyAlgorithm: tt.unpadded}, DecryptOptions{}); got != nil || !errors.Is(err, ErrFormat) {
				t.Fatalf("reserved AES-KWP URI treated as RFC 3394: %x, %v", got, err)
			}
		})
	}
}

func hexInWrapTest(t *testing.T, value string) []byte {
	t.Helper()

	got, err := hex.DecodeString(value)
	if err != nil {
		t.Fatal(err)
	}

	return got
}

func TestAESKeyWrapRegisters(t *testing.T) {
	kek := make([]byte, 16)
	iv := []byte("register")
	for _, n := range []int{16, 40, keyWrapPaddingMaxBytes} {
		key := bytes.Repeat([]byte{7}, n)
		wire, err := WrapAESKey(kek, key, iv)
		if err != nil {
			t.Fatal(err)
		}
		if got, e := UnwrapAESKey(kek, wire, iv); e != nil || !bytes.Equal(got, key) {
			t.Fatal(n, e)
		}
		if got, e := UnwrapAESKey(kek, wire, nil); got != nil || !errors.Is(e, ErrDecrypt) {
			t.Fatal(n, e)
		}
		wire[len(wire)-1] ^= 1
		if got, e := UnwrapAESKey(kek, wire, iv); got != nil || !errors.Is(e, ErrDecrypt) {
			t.Fatal(n, e)
		}
	}
	for _, n := range []int{0, 8, 17, keyWrapPaddingMaxBytes + 8} {
		if _, e := WrapAESKey(kek, make([]byte, n), nil); !errors.Is(e, ErrPolicy) {
			t.Fatal(n, e)
		}
		if _, e := UnwrapAESKey(kek, make([]byte, n+8), nil); !errors.Is(e, ErrDecrypt) {
			t.Fatal(n, e)
		}
	}
	for _, bad := range [][]byte{{}, iv[:7], {0xa6, 0x59, 0x59, 0xa6, 0, 0, 0, 16}} {
		if _, e := WrapAESKey(kek, kek, bad); !errors.Is(e, ErrPolicy) {
			t.Fatal(e)
		}
		if _, e := UnwrapAESKey(kek, kek, bad); !errors.Is(e, ErrPolicy) {
			t.Fatal(e)
		}
	}
}
