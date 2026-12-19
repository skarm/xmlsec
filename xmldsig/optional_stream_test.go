package xmldsig_test

import (
	"bytes"
	"context"
	"crypto/fips140"
	"errors"
	"fmt"
	"io"
	"testing"
	"testing/iotest"

	"github.com/skarm/xmlsec/xmldsig"
)

func BenchmarkOptionalOctets(b *testing.B) {
	if fips140.Enabled() {
		b.Skip("disabled in FIPS mode")
	}
	key := sipKey()
	ctx := b.Context()
	for _, size := range []int{64, 4096, 1 << 20} {
		data := bytes.Repeat([]byte{0xab}, size)
		for name, run := range map[string]func() ([]byte, error){
			"SipHashReader":   func() ([]byte, error) { return xmldsig.SipHashTagReader(ctx, bytes.NewReader(data), key, int64(size)) },
			"WhirlpoolReader": func() ([]byte, error) { return xmldsig.WhirlpoolDigestReader(ctx, bytes.NewReader(data), int64(size)) },
			"SipHash":         func() ([]byte, error) { return xmldsig.SipHashTag(data, key) },
			"Whirlpool":       func() ([]byte, error) { return xmldsig.WhirlpoolDigest(data) },
		} {
			b.Run(fmt.Sprintf("%s/%d", name, size), func(b *testing.B) {
				b.SetBytes(int64(size))
				b.ReportAllocs()
				for b.Loop() {
					if _, err := run(); err != nil {
						b.Fatal(err)
					}
				}
			})
		}
	}
}

func TestOptionalReaders(t *testing.T) {
	ctx, key := t.Context(), sipKey()
	if fips140.Enabled() {
		if _, err := xmldsig.WhirlpoolDigestReader(ctx, bytes.NewReader(nil), 0); !errors.Is(err, xmldsig.ErrPolicy) {
			t.Fatal(err)
		}
		if _, err := xmldsig.SipHashTagReader(ctx, bytes.NewReader(nil), key, 0); !errors.Is(err, xmldsig.ErrPolicy) {
			t.Fatal(err)
		}
		return
	}
	for _, size := range []int{0, 1, 7, 8, 9, 31, 32, 63, 64, 65, 255, 256, 257, 32769} {
		data := make([]byte, size)
		for i := range data {
			data[i] = byte(i)
		}
		reader := func() io.Reader { return iotest.OneByteReader(bytes.NewReader(data)) }
		tag, err := xmldsig.SipHashTag(data, key)
		if err != nil {
			t.Fatal(err)
		}
		if err = xmldsig.VerifySipHashTagReader(ctx, reader(), tag, key, int64(size)); err != nil {
			t.Fatal(size, err)
		}
		tag[0] ^= 1
		if err = xmldsig.VerifySipHashTagReader(ctx, reader(), tag, key, int64(size)); !errors.Is(err, xmldsig.ErrSignature) {
			t.Fatal(size, err)
		}
		want, err := xmldsig.WhirlpoolDigest(data)
		if err != nil {
			t.Fatal(err)
		}
		got, err := xmldsig.WhirlpoolDigestReader(ctx, reader(), int64(size))
		if err != nil || !bytes.Equal(got, want) {
			t.Fatal(size, err)
		}
	}
}

func TestOptionalReaderErrors(t *testing.T) {
	if fips140.Enabled() {
		t.Skip("disabled in FIPS mode")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for _, sum := range []func(context.Context, io.Reader, int64) ([]byte, error){
		xmldsig.WhirlpoolDigestReader,
		func(ctx context.Context, r io.Reader, n int64) ([]byte, error) {
			return xmldsig.SipHashTagReader(ctx, r, sipKey(), n)
		},
	} {
		for _, tc := range []struct {
			ctx  context.Context
			r    io.Reader
			n    int64
			want error
		}{
			{ctx, bytes.NewReader(nil), 0, context.Canceled},
			{t.Context(), bytes.NewReader([]byte("ab")), 1, xmldsig.ErrPolicy},
			{t.Context(), (*bytes.Reader)(nil), 1, xmldsig.ErrPolicy},
			{t.Context(), bytes.NewReader(nil), -1, xmldsig.ErrPolicy},
			{t.Context(), io.MultiReader(bytes.NewReader([]byte("a")), iotest.ErrReader(io.ErrUnexpectedEOF)), 2, io.ErrUnexpectedEOF},
		} {
			if got, err := sum(tc.ctx, tc.r, tc.n); got != nil || !errors.Is(err, tc.want) {
				t.Fatalf("got %x, %v; want %v", got, err, tc.want)
			}
		}
	}
}
